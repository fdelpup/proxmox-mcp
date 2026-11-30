import { deserialize, serialize } from 'node:v8';
import { z } from 'zod';
import type { Config } from '../config.js';
import { buildUrl, EndpointError, type Endpoint } from './endpoints.js';

import { LoadGate, pause, readScope, type ReadScope } from './load.js';

export const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

const ttl = (endpoint: Endpoint) => {
  if (/smart|disks|version|packages|repositories/i.test(endpoint)) return 300_000;
  if (/metrics|zfs|backup/i.test(endpoint)) return 60_000;
  if (/status|^nodes$|^vms$|containers|resources|tasks/i.test(endpoint) && endpoint !== 'storageStatus') return 5_000;
  return 30_000;
};

type Project<T> = ((value: unknown) => T) & { cacheIdentity?: object };

type Sample = { value: unknown; at: number; monotonicAt: number };
type Consumer = { scope?: ReadScope; resolve: (sample: Sample) => void; reject: (error: unknown) => void };
type Flight = { controller: AbortController; consumers: Set<Consumer> };

const envelope = z.object({ data: z.unknown() });

const messages = {
  invalid_arguments: 'Argumentos o ruta no permitidos.',
  busy: 'Cola de solicitudes llena.',
  budget: 'Presupuesto de solicitudes alcanzado.',
  cancelled: 'Consulta cancelada.',
  timeout: 'Tiempo de espera agotado al consultar Proxmox.',
  connection: 'Falló la conexión o la lectura de la respuesta de Proxmox.',
  redirect: 'Proxmox devolvió una redirección rechazada.',
  unauthorized: 'Proxmox rechazó la autenticación (401).',
  forbidden: 'Permisos insuficientes en Proxmox (403).',
  invalid_parameters: 'Proxmox rechazó los parámetros (400 o 422).',
  not_implemented: 'Método o endpoint no implementado en Proxmox (501).',
  not_found: 'Recurso o endpoint no disponible (404).',
  rate_limited: 'Proxmox limitó las solicitudes (429).',
  upstream_error: 'Error de servidor en Proxmox (5xx).',
  http_error: 'Proxmox rechazó la petición HTTP.',
  response_too_large: 'La respuesta supera el límite permitido.',
  invalid_response: 'Proxmox devolvió datos inválidos o incompatibles.',
  internal: 'No se pudo completar la consulta.',
} as const;

export const errorCode = z.enum(Object.keys(messages) as [
  keyof typeof messages, ...(keyof typeof messages)[],
]);
export type ErrorCode = z.infer<typeof errorCode>;

export class ReadError extends Error {
  constructor(readonly code: ErrorCode) {
    super(messages[code]);
  }
}

class Retryable extends ReadError {
  constructor(code: ErrorCode, readonly delay: number) { super(code); }
}

export function safeError(error: unknown): ReadError {
  return error instanceof ReadError ? new ReadError(error.code) : new ReadError('internal');
}

function httpError(status: number): ErrorCode {
  if (status >= 300 && status < 400) return 'redirect';
  if (status === 401) return 'unauthorized';
  if (status === 403) return 'forbidden';
  if (status === 400 || status === 422) return 'invalid_parameters';
  if (status === 404) return 'not_found';
  if (status === 429) return 'rate_limited';
  if (status === 501) return 'not_implemented';
  return status >= 500 ? 'upstream_error' : 'http_error';
}

async function readJson(response: Response): Promise<unknown> {
  if (!response.body) throw new ReadError('invalid_response');
  if (Number(response.headers.get('content-length')) > MAX_RESPONSE_BYTES) {
    throw new ReadError('response_too_large');
  }
  const reader = response.body.getReader();
  let bytes = 0;
  let complete = false;
  const chunks: Uint8Array[] = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        complete = true;
        break;
      }
      bytes += value.byteLength;
      if (bytes > MAX_RESPONSE_BYTES) throw new ReadError('response_too_large');
      chunks.push(value);
    }
  } finally {
    if (!complete) void reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  try {
    const body = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, bytes));
    return JSON.parse(body) as unknown;
  } catch {
    throw new ReadError('invalid_response');
  }
}

export class ProxmoxClient {
  #gate: LoadGate;
  #flights = new Map<string, Flight>();
  #cache = new Map<string, { value: Buffer; at: number; expires: number; bytes: number }>();
  #cacheBytes = 0;
  #projectors = new WeakMap<object, number>();
  #projectorId = 0;
  #config: Readonly<Config>;
  #fetch: typeof fetch;

  constructor(config: Config, fetchImpl: typeof fetch = fetch) {
    this.#config = { ...config };
    this.#fetch = fetchImpl;
    this.#gate = new LoadGate(this.#config);
  }

  async read(endpoint: Endpoint, args: unknown, cancellation?: AbortSignal): Promise<unknown>;
  async read<T>(endpoint: Endpoint, args: unknown, cancellation: AbortSignal | undefined,
    project: Project<T>): Promise<T>;
  async read(endpoint: Endpoint, args: unknown, cancellation?: AbortSignal,
    project?: Project<unknown>): Promise<unknown> {
    let url: URL;
    try {
      url = buildUrl(this.#config.origin, endpoint, args);
    } catch (error) {
      if (error instanceof EndpointError) throw new ReadError('invalid_arguments');
      throw new ReadError('internal');
    }
    const scope = readScope.getStore();
    const signal = scope && cancellation && cancellation !== scope.signal ? AbortSignal.any([scope.signal, cancellation]) : scope?.signal ?? cancellation;
    if (signal?.aborted) throw new ReadError(scope?.timeout.aborted ? 'timeout' : 'cancelled');
    let cacheKey: string | undefined;
    if (project) {
      let id = this.#projectors.get(project.cacheIdentity ?? project);
      if (id === undefined) {
        id = ++this.#projectorId;
        this.#projectors.set(project.cacheIdentity ?? project, id);
      }
      cacheKey = url.href + '#' + id;
      const cached = this.#cache.get(cacheKey);
      if (cached && cached.expires <= performance.now()) this.#evict(cacheKey);
      else if (cached && !scope?.fresh) {
        this.#cache.delete(cacheKey);
        this.#cache.set(cacheKey, cached);
        if (scope) {
          scope.cacheHits++;
          scope.observe(cached.at);
        }
        return deserialize(cached.value) as unknown;
      }
    }

    const key = url.href;
    let flight = this.#flights.get(key);
    if (!flight) {
      if (scope && scope.requests >= scope.budget) {
        scope.limits.add('budget');
        throw new ReadError('budget');
      }
      const controller = new AbortController();
      const consumers = new Set<Consumer>();
      const current = { controller, consumers };
      flight = current;
      this.#flights.set(key, current);
      const remove = () => {
        if (this.#flights.get(key) === current) this.#flights.delete(key);
      };
      void Promise.resolve().then(() => this.#request(url, endpoint, controller.signal, consumers)).then(sample => {
        remove();
        if (!consumers.size) return;
        if ([...consumers].some(({ scope }) => scope?.fresh)) {
          for (const cachedKey of this.#cache.keys()) {
            if (cachedKey.startsWith(key + '#')) this.#evict(cachedKey);
          }
        }
        for (const consumer of consumers) consumer.resolve(sample);
      }, error => {
        remove();
        for (const consumer of consumers) consumer.reject(error);
      });
    } else if (scope) scope.reused++;

    const current = flight;
    try {
      const sample = await new Promise<Sample>((resolve, reject) => {
        const finish = () => {
          signal?.removeEventListener('abort', cancel);
          current.consumers.delete(consumer);
        };
        const cancel = () => {
          finish();
          if (!current.consumers.size) {
            if (this.#flights.get(key) === current) this.#flights.delete(key);
            current.controller.abort();
          }
          reject(new ReadError(scope?.timeout.aborted ? 'timeout' : 'cancelled'));
        };
        const consumer = { scope, resolve: (sample: Sample) => { finish(); resolve(sample); },
          reject: (error: unknown) => { finish(); reject(error); } };
        current.consumers.add(consumer);
        signal?.addEventListener('abort', cancel, { once: true });
      });
      scope?.observe(sample.at);
      if (!project || cacheKey === undefined) return sample.value;
      const value = project(sample.value);
      const json = JSON.stringify(value);
      if (json !== undefined) {
        const lower = json.toLowerCase();
        if (lower.includes(this.#config.tokenId.toLowerCase()) || lower.includes(this.#config.secret.toLowerCase())) {
          throw new ReadError('invalid_response');
        }
        const encoded = serialize(value);
        const bytes = encoded.byteLength + Buffer.byteLength(cacheKey);
        if (bytes <= MAX_RESPONSE_BYTES) {
          this.#evict(cacheKey);
          this.#cache.set(cacheKey, { value: encoded, at: sample.at, expires: sample.monotonicAt + ttl(endpoint), bytes });
          this.#cacheBytes += bytes;
          while (this.#cache.size > 256 || this.#cacheBytes > 8 * MAX_RESPONSE_BYTES) {
            this.#evict(this.#cache.keys().next().value!);
          }
        }
      }
      return value;
    } catch (error) {
      if (scope && error instanceof ReadError && ['busy', 'budget', 'rate_limited', 'response_too_large'].includes(error.code)) {
        scope.limits.add(error.code);
      }
      throw error;
    }
  }

  #evict(key: string) {
    this.#cacheBytes -= this.#cache.get(key)?.bytes ?? 0;
    this.#cache.delete(key);
  }

  async #request(url: URL, endpoint: Endpoint, signal: AbortSignal, consumers: Flight['consumers']): Promise<Sample> {
    for (let attempt = 0; ; attempt++) {
      try {
        return await this.#gate.run(endpoint === 'smart' || endpoint === 'disks', signal, async () => {
          const eligible = [...consumers].find(({ scope }) => !scope ||
            (!scope.signal.aborted && scope.requests < scope.budget));
          if (!eligible) throw new ReadError('budget');
          if (eligible.scope) eligible.scope.requests++;
          return this.#fetchSample(url, signal);
        });
      } catch (error) {
        if (!(error instanceof Retryable) || attempt >= 1 || error.delay > 2000) throw error;
        const waiting = [...consumers];
        if (!waiting.some(({ scope }) => !scope || scope.requests < scope.budget)) {
          for (const { scope } of waiting) scope?.limits.add('budget');
          throw error;
        }
        await pause(error.delay, signal);
      }
    }
  }

  async #fetchSample(url: URL, cancellation: AbortSignal): Promise<Sample> {
    const request = new AbortController();
    const timeout = AbortSignal.timeout(this.#config.timeoutMs);
    const signal = AbortSignal.any([request.signal, timeout, cancellation]);

    let response: Response | undefined;
    try {
      response = await this.#fetch(url, {
        method: 'GET', redirect: 'manual', signal,
        headers: {
          Accept: 'application/json',
          Authorization: `PVEAPIToken=${this.#config.tokenId}=${this.#config.secret}`,
        },
      });
      if (response.redirected || response.type === 'opaqueredirect') throw new ReadError('redirect');
      if (!response.ok) {
        const code = httpError(response.status);
        const retry = response.headers.get('retry-after');
        if (response.status === 429 || response.status === 503) {
          const wait = retry === null ? 250 : /^\d+$/.test(retry) ? Number(retry) * 1000 : Date.parse(retry) - Date.now();
          throw new Retryable(code, Number.isNaN(wait) ? 250 : Math.max(100, wait));
        }
        throw new ReadError(code);
      }

      const parsed = envelope.safeParse(await readJson(response));
      if (!parsed.success || !Object.hasOwn(parsed.data, 'data') || parsed.data.data === undefined) {
        throw new ReadError('invalid_response');
      }
      return { value: parsed.data.data, at: Date.now(), monotonicAt: performance.now() };
    } catch (error) {
      if (cancellation.aborted) throw new ReadError('cancelled');
      if (timeout.aborted) throw new ReadError('timeout');
      if (error instanceof ReadError) throw error;
      throw new ReadError('connection');
    } finally {
      if (response?.body && !response.bodyUsed) void response.body.cancel().catch(() => {});
      request.abort();
    }
  }
}
