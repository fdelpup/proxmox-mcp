import { AsyncLocalStorage } from 'node:async_hooks';
import { setTimeout as delay } from 'node:timers/promises';
import type { Config } from '../config.js';
import { ReadError } from './client.js';

export class ReadScope {
  readonly started = performance.now();
  readonly timeout: AbortSignal;
  readonly signal: AbortSignal;
  requests = 0;
  reused = 0;
  cacheHits = 0;
  oldest?: number;
  readonly limits = new Set<string>();

  constructor(readonly fresh: boolean, readonly budget: number, ms: number, cancellation: AbortSignal) {
    this.timeout = AbortSignal.timeout(ms);
    this.signal = AbortSignal.any([cancellation, this.timeout]);
  }

  observe(at: number) {
    this.oldest = Math.min(this.oldest ?? at, at);
  }

  metadata() {
    if (this.timeout.aborted) this.limits.add('deadline');
    return {
      observedAt: this.oldest === undefined ? undefined : new Date(this.oldest).toISOString(),
      ageMs: this.oldest === undefined ? undefined : Math.max(0, Date.now() - this.oldest),
      durationMs: Math.round(performance.now() - this.started),
      requests: this.requests, reused: this.reused, cacheHits: this.cacheHits, limits: [...this.limits],
    };
  }
}

export const readScope = new AsyncLocalStorage<ReadScope>();

export class LoadGate {
  #active = 0;
  #smartActive = 0;
  #nextSmart = 0;
  #tokens: number;
  #updated = performance.now();
  #pending: { smart: boolean; run: () => void }[] = [];
  #timer?: NodeJS.Timeout;

  constructor(private readonly config: Config) {
    this.#tokens = config.burst;
  }

  async run<T>(smart: boolean, signal: AbortSignal, task: () => Promise<T>): Promise<T> {
    if (signal.aborted) throw new ReadError('cancelled');
    if (this.#pending.length >= this.config.queue) throw new ReadError('busy');
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        this.#pending = this.#pending.filter(item => item !== entry);
        reject(new ReadError('cancelled'));
        this.#pump();
      };
      const entry = { smart, run: () => {
        signal.removeEventListener('abort', onAbort);
        this.#active++;
        if (smart) {
          this.#smartActive++;
          this.#nextSmart = performance.now() + 1000;
        }
        void (async () => {
          try { resolve(await task()); }
          catch (error) { reject(error); }
          finally {
            this.#active--;
            if (smart) this.#smartActive--;
            this.#pump();
          }
        })();
      } };
      signal.addEventListener('abort', onAbort, { once: true });
      this.#pending.push(entry);
      this.#pump();
    });
  }

  #pump() {
    clearTimeout(this.#timer);
    this.#timer = undefined;
    while (this.#pending.length && this.#active < this.config.concurrency) {
      const now = performance.now();
      this.#tokens = Math.min(this.config.burst, this.#tokens + (now - this.#updated) * this.config.rate / 1000);
      this.#updated = now;
      const index = this.#pending.findIndex(item => !item.smart || (!this.#smartActive && now >= this.#nextSmart));
      if (index >= 0 && this.#tokens >= 1) {
        this.#tokens--;
        this.#pending.splice(index, 1)[0]!.run();
        continue;
      }
      if (index < 0 && this.#smartActive) return;
      const untilToken = (1 - this.#tokens) * 1000 / this.config.rate;
      this.#timer = setTimeout(() => this.#pump(), Math.ceil(Math.max(1, untilToken, index < 0 ? this.#nextSmart - now : 0)));
      return;
    }
  }
}

export async function pause(ms: number, signal: AbortSignal) {
  try { await delay(ms, undefined, { signal }); }
  catch { throw new ReadError('cancelled'); }
}
