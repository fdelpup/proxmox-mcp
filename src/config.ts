import { z } from 'zod';

const integer = (min: number, max: number, fallback: number) => z.string().regex(/^\d{1,8}$/)
  .transform(Number).pipe(z.int().min(min).max(max)).prefault(String(fallback));

const settings = {
  PROXMOX_CONCURRENCY: integer(1, 4, 4),
  PROXMOX_RATE: integer(1, 10, 5),
  PROXMOX_BURST: integer(1, 20, 10),
  PROXMOX_QUEUE: integer(1, 64, 32),
  PROXMOX_SIMPLE_MS: integer(100, 30000, 15000),
  PROXMOX_COMPOUND_MS: integer(100, 120000, 90000),
  PROXMOX_REQUEST_BUDGET: integer(1, 200, 150),
  PROXMOX_OUTPUT_BYTES: integer(4096, 4194304, 2097152),
  PROXMOX_URL: z.string().max(512)
    .regex(/^https:\/\/(?:[A-Za-z0-9.-]+|\[[a-fA-F0-9:]+\])(?::[0-9]{1,5})?(?:\/api2\/json)?\/?$/)
    .refine(value => {
      const url = URL.parse(value);
      return url !== null && url.port !== '0' && /[a-z0-9]/i.test(url.hostname);
    }),
  PROXMOX_TOKEN_ID: z.string().max(192)
    .regex(/^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+![A-Za-z0-9_.-]+$/),
  PROXMOX_TOKEN_SECRET: z.uuidv4(),
  PROXMOX_TIMEOUT_MS: z.string().regex(/^[0-9]{1,5}$/)
    .transform(Number).pipe(z.number().int().min(100).max(15000)).prefault('5000'),
  LOG_LEVEL: z.enum(['silent', 'error', 'info']).default('error'),
};

export class ConfigError extends Error {}

export function loadConfig(env: NodeJS.ProcessEnv, execArgv: readonly string[] = []) {
  if (env.NODE_TLS_REJECT_UNAUTHORIZED === '0') {
    throw new ConfigError('La validación TLS debe estar habilitada.');
  }
  if (env.NODE_USE_ENV_PROXY === '1' || execArgv.includes('--use-env-proxy') ||
      env.NODE_OPTIONS?.includes('--use-env-proxy')) {
    throw new ConfigError('Deshabilita el proxy de salida de Node.js para este proceso.');
  }

  const parsed = z.object(settings).safeParse(env);
  if (!parsed.success) {
    const fields = Object.keys(settings).filter(field =>
      parsed.error.issues.some(issue => issue.path[0] === field));
    throw new ConfigError(`Configuración ausente o inválida: ${fields.join(', ')}.`);
  }
  const data = parsed.data;
  return {
    concurrency: data.PROXMOX_CONCURRENCY,
    rate: data.PROXMOX_RATE,
    burst: data.PROXMOX_BURST,
    queue: data.PROXMOX_QUEUE,
    simpleMs: data.PROXMOX_SIMPLE_MS,
    compoundMs: data.PROXMOX_COMPOUND_MS,
    requestBudget: data.PROXMOX_REQUEST_BUDGET,
    outputBytes: data.PROXMOX_OUTPUT_BYTES,
    origin: new URL(data.PROXMOX_URL).origin,
    tokenId: data.PROXMOX_TOKEN_ID,
    secret: data.PROXMOX_TOKEN_SECRET,
    timeoutMs: data.PROXMOX_TIMEOUT_MS,
    logLevel: data.LOG_LEVEL,
  };
}

export type Config = ReturnType<typeof loadConfig>;
