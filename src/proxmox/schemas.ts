import { z } from 'zod';
import { ReadError } from './client.js';
import { MAX_OFFSET, node, vmid } from './endpoints.js';

export const number = z.number().min(0).max(Number.MAX_SAFE_INTEGER);
const count = z.int().min(0);
const identifier = z.string().max(128).regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/);
const label = identifier.optional().catch(undefined);
const flag = z.preprocess(value => value === 0 || value === 1 ? Boolean(value) : value, z.boolean());
const n = number.optional();
const metric = n.catch(undefined);
const f = flag.optional();
const state = z.enum(['running', 'stopped', 'paused', 'online', 'offline', 'unknown',
  'available', 'unavailable']).optional().catch(undefined);
const decimal = z.preprocess(value => typeof value === 'string' && /^\d{1,12}(?:\.\d{1,12})?$/.test(value) ? Number(value) : value, number);
const memory = z.object({ total: metric, used: metric, free: metric, available: metric });

export const nodeRow = z.object({
  node, status: state, uptime: metric, cpu: metric, maxcpu: metric, mem: metric, maxmem: metric, disk: metric, maxdisk: metric,
});
export const nodeStatus = z.object({
  uptime: metric, cpu: metric, wait: metric,
  cpuinfo: z.object({ cpus: metric, cores: metric, sockets: metric }).optional(),
  loadavg: z.array(decimal).length(3).optional().catch(undefined),
  memory: memory.optional(),
  swap: memory.optional(),
  ksm: z.object({ shared: metric }).optional(),
  rootfs: z.object({ total: metric, used: metric, avail: metric, free: metric }).optional(),
  'current-kernel': z.object({ release: label }).optional().catch(undefined),
  kversion: z.string().max(160).regex(/^[A-Za-z0-9_.+ ()#-]+$/).optional().catch(undefined),
  pveversion: z.string().max(100).regex(/^pve-manager\/[A-Za-z0-9.+/-]+$/).optional().catch(undefined),
}).refine(value => Object.values(value).some(field => field !== undefined));

export const guestStatus = z.object({
  name: label, status: z.enum(['running', 'stopped', 'paused']),
  cpus: metric, cpu: metric, mem: metric, maxmem: metric, memhost: metric, swap: metric, maxswap: metric, disk: metric, maxdisk: metric,
  uptime: metric, netin: metric, netout: metric, diskread: metric, diskwrite: metric, template: f,
});
export const guestRow = guestStatus.extend({ vmid, status: state });
export const storageRow = z.object({
  storage: identifier, type: label, active: f, enabled: f, shared: f,
  total: metric, used: metric, avail: metric,
  content: z.string().max(120).regex(/^[a-z][a-z,-]*$/).optional().catch(undefined),
});
const retentionCount = decimal.optional().catch(undefined);
const retention = z.object({
  'keep-all': z.preprocess(value => value === '0' || value === '1' ? Number(value) : value, f).catch(undefined),
  'keep-last': retentionCount, 'keep-hourly': retentionCount, 'keep-daily': retentionCount, 'keep-weekly': retentionCount,
  'keep-monthly': retentionCount, 'keep-yearly': retentionCount,
});
const retentionPolicy = z.preprocess(value => {
  if (typeof value !== 'string' || value.length > 160 ||
      !/^keep-[a-z]+=[0-9]+(?:,keep-[a-z]+=[0-9]+)*$/.test(value)) return value;
  return Object.fromEntries(value.split(',').map(option => {
    const [key, count] = option.split('=');
    return [key, Number(count)];
  }));
}, retention);
export const backupRow = z.object({
  id: identifier, node: label, storage: label, pool: label, enabled: flag.default(true), all: f,
  'repeat-missed': f, 'next-run': n,
  vmid: z.union([vmid, z.string().max(512).regex(/^\d+(?:[, ]+\d+)*$/)])
    .optional().catch(undefined),
  exclude: z.string().max(512).regex(/^\d+(?:[, ]+\d+)*$/).optional().catch(undefined),
  schedule: z.string().max(128).regex(/^[A-Za-z0-9 *,:./~_-]+$/).optional().catch(undefined),
  'prune-backups': retentionPolicy.optional().catch(undefined),
  mode: z.enum(['snapshot', 'suspend', 'stop']).optional(),
});
const taskOutcome = z.enum(['ok', 'warning', 'failed', 'unknown']);
export const taskRow = z.object({
  type: identifier, vmid: vmid.optional(), starttime: number, endtime: n, outcome: taskOutcome,
});
const taskSource = z.object({
  type: identifier, id: z.unknown().optional(), starttime: number, endtime: n,
  status: z.string().nullish(),
});
export function projectTask(raw: unknown) {
  const task = parse(taskSource, raw);
  const id = typeof task.id === 'string' && /^\d{3,9}$/.test(task.id) ? Number(task.id) : task.id;
  const status = task.status;
  const outcome = !status || status === 'unknown' || status === 'unexpected status' ? 'unknown'
    : status === 'OK' ? 'ok' : /^WARNINGS: \d+$/.test(status) ? 'warning' : 'failed';
  return { type: task.type, vmid: vmid.safeParse(id).data, starttime: task.starttime, endtime: task.endtime, outcome };
}

export const snapshotRow = z.object({
  name: identifier, parent: label, snaptime: n, vmstate: f,
});
const currentSnapshot = z.object({ name: z.literal('current') });
export function projectSnapshots(raw: unknown) {
  return parse(z.array(z.unknown()), raw).filter(row => !currentSnapshot.safeParse(row).success)
    .map(row => parse(snapshotRow, row));
}

export const resourceRow = z.object({
  id: z.string().max(160).regex(/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+){1,3}$/),
  type: label, node: label, vmid: vmid.optional(), name: label, status: state,
  cpu: metric, maxcpu: metric, mem: metric, maxmem: metric, disk: metric, maxdisk: metric, uptime: n, template: f,
  storage: label, pool: label,
});

const configured = z.object({
  cores: n, sockets: n, vcpus: n, cpulimit: n, cpuunits: n, memory: n, swap: metric, balloon: n,
  onboot: f, unprivileged: f, template: f,
  ostype: label,
});
const qemuConfigured = configured.extend({
  memory: z.preprocess(value => typeof value === 'string' && /^(?:current=)?\+?[0-9]{1,16}$/.test(value)
    ? Number(value.replace(/^current=/, '')) : value, z.int().min(16)).optional(),
});
const ctSecurity = z.object({
  unprivileged: z.boolean(), nesting: z.boolean().optional(), keyctl: z.boolean().optional(),
  fuse: z.boolean().optional(), mknod: z.boolean().optional(), mount: z.boolean().optional(),
  forceRwSys: z.boolean().optional(), deviceCount: count, extraMountCount: count,
  customLxc: z.boolean(),
});
export const guestConfig = configured.omit({ unprivileged: true }).extend({
  onboot: z.boolean(), security: ctSecurity.optional(),
});

export function projectConfig(raw: unknown, isCt: boolean, reportInvalidFields?: (fields: string[]) => void) {
  const source = parse(z.record(z.string(), z.unknown()), raw);
  const parsed = (isCt ? configured : qemuConfigured).safeParse(source);
  if (!parsed.success) {
    if (reportInvalidFields) {
      const fields = Object.keys(configured.shape).flatMap(field => {
        const issue = parsed.error.issues.find(issue => issue.path.length === 1 && issue.path[0] === field);
        if (!issue) return [];
        const expected = !isCt && field === 'memory' ? 'entero ≥ 16 o cadena [current=]<entero>'
          : issue.code === 'invalid_type' && issue.expected === 'boolean' ? 'booleano o entero 0/1' : 'número';
        return [`${field}: ${expected}`];
      });
      reportInvalidFields(fields);
    }
    throw new ReadError('invalid_response');
  }
  const { onboot, unprivileged, ...config } = parsed.data;
  if (Object.values(config).every(value => value === undefined) && onboot === undefined && unprivileged === undefined &&
      typeof source.name !== 'string' && typeof source.hostname !== 'string') {
    throw new ReadError('invalid_response');
  }
  if (!isCt) return { ...config, onboot: onboot ?? false };

  const keys = Object.keys(source);
  const features = typeof source.features === 'string' && source.features.length <= 1024
    ? new Map(source.features.split(',').map(item => {
      const [key, ...value] = item.split('=');
      return [key, value.join('=')];
    }))
    : new Map<string | undefined, string>();
  function enabled(key: string): boolean | undefined {
    const value: unknown = features.get(key);
    if (value === '1') return true;
    if (value === '0') return false;
    return undefined;
  }
  return {
    ...config, onboot: onboot ?? false,
    security: {
      unprivileged: unprivileged ?? false,
      nesting: enabled('nesting'), keyctl: enabled('keyctl'), fuse: enabled('fuse'),
      mknod: enabled('mknod'), forceRwSys: enabled('force_rw_sys'),
      mount: features.has('mount') ? Boolean(features.get('mount')) : undefined,
      deviceCount: keys.filter(key => /^dev[0-9]+$/.test(key)).length,
      extraMountCount: keys.filter(key => /^mp[0-9]+$/.test(key)).length,
      customLxc: keys.some(key => key.startsWith('lxc.')),
    },
  };
}

export function parse<S extends z.ZodType>(schema: S, raw: unknown): z.output<S> {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) throw new ReadError('invalid_response');
  return parsed.data;
}

export function pageSchema<S extends z.ZodType>(row: S) {
  return z.object({
    items: z.array(row).max(50), offset: count, nextOffset: count.nullable(),
    truncated: z.boolean(),
  });
}

export function page<T>(items: readonly T[], start: number, limit: number, baseOffset = 0) {
  const next = start + limit;
  const truncated = items.length > next;
  return {
    items: items.slice(start, next), offset: baseOffset + start,
    nextOffset: truncated && baseOffset + next <= MAX_OFFSET ? baseOffset + next : null,
    truncated,
  };
}

export function projection<S extends z.ZodType>(schema: S) {
  return Object.assign((raw: unknown): z.output<S> => parse(schema, raw), { cacheIdentity: schema });
}
const rowIdentities = new WeakMap<z.ZodType, object>();
export function rowProjection<S extends z.ZodType>(schema: S) {
  let cacheIdentity = rowIdentities.get(schema);
  if (!cacheIdentity) {
    cacheIdentity = {};
    rowIdentities.set(schema, cacheIdentity);
  }
  return Object.assign((raw: unknown): z.output<S>[] => parse(z.array(schema), raw), { cacheIdentity });
}

export const storageStatus = storageRow.omit({ storage: true });
