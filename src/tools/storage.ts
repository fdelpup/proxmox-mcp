import { z } from 'zod';
import type { ProxmoxClient } from '../proxmox/client.js';
import { auditName, device, node, rrdArgs } from '../proxmox/endpoints.js';
import { number, page, pageSchema, parse, projection, rowProjection, storageRow, storageStatus } from '../proxmox/schemas.js';
import { metricsOutput, projectRrd, summarize } from '../utils/metrics.js';
import { section, sectionSchema, sectionsPaging } from './audit-data.js';
import { assess, finding } from './findings.js';

const count = z.preprocess(value => typeof value === 'string' && /^\d{1,16}$/.test(value) ? Number(value) : value, number);
const metric = count.optional().catch(undefined);
const name = auditName.optional().catch(undefined);
const model = z.string().max(96).regex(/^[A-Za-z0-9_. +()/\-]+$/).optional().catch(undefined);
const health = z.enum(['PASSED', 'FAILED', 'OK', 'UNKNOWN']).optional().catch(undefined);
const diskSource = z.object({ devpath: z.string().max(64), vendor: model, model, size: metric,
  type: name, transport: name, health, wearout: metric, rpm: metric });
const diskRow = diskSource.extend({ devpath: device });
function physicalDisks(raw: unknown) {
  return parse(z.array(diskSource), raw).flatMap(row => {
    const parsed = diskRow.safeParse(row);
    return parsed.success ? [parsed.data] : [];
  });
}

const attr = z.object({ id: metric, name: auditName, value: metric, worst: metric,
  threshold: metric, raw: metric, fail: z.enum(['FAILING_NOW', 'In_the_past']).optional().catch(undefined) });
const smartRow = z.object({ health, type: name, attributes: z.array(attr).max(256),
  temperatureC: z.number().min(-100).max(250).optional().catch(undefined), powerOnHours: metric, percentageUsed: metric,
  mediaErrors: metric, criticalWarning: metric });
function projectSmart(raw: unknown) {
  const base = parse(z.object({ health, type: name, attributes: z.array(z.unknown()).max(256).optional(),
    text: z.string().max(131072).optional().catch(undefined) }), raw);
  const attributes = (base.attributes ?? []).flatMap(row => {
    const value = attr.safeParse(row);
    return value.success ? [value.data] : [];
  });
  const temperature = base.text?.match(/^Temperature:\s*(-?\d{1,3})\s+Celsius\b/m)?.[1];
  const field = (label: string) => {
    const value = base.text?.match(new RegExp('^' + label + ':\\s*([0-9,]{1,24})(?:%|[ \\t]*$)', 'm'))?.[1];
    return value?.replaceAll(',', '');
  };
  const warning = base.text?.match(/^Critical Warning:\s*0x([a-f0-9]{1,4})\s*$/im)?.[1];
  return parse(smartRow, { health: base.health, type: base.type, attributes,
    temperatureC: temperature ? Number(temperature) : attributes.find(item => item.name === 'Temperature_Celsius')?.raw,
    powerOnHours: field('Power On Hours') ?? attributes.find(item => item.name === 'Power_On_Hours')?.raw,
    percentageUsed: field('Percentage Used'), mediaErrors: field('Media and Data Integrity Errors'),
    criticalWarning: warning ? parseInt(warning, 16) : undefined });
}

const zfsState = z.enum(['ONLINE', 'DEGRADED', 'FAULTED', 'OFFLINE', 'UNAVAIL', 'REMOVED', 'AVAIL', 'INUSE', 'SUSPENDED'])
  .optional().catch(undefined);
const poolRow = z.object({ name: auditName, health: zfsState, size: metric, alloc: metric, free: metric, frag: metric, dedup: metric });
const vdev = z.object({ name: z.string().max(128).regex(/^[A-Za-z0-9_./:-]+$/).optional().catch(undefined),
  state: zfsState, read: metric, write: metric, cksum: metric, checksum: metric, depth: z.int().nonnegative() });
const poolDetail = z.object({ state: zfsState, scrub: z.enum(['in_progress', 'completed', 'rebuild', 'none', 'unknown']),
  scanErrors: metric, knownDataErrors: z.boolean().optional(), vdevs: z.array(vdev).max(100), truncated: z.boolean() });
function projectPool(raw: unknown) {
  const pool = parse(z.object({ state: zfsState, scan: z.string().max(4096).optional().catch(undefined),
    errors: z.string().max(4096).optional().catch(undefined), children: z.array(z.unknown()).optional() }), raw);
  const vdevs: z.output<typeof vdev>[] = [];
  let truncated = false;
  function visit(items: unknown[], depth: number) {
    for (const item of items) {
      if (vdevs.length >= 100 || depth > 8) { truncated = true; return; }
      const row = parse(vdev.omit({ depth: true }).extend({ children: z.array(z.unknown()).optional() }), item);
      const { children, ...device } = row;
      vdevs.push({ ...device, depth });
      if (children) visit(children, depth + 1);
    }
  }
  visit(pool.children ?? [], 0);
  const scan = pool.scan ?? '';
  const scrub = /^scrub in progress/i.test(scan) ? 'in_progress' : /^scrub repaired/i.test(scan) ? 'completed' :
    /^resilver/i.test(scan) ? 'rebuild' : /^none requested/i.test(scan) ? 'none' : 'unknown';
  return parse(poolDetail, { state: pool.state, scrub, scanErrors: scan.match(/\bwith (\d+) errors?\b/i)?.[1],
    knownDataErrors: pool.errors === 'No known data errors' ? false :
      /^Permanent errors|^\d+ data errors/i.test(pool.errors ?? '') ? true : undefined,
    vdevs, truncated });
}

const lvm = z.object({ name: auditName, size: metric, free: metric,
  children: z.array(z.object({ name: vdev.shape.name, size: metric, free: metric })).optional() });
const lvmTree = z.object({ children: z.array(lvm) });
const thin = z.object({ lv: auditName, vg: auditName, lv_size: metric, used: metric, metadata_size: metric, metadata_used: metric });
const dataset = z.string().max(150).regex(/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)*$/).optional().catch(undefined);
export const storageDefinition = z.object({ storage: auditName, type: name, pool: dataset, vgname: name, thinpool: name,
  content: storageRow.shape.content });
const backing = z.object({ storage: auditName, group: z.string().optional() });

export const diskInput = z.strictObject({ node, ...sectionsPaging, smart: z.boolean().default(false),
  detail: z.enum(['summary', 'detailed']).default('summary') });
export const diskOutput = z.object({ node, disks: sectionSchema(pageSchema(diskRow)),
  smart: z.array(z.object({ disk: device, result: sectionSchema(smartRow) })),
  zfs: sectionSchema(pageSchema(poolRow)), pools: z.array(z.object({ pool: auditName, result: sectionSchema(poolDetail) })),
  lvm: sectionSchema(pageSchema(lvm)), thin: sectionSchema(pageSchema(thin)),
  storages: sectionSchema(pageSchema(storageRow)), backing: sectionSchema(pageSchema(backing)),
  findings: z.array(finding), limitations: z.array(z.string()) });

export async function readDisks(client: ProxmoxClient, args: z.output<typeof diskInput>, signal: AbortSignal) {
  const { node, offset, limit } = args;
  const paginate = <T>(items: T[]) => page(items, offset, limit);
  const disks = await section(client.read('disks', { node }, signal, physicalDisks).then(paginate));
  const zfs = await section(client.read('zfs', { node }, signal, rowProjection(poolRow)).then(paginate));
  const groups = await section(client.read('lvm', { node }, signal, projection(lvmTree)).then(row => paginate(row.children)));
  const thinPools = await section(client.read('lvmThin', { node }, signal, rowProjection(thin)).then(paginate));
  const storages = await section(client.read('storage', { node }, signal, rowProjection(storageRow)).then(paginate));
  const backing = await section(client.read('storageDefinitions', {}, signal, rowProjection(storageDefinition)).then(rows => paginate(rows.map(row => ({
    storage: row.storage, group: row.type === 'zfspool' && row.pool ? 'zfs:' + row.pool.split('/')[0] :
      (row.type === 'lvm' || row.type === 'lvmthin') && row.vgname ? 'lvm:' + row.vgname : undefined,
  })))));
  const smart = [];
  const pools = [];
  const findings: z.output<typeof finding>[] = [];
  for (const row of disks.data?.items ?? []) {
    if (!args.smart) continue;
    const result = await section(client.read('smart', { node, disk: row.devpath }, signal, projectSmart));
    smart.push({ disk: row.devpath, result });
    if (!result.data) continue;
    const { attributes, mediaErrors, criticalWarning } = result.data;
    const indicators = attributes.filter(({ name, raw, fail }) => fail === 'FAILING_NOW' ||
      (raw !== undefined && raw > 0 && ['Reallocated_Sector_Ct', 'Current_Pending_Sector', 'Offline_Uncorrectable',
        'UDMA_CRC_Error_Count'].includes(name)));
    if (result.data.health === 'FAILED' || indicators.length || (mediaErrors ?? 0) > 0 || (criticalWarning ?? 0) > 0) {
      const severity = result.data.health === 'FAILED' || (criticalWarning ?? 0) > 0 ? 'high' : 'medium';
      findings.push(assess('storage', 'smart-indicators', row.devpath, severity, [
        result.data.health, ...indicators.map(a => `${a.name}=${a.raw ?? a.fail}`),
        mediaErrors ? `mediaErrors=${mediaErrors}` : undefined, criticalWarning ? `criticalWarning=${criticalWarning}` : undefined,
      ].filter(Boolean).join(', '), 'disks/smart', 'SMART informa atributos que requieren revisión.',
      'Confirmar copias independientes y contrastar los contadores con el historial del dispositivo.',
      ['Semántica RAW dependiente del fabricante. CRC puede indicar cableado o enlace.']));
    }
  }
  for (const row of zfs.data?.items ?? []) {
    const result = args.detail === 'detailed'
      ? await section(client.read('zfsPool', { node, pool: row.name }, signal, projectPool)) : undefined;
    if (result) pools.push({ pool: row.name, result });
    const state = result?.data?.state ?? row.health;
    const evidence = [];
    if (state && state !== 'ONLINE') evidence.push(state);
    if (result?.data?.knownDataErrors) evidence.push('errores de datos reportados');
    if (result?.data?.scanErrors) evidence.push(`errores de scrub=${result.data.scanErrors}`);
    const failedVdevs = result?.data?.vdevs.filter(vdev =>
      (vdev.read ?? 0) + (vdev.write ?? 0) + (vdev.cksum ?? vdev.checksum ?? 0) > 0).length;
    if (failedVdevs) evidence.push(`vdevs con errores de E/S o checksum=${failedVdevs}`);
    if (evidence.length) {
      findings.push(assess('storage', 'zfs-errors', row.name, 'high', evidence.join(', '), 'disks/zfs',
        'Hay indicadores de degradación o errores ZFS.', 'Priorizar la verificación de copias independientes y revisar los vdevs.'));
    }
  }
  for (const row of thinPools.data?.items ?? []) {
    for (const [used, size, field] of [[row.used, row.lv_size, 'data'], [row.metadata_used, row.metadata_size, 'metadata']] as const) {
      if (size && used !== undefined && used / size >= 0.85) findings.push(assess('storage', 'thin-' + field,
        row.vg + '/' + row.lv, 'high', (100 * used / size).toFixed(1) + '%', 'disks/lvmthin',
        'La ocupación del thin pool alcanza el umbral del 85%.', 'Revisar crecimiento, capacidad del grupo y reserva.', [], 'calculated'));
    }
  }
  return { node, disks, smart, zfs, pools, lvm: groups, thin: thinPools, storages, backing, findings,
    limitations: ['Las capacidades físicas, de pools y de storages se muestran por separado. No se suman storages.',
      'Un resultado SMART PASSED puede coexistir con atributos preocupantes.',
      'Los grupos sin asociación conocida requieren confirmación del backend. SMART requiere smart=true.'] };
}

export const storageMetricInput = z.strictObject({ node, storage: auditName, timeframe: rrdArgs.timeframe.default('week'),
  cf: rrdArgs.cf.default('AVERAGE') });
export const storageMetricOutput = z.object({ node, storage: auditName, status: sectionSchema(storageStatus),
  history: sectionSchema(metricsOutput) });
export async function readStorageMetrics(client: ProxmoxClient, args: z.output<typeof storageMetricInput>, signal: AbortSignal) {
  const { node, storage, timeframe, cf } = args;
  const status = await section(client.read('storageStatus', { node, storage }, signal, projection(storageStatus)));
  const history = await section(client.read('storageMetrics', args, signal, projectRrd)
    .then(raw => summarize(raw, 'storage', timeframe, cf)));
  return { node, storage, status, history };
}
