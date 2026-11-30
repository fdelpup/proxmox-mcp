import { z } from 'zod';
import type { ProxmoxClient } from '../proxmox/client.js';
import { auditName, guestArgs, guestType, node, rrdArgs, vmid } from '../proxmox/endpoints.js';
import { nodeStatus, number, page, pageSchema, parse, projection, resourceRow, rowProjection, storageRow, storageStatus } from '../proxmox/schemas.js';
import { metricsOutput, projectRrd, summarize } from '../utils/metrics.js';
import { section, sectionSchema, sectionsPaging } from './audit-data.js';
import { assess, finding } from './findings.js';

const SIZING_COVERAGE = 80;
const MIN_SAMPLES = 24;
const nodeResources = z.object({ status: sectionSchema(nodeStatus), history: sectionSchema(metricsOutput) });
const guestMetricsRow = z.object({ vmid, type: guestType, status: resourceRow.shape.status, history: sectionSchema(metricsOutput) });
const timeframe = rrdArgs.timeframe.default('week');
const window = { day: 86400, week: 604800, month: 2592000 } as const;
const enough = (history: z.output<typeof metricsOutput>, metric: z.output<typeof metricsOutput>['metrics'][number]) =>
  metric.valid >= MIN_SAMPLES && history.windowCoveragePct * metric.coveragePct >= SIZING_COVERAGE * 100;
const projectionInventory = rowProjection(resourceRow);
const ctType = (raw: unknown) => guestType.safeParse(raw).data;

export const usageInput = z.strictObject({ node, ...sectionsPaging, timeframe, guests: z.boolean().default(true) });
export const usageOutput = z.object({ node, resources: nodeResources, guests: sectionSchema(pageSchema(guestMetricsRow)).optional(),
  findings: z.array(finding), limitations: z.array(z.string()) });
export async function readUsage(client: ProxmoxClient, args: z.output<typeof usageInput>, signal: AbortSignal) {
  const { node, timeframe, offset, limit } = args;
  const cf = 'AVERAGE';
  const status = await section(client.read('nodeStatus', { node }, signal, projection(nodeStatus)));
  const history = await section(client.read('nodeMetrics', { node, timeframe, cf }, signal, projectRrd)
    .then(raw => summarize(raw, 'node', timeframe, cf)));
  const findings: z.output<typeof finding>[] = [];
  function inspect(resource: string, data: z.output<typeof metricsOutput>, kind: 'node' | 'guest') {
    for (const metric of data.metrics) {
      if (!enough(data, metric)) continue;
      if (metric.above && metric.above.pct >= 10 && ['cpu', 'memoryUtilization', 'ioWait', 'psiIoSome', 'rootUtilization',
        'diskUtilization', 'psiMemorySome', 'swapUtilization'].includes(metric.name)) {
        findings.push(assess('performance', 'pressure-' + metric.name, resource, 'medium',
          `p95=${metric.p95} ${metric.unit}, ${metric.above.pct}% de muestras sobre ${metric.above.threshold}`,
          kind + '/rrddata', 'La serie presenta uso elevado o presión recurrente.',
          'Comparar los intervalos con las otras métricas y la carga del servicio.', [], 'calculated'));
      }
      if (kind === 'guest' && metric.name === 'cpu' && metric.p95 < 25 && metric.max < 50) {
        findings.push(assess('performance', 'possible-cpu-oversizing', resource, 'info',
          `p95=${metric.p95}%, máximo consolidado=${metric.max}%`, 'guest/rrddata',
          'El historial consolidado sugiere margen de CPU.',
          'Verificar picos MAX, latencia y ventanas de demanda antes de ajustar vCPU.',
          ['AVERAGE atenúa picos breves. No basta para decidir un ajuste.'], 'inferred'));
      }
    }
  }
  if (history.data) inspect(node, history.data, 'node');
  const inventory = args.guests ? await section(client.read('resources', { type: 'vm' }, signal, projectionInventory)
    .then(rows => page(rows.flatMap(row => {
      const type = ctType(row.type);
      return row.node === node && row.vmid !== undefined && type && !row.template ? [{ vmid: row.vmid, type, status: row.status }] : [];
    }).sort((a, b) => a.vmid - b.vmid), offset, limit))) : undefined;
  const items = [];
  for (const row of inventory?.data?.items ?? []) {
    const data = await section(client.read('guestMetrics', { node, type: row.type, vmid: row.vmid, timeframe, cf }, signal, projectRrd)
      .then(raw => summarize(raw, 'guest', timeframe, cf)));
    if (data.data && row.status === 'running') inspect(row.type + '/' + row.vmid, data.data, 'guest');
    items.push({ ...row, history: data });
  }
  return { node, resources: { status, history }, guests: inventory?.data ? { data: { ...inventory.data, items } } : inventory,
    findings, limitations: ['Hallazgos requieren 24 muestras y 80% de cobertura de filas y ventana.',
      'Los porcentajes sobre umbral son fracciones de muestras consolidadas. Los invitados detenidos conservan sus series.',
      'La memoria observada desde el host y la memoria disponible dentro del invitado pueden diferir.'] };
}

const demand = z.strictObject({ memoryMiB: z.int().min(16).max(4194304), vcpus: z.int().min(1).max(1024),
  diskGiB: z.number().positive().max(1048576), storage: auditName });
const sizing = z.object({ result: z.enum(['within_model', 'exceeds_model', 'unknown']),
  memoryFits: z.boolean().optional(), cpuFits: z.boolean().optional(), storageFits: z.boolean().optional() });
const allocation = z.object({ guests: z.int(), running: z.int(), vcpuReported: z.int(), memoryReported: z.int(),
  vcpus: number, memoryBytes: number, liveVcpuReported: z.int(), liveVcpus: number });
export const capacityInput = z.strictObject({ node, request: demand.optional(), reservePct: z.int().min(10).max(50).default(20) });
export const capacityOutput = z.object({ node, nominalCpu: number.optional(), memoryTotalBytes: number.optional(),
  memoryAvailableBytes: number.optional(), memoryHeadroomBytes: number.optional(),
  allocation: sectionSchema(allocation), status: sectionSchema(nodeStatus), request: demand.optional(),
  estimate: sizing.optional(), storage: sectionSchema(storageRow).optional(), reservePct: z.int(),
  findings: z.array(finding), assumptions: z.array(z.string()) });
export async function readCapacity(client: ProxmoxClient, args: z.output<typeof capacityInput>, signal: AbortSignal) {
  const { node, request, reservePct } = args;
  const status = await section(client.read('nodeStatus', { node }, signal, projection(nodeStatus)));
  const allocation = await section(client.read('resources', { type: 'vm' }, signal, projectionInventory).then(rows => {
    const selected = rows.filter(row => row.node === node && !row.template && ctType(row.type));
    const active = selected.filter(row => row.status !== 'stopped');
    return { guests: selected.length, running: active.filter(row => row.status === 'running').length,
      vcpuReported: selected.filter(row => row.maxcpu !== undefined).length,
      memoryReported: selected.filter(row => row.maxmem !== undefined).length,
      vcpus: selected.reduce((sum, row) => sum + (row.maxcpu ?? 0), 0),
      memoryBytes: selected.reduce((sum, row) => sum + (row.maxmem ?? 0), 0),
      liveTotal: active.length, liveVcpuReported: active.filter(row => row.maxcpu !== undefined).length,
      liveVcpus: active.reduce((sum, row) => sum + (row.maxcpu ?? 0), 0) };
  }));
  const nominalCpu = status.data?.cpuinfo?.cpus;
  const memoryTotalBytes = status.data?.memory?.total;
  const memoryAvailableBytes = status.data?.memory?.available;
  const reserve = reservePct / 100;
  const memoryHeadroomBytes = memoryAvailableBytes !== undefined && memoryTotalBytes !== undefined
    ? Math.max(0, Math.floor(memoryAvailableBytes - memoryTotalBytes * reserve)) : undefined;
  const findings: z.output<typeof finding>[] = [];
  if (nominalCpu && allocation.data && allocation.data.vcpus > nominalCpu) findings.push(assess('capacity', 'vcpu-overcommit',
    node, 'info', `${allocation.data.vcpus} vCPU declaradas / ${nominalCpu} CPU lógicas`, 'cluster/resources + node/status',
    'Las asignaciones visibles superan las CPU lógicas del host.', 'Contrastar picos, carga concurrente y PSI.', [], 'calculated'));
  if (memoryTotalBytes && allocation.data && allocation.data.memoryBytes > memoryTotalBytes) findings.push(assess('capacity',
    'memory-overcommit', node, 'info', `${allocation.data.memoryBytes} bytes asignados / ${memoryTotalBytes} bytes físicos`,
    'cluster/resources + node/status', 'Las asignaciones visibles de memoria superan la RAM del host.',
    'Contrastar huéspedes simultáneos, memoria disponible, ballooning y swap.', [], 'calculated'));
  const storage = request ? await section(client.read('storageStatus', { node, storage: request.storage }, signal,
    projection(storageStatus)).then(row => ({ storage: request.storage, ...row }))) : undefined;
  let estimate;
  if (request) {
    const memoryFits = memoryHeadroomBytes === undefined ? undefined : request.memoryMiB * 1024 ** 2 <= memoryHeadroomBytes;
    const cpuFits = nominalCpu !== undefined && nominalCpu > 0 && allocation.data &&
      allocation.data.liveVcpuReported === allocation.data.liveTotal
      ? allocation.data.liveVcpus + request.vcpus <= nominalCpu : undefined;
    const storageFits = storage?.data?.active === false || storage?.data?.enabled === false ? false
      : storage?.data?.avail !== undefined && storage.data.total !== undefined
        ? request.diskGiB * 1024 ** 3 <= storage.data.avail - storage.data.total * reserve : undefined;
    const checks = [memoryFits, cpuFits, storageFits];
    estimate = { memoryFits, cpuFits, storageFits, result: checks.includes(false) ? 'exceeds_model'
      : checks.every(value => value === true) ? 'within_model' : 'unknown' };
  }
  return { node, status, nominalCpu, memoryTotalBytes, memoryAvailableBytes, memoryHeadroomBytes, allocation, request,
    storage, estimate, reservePct, findings, assumptions: [
      'La RAM disponible se toma de la estimación del kernel y se descuenta una reserva sobre la RAM total.',
      'La estimación de CPU suma la asignación de invitados visibles cuyo estado no es detenido y exige un modelo 1:1 con CPU lógicas.',
      'El disco se evalúa solo en el storage solicitado y descuenta una reserva sobre su capacidad.',
      'La estimación es instantánea. Contrastar el historial y requisitos de I/O antes de aprovisionar.',
    ] };
}

const delta = z.object({ name: z.string(), unit: z.string(), meanDelta: z.number(), p95Delta: z.number(), maxDelta: z.number() });
export const compareInput = z.strictObject({ ...guestArgs, timeframe, cf: rrdArgs.cf.default('AVERAGE') });
export const compareOutput = z.object({ ...guestArgs, timeframe, cf: rrdArgs.cf,
  previous: metricsOutput, current: metricsOutput, differences: z.array(delta), limitations: z.array(z.string()) });
export async function compareGuest(client: ProxmoxClient, args: z.output<typeof compareInput>, signal: AbortSignal) {
  const raw = await client.read('guestMetrics', args, signal, projectRrd);
  const end = Math.max(0, ...raw.map(row => row.time ?? 0));
  const half = window[args.timeframe] / 2;
  const cut = end - half;
  const previous = parse(metricsOutput, summarize(raw.filter(row => (row.time ?? 0) > end - 2 * half && (row.time ?? 0) <= cut),
    'guest', args.timeframe, args.cf));
  const current = parse(metricsOutput, summarize(raw.filter(row => (row.time ?? 0) > cut), 'guest', args.timeframe, args.cf));
  previous.windowCoveragePct = Math.min(100, previous.windowCoveragePct * 2);
  current.windowCoveragePct = Math.min(100, current.windowCoveragePct * 2);
  const differences = current.metrics.flatMap(metric => {
    const baseline = previous.metrics.find(value => value.name === metric.name);
    if (!baseline || previous.stepSeconds !== current.stepSeconds || !enough(previous, baseline) || !enough(current, metric)) return [];
    const diff = (a: number, b: number) => Number((a - b).toFixed(3));
    return [{ name: metric.name, unit: metric.unit, meanDelta: diff(metric.mean, baseline.mean),
      p95Delta: diff(metric.p95, baseline.p95), maxDelta: diff(metric.max, baseline.max) }];
  });
  return { ...args, previous, current, differences, limitations: [
    'Compara dos mitades temporales del mismo RRD, con igual consolidación y resolución estimada.',
    'Las diferencias se omiten cuando falta cobertura suficiente en alguna mitad.', 'La ventana mensual se aproxima a 30 días.',
  ] };
}
