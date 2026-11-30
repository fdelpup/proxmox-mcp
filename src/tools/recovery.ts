import { z } from 'zod';
import type { ProxmoxClient } from '../proxmox/client.js';
import { auditName, guestType, node, vmid } from '../proxmox/endpoints.js';
import { backupRow, nodeStatus, number, page, pageSchema, parse, projectSnapshots, projectTask, projection, resourceRow,
  rowProjection, snapshotRow, storageRow, taskRow } from '../proxmox/schemas.js';
import { section, sectionSchema, sectionsPaging } from './audit-data.js';
import { assess, finding } from './findings.js';

const safeName = auditName.optional().catch(undefined);
const safeVersion = z.string().max(128).regex(/^[A-Za-z0-9+_.:~/-]+$/).optional().catch(undefined);
const taskWithDuration = taskRow.extend({ durationSeconds: number.optional() });
const taskList = (raw: unknown) => parse(z.array(z.unknown()), raw).map(value => {
  const task = projectTask(value);
  return { ...task, durationSeconds: task.endtime !== undefined && task.endtime >= task.starttime
    ? task.endtime - task.starttime : undefined };
});
const guest = z.object({ vmid, type: guestType, status: resourceRow.shape.status, template: resourceRow.shape.template });
const volumeRows = z.object({ children: z.array(z.object({ id: vmid, children: z.array(z.object({
  id: z.string().max(32).regex(/^(?:\d{3,9}:)?[a-z][a-z0-9_-]{0,20}$/), included: z.boolean(),
  kind: z.enum(['bind_or_device', 'volume']).optional(),
})).optional() })) });
function projectVolumes(raw: unknown) {
  const container = parse(z.object({ children: z.array(z.object({ id: vmid, children: z.array(z.unknown()).optional() })) }), raw);
  return parse(volumeRows, { children: container.children.map(row => ({ id: row.id, children: row.children?.map(item => {
    const volume = parse(z.object({ id: z.string(), included: z.union([z.boolean(), z.literal(0), z.literal(1)]),
      name: z.string().optional() }), item);
    return { id: volume.id, included: Boolean(volume.included),
      kind: volume.name === undefined ? undefined : volume.name.startsWith('/') ? 'bind_or_device' : 'volume' };
  }) })) });
}
const outside = z.object({ vmid, node: safeName, type: guestType.optional().catch(undefined) });
function projectOutside(raw: unknown) {
  return parse(z.array(z.object({ vmid: vmid.optional(), id: vmid.optional(), node: safeName,
    type: guestType.optional().catch(undefined) })), raw).flatMap(row => {
    const id = row.vmid ?? row.id;
    return id === undefined ? [] : [{ vmid: id, node: row.node, type: row.type }];
  });
}
const file = z.object({ vmid: vmid.optional().catch(undefined), size: number.optional().catch(undefined),
  ctime: number.optional().catch(undefined), format: safeName, verified: z.literal('not_verified').optional() });
function projectBackupFiles(raw: unknown) {
  return parse(z.array(file.extend({ volid: z.string().max(512).optional() })), raw).map(({ volid, vmid: id, ...row }) => ({
    ...row, vmid: id ?? vmid.safeParse(Number(volid?.match(/(?:^|[/:])(?:vzdump-(?:lxc|qemu)-|(?:ct|vm)\/)(\d{3,9})(?:[-/]|$)/)?.[1])).data,
  }));
}
const excludedMount = z.object({ key: z.string(), kind: z.enum(['bind', 'device', 'volume']) });
function excludedMounts(raw: unknown) {
  const config = parse(z.record(z.string(), z.unknown()), raw);
  return Object.entries(config).flatMap(([key, value]) => {
    if (!/^(?:mp|virtio|scsi|sata|ide)\d{1,3}$/.test(key) || typeof value !== 'string' || value.length > 4096) return [];
    const [spec, ...options] = value.split(',');
    const volume = spec?.replace(/^(?:volume|file)=/, '') ?? '';
    const kind = volume.startsWith('/dev/') ? 'device' : volume.startsWith('/') ? 'bind' : 'volume';
    const excluded = kind !== 'volume' || options.includes('backup=0') || (key.startsWith('mp') && !options.includes('backup=1'));
    return excluded ? [parse(excludedMount, { key, kind })] : [];
  });
}
const coverage = guest.extend({
  includedInEnabledJobs: z.array(z.string()), configuredCoverage: z.enum(['included', 'outside', 'unknown']),
  recordedSuccessfulExecutions: z.int().optional(), visibleFiles: z.int(), copyEvidence: z.enum(['visible', 'not_verified']),
  integrity: z.literal('not_verified'), restoration: z.literal('not_verified'),
  excludedMounts: sectionSchema(z.array(excludedMount)).optional(),
  snapshots: sectionSchema(pageSchema(snapshotRow)).optional(),
});
export const backupInput = z.strictObject({ node, ...sectionsPaging,
  detail: z.enum(['summary', 'detailed']).default('summary') });
export const backupOutput = z.object({ node, guests: sectionSchema(pageSchema(coverage)),
  jobs: sectionSchema(pageSchema(backupRow)), volumes: z.array(z.object({ job: z.string(), definition: sectionSchema(backupRow).optional(),
    result: sectionSchema(pageSchema(volumeRows.shape.children.element)) })),
  outside: sectionSchema(pageSchema(outside)), executions: sectionSchema(pageSchema(taskWithDuration)),
  contentInventory: sectionSchema(pageSchema(storageRow)),
  content: z.array(z.object({ storage: auditName, result: sectionSchema(pageSchema(file)) })),
  findings: z.array(finding), limitations: z.array(z.string()) });

export async function readBackup(client: ProxmoxClient, args: z.output<typeof backupInput>, signal: AbortSignal) {
  const { node, offset, limit } = args;
  const detailed = args.detail === 'detailed';
  const paginate = <T>(rows: T[]) => page(rows, offset, limit);
  const jobs = await section(client.read('backupJobs', {}, signal, rowProjection(backupRow)).then(rows =>
    paginate(rows.sort((a, b) => a.id.localeCompare(b.id)))));
  const outside = await section(client.read('notBackedUp', {}, signal, projectOutside));
  const inventory = await section(client.read('resources', { type: 'vm' }, signal, rowProjection(resourceRow))
    .then(rows => paginate(rows.flatMap(row => {
      const type = guestType.safeParse(row.type);
      return row.node === node && row.vmid !== undefined && type.success ? [{ vmid: row.vmid, type: type.data,
        status: row.status, template: row.template }] : [];
    }).sort((a, b) => a.vmid - b.vmid))));
  const executions = await section(client.read('tasks', { node, start: 0, limit: 51, typefilter: 'vzdump' },
    signal, taskList).then(rows => page(rows, 0, 50)));
  const contentInventory = await section(client.read('storage', { node }, signal, rowProjection(storageRow))
    .then(rows => paginate(rows.filter(row => row.active !== false && row.enabled !== false &&
      row.content?.split(',').includes('backup')).sort((a, b) => a.storage.localeCompare(b.storage)))));
  const volumes = [];
  const content = [];
  const memberships = new Map<number, string[]>();
  const findings: z.output<typeof finding>[] = [];
  for (const job of jobs.data?.items ?? []) {
    const result = await section(client.read('backupVolumes', { id: job.id }, signal, projectVolumes));
    const definition = detailed ? await section(client.read('backupJob', { id: job.id }, signal, projection(backupRow))) : undefined;
    volumes.push({ job: job.id, definition, result: result.data ? { data: page(result.data.children, 0, 50) } : { error: result.error } });
    if (!job.enabled) continue;
    const ids = new Set(result.data?.children.map(row => row.id) ?? []);
    // Explicit VMIDs can corroborate membership when volume details are restricted.
    if (!result.data && !job.pool && !job.all && (!job.node || job.node === node)) {
      const explicit = String(job.vmid ?? '').split(/[, ]+/).map(Number);
      const excluded = String(job.exclude ?? '').split(/[, ]+/).map(Number);
      for (const id of explicit) if (vmid.safeParse(id).success && !excluded.includes(id)) ids.add(id);
    }
    for (const id of ids) memberships.set(id, [...(memberships.get(id) ?? []), job.id]);
  }
  const visible = new Map<number, number>();
  for (const row of contentInventory.data?.items ?? []) {
    const result = await section(client.read('backupContent', { node, storage: row.storage }, signal, projectBackupFiles));
    content.push({ storage: row.storage, result: result.data ? { data: page(result.data, 0, limit) } : { error: result.error } });
    for (const file of result.data ?? []) if (file.vmid !== undefined) visible.set(file.vmid, (visible.get(file.vmid) ?? 0) + 1);
  }
  const items = [];
  for (const row of inventory.data?.items ?? []) {
    const { vmid, type, status, template } = row;
    const includedInEnabledJobs = memberships.get(vmid) ?? [];
    const configuredCoverage = includedInEnabledJobs.length ? 'included'
      : outside.data?.some(row => row.vmid === vmid) ? 'outside' : 'unknown';
    const recordedSuccessfulExecutions = executions.data?.items.filter(row => row.vmid === vmid && row.outcome === 'ok').length;
    const visibleFiles = visible.get(vmid) ?? 0;
    const excludedMountsResult = detailed ? await section(client.read('guestConfig', { node, type, vmid }, signal, excludedMounts)) : undefined;
    const snapshots = detailed ? await section(client.read('snapshots', { node, type, vmid }, signal, projectSnapshots)
      .then(rows => page(rows, 0, limit))) : undefined;
    if (configuredCoverage === 'outside' && status === 'running' && !template) {
      findings.push(assess('backup', 'active-outside-schedule', type + '/' + vmid, 'high', 'running + not-backed-up',
        'backup-info/not-backed-up', 'El invitado activo figura fuera de la cobertura configurada.',
        'Confirmar una política de respaldo y una restauración de prueba.'));
    }
    for (const mount of excludedMountsResult?.data ?? []) {
      if (mount.kind === 'volume' && !includedInEnabledJobs.length) continue;
      findings.push(assess('backup', 'excluded-mount', type + '/' + vmid + '/' + mount.key,
        mount.kind === 'volume' ? 'medium' : 'high', mount.kind, 'guest/config',
        'La configuración del volumen queda fuera del respaldo habitual de Proxmox.',
        'Verificar una copia independiente y una recuperación de los datos.'));
    }
    items.push({ vmid, type, status, template, includedInEnabledJobs, configuredCoverage, recordedSuccessfulExecutions,
      visibleFiles, copyEvidence: visibleFiles ? 'visible' : 'not_verified', integrity: 'not_verified',
      restoration: 'not_verified', excludedMounts: excludedMountsResult, snapshots });
  }
  return { node, jobs, volumes, contentInventory, content, outside: outside.data ? { data: paginate(outside.data) } : outside,
    executions, guests: inventory.data ? { data: { ...inventory.data, items } } : inventory, findings,
    limitations: ['Una lista de archivos vacía o restringida deja la existencia de copias sin verificar.',
      'El historial muestra hasta 50 tareas de este nodo. Las ejecuciones sin VMID no prueban el resultado individual.',
      'Los snapshots y la redundancia ZFS requieren copias independientes. La integridad y la restauración quedan sin verificar.',
      'El detalle añade volúmenes excluidos por configuración y snapshots. Las exclusiones de invitados detenidos requieren contexto.'] };
}

const serviceRow = z.object({ service: auditName, name: safeName, state: safeName,
  'active-state': safeName, 'unit-state': safeName });
const versionRow = z.object({ version: safeVersion, release: safeVersion, repoid: safeVersion });
const packageRow = z.object({ Package: auditName, Version: safeVersion, OldVersion: safeVersion });
const aptName = z.string().max(128).regex(/^[A-Za-z0-9+_.~/-]+$/);
const aptNames = z.preprocess(value => Array.isArray(value) ? value.filter(name => aptName.safeParse(name).success) : value,
  z.array(aptName)).optional();
const repositories = z.object({ files: z.array(z.object({ repositories: z.array(z.object({
  Enabled: z.union([z.boolean(), z.literal(0), z.literal(1)]).optional(),
  Suites: aptNames, Components: aptNames,
  Types: z.array(z.enum(['deb', 'deb-src'])).optional(),
})) })), errors: z.int() });
function projectRepositories(raw: unknown) {
  const value = parse(z.object({ files: repositories.shape.files, errors: z.array(z.unknown()).optional() }), raw);
  return { files: value.files, errors: value.errors?.length ?? 0 };
}
const exporter = z.object({ id: auditName, type: safeName, disable: z.union([z.boolean(), z.literal(0), z.literal(1)]).optional() });
export const servicesInput = z.strictObject({ node, ...sectionsPaging,
  detail: z.enum(['summary', 'detailed']).default('summary') });
export const servicesOutput = z.object({ node, services: sectionSchema(pageSchema(serviceRow)),
  version: sectionSchema(versionRow), kernel: sectionSchema(z.object({ release: safeVersion, description: nodeStatus.shape.kversion })),
  packages: sectionSchema(pageSchema(packageRow)).optional(), repositories: sectionSchema(repositories).optional(),
  exporters: sectionSchema(pageSchema(exporter)), tasks: sectionSchema(pageSchema(taskWithDuration)),
  findings: z.array(finding), limitations: z.array(z.string()) });

export async function readServices(client: ProxmoxClient, args: z.output<typeof servicesInput>, signal: AbortSignal) {
  const { node, offset, limit, detail } = args;
  const paginate = <T>(rows: T[]) => page(rows, offset, limit);
  const services = await section(client.read('services', { node }, signal, rowProjection(serviceRow)).then(paginate));
  const version = await section(client.read('version', {}, signal, projection(versionRow)));
  const kernel = await section(client.read('nodeStatus', { node }, signal, projection(nodeStatus)).then(data =>
    ({ release: data['current-kernel']?.release, description: data.kversion })));
  const exporters = await section(client.read('exporters', {}, signal, rowProjection(exporter)).then(paginate));
  const tasks = await section(client.read('tasks', { node, start: offset, limit: limit + 1 }, signal, taskList)
    .then(rows => page(rows, 0, limit, offset)));
  const packages = detail === 'detailed' ? await section(client.read('packages', { node }, signal, rowProjection(packageRow)).then(paginate)) : undefined;
  const apt = detail === 'detailed' ? await section(client.read('repositories', { node }, signal, projectRepositories)) : undefined;
  const findings: z.output<typeof finding>[] = [];
  for (const row of services.data?.items ?? []) {
    if (row.state === 'failed' || row['active-state'] === 'failed') findings.push(assess('maintenance', 'service-failed', row.service,
      'medium', 'failed', 'services', 'Systemd informa un fallo del servicio.', 'Revisar el servicio y sus dependencias.'));
  }
  const failed = tasks.data?.items.filter(row => row.outcome === 'failed') ?? [];
  if (failed.length) findings.push(assess('maintenance', 'failed-tasks', node, 'medium', String(failed.length),
    'tasks', 'La página de tareas contiene fallos registrados.', 'Revisar las tareas por tipo y fecha.'));
  return { node, services, version, kernel, exporters, tasks, packages, repositories: apt, findings,
    limitations: ['Syslog, journal, historial APT y lista de actualizaciones sin cobertura con el token de referencia.',
      'Se omiten URIs, opciones de autenticación, rutas y logs.'] };
}
