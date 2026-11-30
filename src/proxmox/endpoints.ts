import { z } from 'zod';

export const node = z.string().max(63).regex(/^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/);
export const vmid = z.number().int().min(100).max(999999999);
export const guestType = z.enum(['lxc', 'qemu']);
export const timeframe = z.enum(['day', 'week', 'month']);
export const cf = z.enum(['AVERAGE', 'MAX']);
export const resourceType = z.enum(['vm', 'node', 'storage', 'sdn']);
export const limit = z.number().int().min(1).max(50);
export const MAX_OFFSET = 10000;
export const offset = z.number().int().min(0).max(MAX_OFFSET);

export const nodeArgs = { node };
export const auditName = z.string().max(64).regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/);
export const vnet = auditName.max(8);
export const firewallTargets = [
  z.strictObject({ scope: z.literal('datacenter') }),
  z.strictObject({ scope: z.literal('node'), node }),
  z.strictObject({ scope: z.literal('vnet'), vnet }),
  z.strictObject({ scope: z.literal('lxc'), node, vmid }),
  z.strictObject({ scope: z.literal('qemu'), node, vmid }),
] as const;
export const firewallTarget = z.discriminatedUnion('scope', firewallTargets);
export type FirewallTarget = z.infer<typeof firewallTarget>;
export const guestArgs = { ...nodeArgs, type: guestType, vmid };
export const rrdArgs = { timeframe, cf };
export const taskArgs = {
  ...nodeArgs, limit: z.int().min(1).max(51), start: offset, typefilter: z.literal('vzdump').optional(),
};

type Route = { path: string; query?: Record<string, string> };
function route<S extends z.ZodType>(schema: S, build: (args: z.output<S>) => Route) {
  return (input: unknown) => {
    const parsed = schema.safeParse(input);
    if (!parsed.success) throw new EndpointError();
    return build(parsed.data);
  };
}

const nodePath = (args: { node: string }) => `/nodes/${args.node}`;
const guestPath = (args: z.infer<typeof guestSchema>) => `${nodePath(args)}/${args.type}/${args.vmid}`;
const nodeSchema = z.strictObject(nodeArgs);
const guestSchema = z.strictObject(guestArgs);
const empty = z.strictObject({});
const view = z.enum(['running', 'pending']);
const sdnView = z.strictObject({ view });
const sdnQuery = (args: { view: z.infer<typeof view> }): Record<string, string> => ({ [args.view]: '1' });
function firewallPath(target: FirewallTarget) {
  switch (target.scope) {
    case 'datacenter': return '/cluster/firewall';
    case 'node': return nodePath(target) + '/firewall';
    case 'vnet': return '/cluster/sdn/vnets/' + target.vnet + '/firewall';
    default: return guestPath({ ...target, type: target.scope }) + '/firewall';
  }
}
const firewallReferences = z.discriminatedUnion('scope', [firewallTargets[0], firewallTargets[3], firewallTargets[4]]);
const ipsetTarget = z.discriminatedUnion('scope', [
  firewallTargets[0].extend({ name: auditName }),
  firewallTargets[3].extend({ name: auditName }),
  firewallTargets[4].extend({ name: auditName }),
]);

const nodeRoute = (path: string) => route(nodeSchema, args => ({ path: nodePath(args) + path }));
const clusterRoute = (path: string) => route(empty, () => ({ path }));
const storageArgs = { node, storage: auditName };
const storagePath = (args: z.infer<typeof storageSchema>) => nodePath(args) + '/storage/' + args.storage;
const storageSchema = z.strictObject(storageArgs);
export const device = z.string().max(64).regex(/^\/dev\/(?:sd[a-z]+|hd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+|mmcblk\d+)$/);

const routes = {
  disks: nodeRoute('/disks/list'),
  smart: route(z.strictObject({ node, disk: device }), args => ({
    path: nodePath(args) + '/disks/smart', query: { disk: args.disk },
  })),
  zfs: nodeRoute('/disks/zfs'),
  zfsPool: route(z.strictObject({ node, pool: auditName }), args => ({ path: nodePath(args) + '/disks/zfs/' + args.pool })),
  lvm: nodeRoute('/disks/lvm'),
  lvmThin: nodeRoute('/disks/lvmthin'),
  storageStatus: route(storageSchema, args => ({ path: storagePath(args) + '/status' })),
  storageMetrics: route(z.strictObject({ ...storageArgs, ...rrdArgs }), args => ({
    path: storagePath(args) + '/rrddata', query: { timeframe: args.timeframe, cf: args.cf },
  })),
  storageDefinitions: clusterRoute('/storage'),
  backupContent: route(storageSchema, args => ({
    path: storagePath(args) + '/content', query: { content: 'backup' },
  })),
  backupJob: route(z.strictObject({ id: z.string().max(128).regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/) }), args => ({ path: '/cluster/backup/' + args.id })),
  backupVolumes: route(z.strictObject({ id: z.string().max(128).regex(/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/) }), args => ({ path: '/cluster/backup/' + args.id + '/included_volumes' })),
  notBackedUp: clusterRoute('/cluster/backup-info/not-backed-up'),
  services: nodeRoute('/services'),
  version: clusterRoute('/version'),
  packages: nodeRoute('/apt/versions'),
  repositories: nodeRoute('/apt/repositories'),
  exporters: clusterRoute('/cluster/metrics/server'),
  permissions: clusterRoute('/access/permissions'),
  fabrics: route(empty, () => ({ path: '/cluster/sdn/fabrics/all', query: { running: '1' } })),
  interfaces: route(nodeSchema, args => ({ path: nodePath(args) + '/network', query: { type: 'include_sdn' } })),
  sdnZones: route(sdnView, args => ({ path: '/cluster/sdn/zones', query: sdnQuery(args) })),
  sdnVnets: route(sdnView, args => ({ path: '/cluster/sdn/vnets', query: sdnQuery(args) })),
  sdnSubnets: route(z.strictObject({ view, vnet }), args => ({
    path: '/cluster/sdn/vnets/' + args.vnet + '/subnets', query: sdnQuery(args),
  })),
  bridgePorts: route(z.strictObject({ node, zone: auditName }), args => ({
    path: nodePath(args) + '/sdn/zones/' + args.zone + '/bridges',
  })),
  firewallOptions: route(firewallTarget, args => ({ path: firewallPath(args) + '/options' })),
  firewallRules: route(firewallTarget, args => ({ path: firewallPath(args) + '/rules' })),
  firewallAliases: route(firewallReferences, args => ({ path: firewallPath(args) + '/aliases' })),
  firewallIpsets: route(firewallReferences, args => ({ path: firewallPath(args) + '/ipset' })),
  firewallIpsetEntries: route(ipsetTarget, args => ({ path: firewallPath(args) + '/ipset/' + args.name })),
  firewallGroups: route(empty, () => ({ path: '/cluster/firewall/groups' })),
  firewallGroupRules: route(z.strictObject({ name: auditName }), args => ({ path: '/cluster/firewall/groups/' + args.name })),
  nodes: route(empty, () => ({ path: '/nodes' })),
  nodeStatus: route(nodeSchema, args => ({ path: `${nodePath(args)}/status` })),
  nodeMetrics: route(z.strictObject({ ...nodeArgs, ...rrdArgs }), args => ({
    path: `${nodePath(args)}/rrddata`, query: { timeframe: args.timeframe, cf: args.cf },
  })),
  containers: route(nodeSchema, args => ({ path: `${nodePath(args)}/lxc` })),
  vms: route(nodeSchema, args => ({ path: `${nodePath(args)}/qemu` })),
  guestConfig: route(guestSchema, args => ({ path: `${guestPath(args)}/config`, query: { current: '1' } })),
  guestStatus: route(guestSchema, args => ({ path: `${guestPath(args)}/status/current` })),
  guestMetrics: route(z.strictObject({ ...guestArgs, ...rrdArgs }), args => ({
    path: `${guestPath(args)}/rrddata`, query: { timeframe: args.timeframe, cf: args.cf },
  })),
  storage: route(nodeSchema, args => ({ path: `${nodePath(args)}/storage` })),
  backupJobs: route(empty, () => ({ path: '/cluster/backup' })),
  tasks: route(z.strictObject(taskArgs), args => ({
    path: `${nodePath(args)}/tasks`,
    query: {
      limit: String(args.limit), start: String(args.start),
      ...(args.typefilter ? { typefilter: args.typefilter } : {}),
    },
  })),
  snapshots: route(guestSchema, args => ({ path: `${guestPath(args)}/snapshot` })),
  resources: route(z.strictObject({ type: resourceType.optional() }), args => ({
    path: '/cluster/resources', query: args.type ? { type: args.type } : undefined,
  })),
} as const;

export type Endpoint = keyof typeof routes;
export class EndpointError extends Error {}

export function buildUrl(origin: string, endpoint: Endpoint, args: unknown): URL {
  if (typeof endpoint !== 'string' || !Object.hasOwn(routes, endpoint)) throw new EndpointError();
  const { path, query } = routes[endpoint](args);
  const url = new URL('/api2/json' + path, origin);
  url.search = new URLSearchParams(query).toString();
  return url;
}
