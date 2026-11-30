import { isIP } from 'node:net';
import { assess, finding } from './findings.js';
import { z } from 'zod';
import { errorCode, safeError, type ErrorCode, type ProxmoxClient } from '../proxmox/client.js';
import { auditName, vnet, vmid, guestType, node, limit, offset, firewallTarget } from '../proxmox/endpoints.js';
import { guestRow as guestInventoryRow, page, pageSchema, parse, projection, rowProjection } from '../proxmox/schemas.js';

export function sectionSchema<S extends z.ZodType>(schema: S) {
  return z.union([z.object({ data: schema }), z.object({ error: errorCode })]);
}

type Section<T> = { data: T; error?: never } | { error: ErrorCode; data?: never };

export async function section<T>(work: Promise<T>): Promise<Section<T>> {
  try {
    return { data: await work };
  } catch (error) {
    return { error: safeError(error).code };
  }
}

export function dataOf<T>(value?: { data: T } | { error: ErrorCode }): T | undefined {
  return value && 'data' in value ? value.data : undefined;
}

export const sectionsPaging = { limit: limit.max(12).default(10), offset: offset.default(0) };
export const topologyInput = z.strictObject({ node, ...sectionsPaging,
  detail: z.enum(['summary', 'detailed']).default('summary') });

const bool = z.preprocess(value => value === 0 || value === '0' ? false :
  value === 1 || value === '1' ? true : value, z.boolean());
const flag = bool.optional().catch(undefined);
const name = auditName.optional().catch(undefined);
const tag = z.int().min(0).max(16777215).optional().catch(undefined);
const mtu = z.int().positive().max(65536).optional().catch(undefined);
const ip = z.string().max(45).refine(value => isIP(value) !== 0);
const cidr = z.string().max(50).refine(value => {
  const [address, prefix, extra] = value.split('/');
  const version = isIP(address ?? '');
  return version !== 0 && extra === undefined &&
    (prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= (version === 4 ? 32 : 128)));
});
const mac = z.string().regex(/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i).optional().catch(undefined);
const ifaces = z.string().max(1024).regex(/^[a-z0-9_. -]+$/i).optional().catch(undefined);
const interfaceRow = z.object({
  iface: auditName, type: auditName, active: flag, exists: flag, mtu, bridge_ports: ifaces,
  bridge_vlan_aware: flag, 'vlan-id': tag, 'vlan-raw-device': name, bond_slaves: ifaces, slaves: ifaces, zone: name,
  cidr: cidr.optional().catch(undefined), cidr6: cidr.optional().catch(undefined),
  gateway: ip.optional().catch(undefined), gateway6: ip.optional().catch(undefined),
});
const pendingState = z.enum(['new', 'changed', 'deleted']).optional().catch(undefined);
const zoneFields = z.object({ type: auditName, nodes: z.string().max(512).regex(/^[a-z0-9_, -]+$/i).optional().catch(undefined),
  bridge: name, mtu, 'dedicated-vrf': flag });
const vnetFields = z.object({ zone: auditName, tag, vlanaware: flag, 'isolate-ports': flag });
const subnetFields = z.object({ vnet: name, gateway: ip.optional().catch(undefined), snat: flag,
  cidr: cidr.optional().catch(undefined) });
const zoneRow = zoneFields.extend({ zone: auditName, state: pendingState, pending: zoneFields.partial().optional() });
const vnetRow = vnetFields.extend({ vnet, state: pendingState, pending: vnetFields.partial().optional() });
const subnetRow = subnetFields.extend({ subnet: z.string().max(120).regex(/^[A-Za-z0-9_.:-]+$/),
  state: pendingState, pending: subnetFields.optional() });
const port = z.object({ name: auditName, vmid: vmid.optional().catch(undefined), index: z.coerce.string().regex(/^\d{1,3}$/).optional().catch(undefined),
  primary_vlan: tag, vlans: z.array(z.string().regex(/^\d{1,4}(?:-\d{1,4})?$/)).max(40).optional().catch(undefined) });
const bridgeInput = z.object({ name: auditName, vlan_filtering: flag, ports: z.array(port) });
const bridgeRow = bridgeInput.extend({ ports: z.array(port).max(40), portsTruncated: z.boolean() });
const guestStatus = z.enum(['running', 'stopped', 'paused']).optional().catch(undefined);
const guest = z.object({ vmid, type: guestType, status: guestStatus });
const nic = z.object({
  id: z.string().regex(/^net\d{1,3}$/), bridge: name, vlan: tag, mac,
  firewall: flag, ipv4: cidr.optional().catch(undefined), ipv6: cidr.optional().catch(undefined),
  ipv4Evidence: z.enum(['configured', 'unknown']), ipv6Evidence: z.enum(['configured', 'unknown']),
  association: z.enum(['vnet', 'bridge', 'not_listed', 'unknown']),
});
function properties(value: string) {
  return new Map(value.split(',').flatMap(part => {
    const separator = part.indexOf('=');
    return separator > 0 ? [[part.slice(0, separator), part.slice(separator + 1)]] : [];
  }));
}
function projectNics(raw: unknown) {
  const config = parse(z.record(z.string(), z.unknown()), raw);
  const entries = Object.entries(config).filter(([key]) => /^net\d{1,3}$/.test(key));
  const items = entries.slice(0, 32).map(([id, value]) => {
    const fields = properties(parse(z.string().min(1).max(4096), value));
    const bridge = name.parse(fields.get('bridge'));
    const cloud = config['ipconfig' + id.slice(3)];
    const cloudFields = typeof cloud === 'string' && cloud.length <= 512 ? properties(cloud) : new Map();
    const ipv4 = cidr.safeParse(fields.get('ip') ?? cloudFields.get('ip')).data;
    const ipv6 = cidr.safeParse(fields.get('ip6') ?? cloudFields.get('ip6')).data;
    const hardware = fields.get('hwaddr') ?? [...fields].find(([key]) =>
      ['virtio', 'e1000', 'e1000e', 'rtl8139', 'vmxnet3', 'ne2k_pci', 'pcnet'].includes(key))?.[1];
    return parse(nic, { id, bridge, ipv4, ipv6, ipv4Evidence: ipv4 ? 'configured' : 'unknown',
      ipv6Evidence: ipv6 ? 'configured' : 'unknown', mac: hardware, firewall: fields.get('firewall'),
      vlan: fields.has('tag') ? Number(fields.get('tag')) : undefined,
      association: 'unknown' });
  });
  return { items, truncated: entries.length > 32 };
}
const guestRow = guest.extend({ nics: sectionSchema(z.array(nic).max(32)).optional(), nicsTruncated: z.boolean() });
const subnetPage = sectionSchema(pageSchema(subnetRow));
const fabric = z.object({ id: auditName, protocol: name });
const fabricNode = z.object({ id: name, node: name, fabric_id: name });
const fabricInventory = z.object({ fabrics: z.array(fabric), nodes: z.array(fabricNode) });
const topology = {
  fabrics: sectionSchema(z.object({ fabrics: pageSchema(fabric), nodes: pageSchema(fabricNode) })).optional(),
  interfaces: sectionSchema(pageSchema(interfaceRow)),
  runningZones: sectionSchema(pageSchema(zoneRow)), pendingZones: sectionSchema(pageSchema(zoneRow)),
  runningVnets: sectionSchema(pageSchema(vnetRow)), pendingVnets: sectionSchema(pageSchema(vnetRow)),
  bridges: z.array(z.object({ zone: auditName, result: sectionSchema(pageSchema(bridgeRow)) })).max(13),
  subnets: z.array(z.object({ vnet, running: subnetPage, pending: subnetPage })).max(24),
  guests: sectionSchema(pageSchema(guestRow)),
};
export const topologyOutput = z.object({
  node, detail: topologyInput.shape.detail, offset, limit: sectionsPaging.limit,
  counts: z.object({ interfaces: z.int().optional(), runningZones: z.int().optional(),
    runningVnets: z.int().optional(), guests: z.int().optional(), pendingChangesOnPage: z.int() }),
  inventory: z.object({ lxc: sectionSchema(z.int()), qemu: sectionSchema(z.int()) }),
  truncated: z.boolean(), sections: z.object(topology).optional(),
});

const hasChange = (row: { state?: string | undefined; pending?: object | undefined }) =>
  row.state !== undefined || Object.keys(row.pending ?? {}).length > 0;
export async function readTopology(client: ProxmoxClient, args: z.output<typeof topologyInput>, signal: AbortSignal) {
  const { node, offset, limit, detail } = args;
  const list = async <S extends z.ZodType>(endpoint: Parameters<ProxmoxClient['read']>[0], params: unknown, schema: S) =>
    client.read(endpoint, params, signal, rowProjection(schema));
  const sorted = <T>(items: T[], key: (item: T) => string) => items.sort((a, b) => key(a).localeCompare(key(b)));
  const paginate = <T>(result: Section<T[]>) =>
    result.error === undefined ? { data: page(result.data, offset, limit) } : { error: result.error };
  const interfaceList = await section(list('interfaces', { node }, interfaceRow).then(rows => sorted(rows, x => x.iface)));
  const zoneList = await section(list('sdnZones', { view: 'running' }, zoneRow).then(rows => sorted(rows, x => x.zone)));
  const vnetList = await section(list('sdnVnets', { view: 'running' }, vnetRow).then(rows => sorted(rows, x => x.vnet)));
  const interfaces = paginate(interfaceList);
  const runningZones = paginate(zoneList);
  const runningVnets = paginate(vnetList);
  const pendingZones = paginate(await section(list('sdnZones', { view: 'pending' }, zoneRow).then(rows => sorted(rows, x => x.zone))));
  const pendingVnets = paginate(await section(list('sdnVnets', { view: 'pending' }, vnetRow).then(rows => sorted(rows, x => x.vnet))));
  const lxc = await section(list('containers', { node }, guestInventoryRow));
  const qemu = await section(list('vms', { node }, guestInventoryRow));
  const visibleGuests = [...(lxc.data ?? []).map(({ vmid, status }) => ({ vmid, status, type: 'lxc' as const })),
    ...(qemu.data ?? []).map(({ vmid, status }) => ({ vmid, status, type: 'qemu' as const }))].sort((a, b) => a.vmid - b.vmid || a.type.localeCompare(b.type));
  const guestPage = page(visibleGuests, offset, limit);
  const bridges: z.input<typeof topology.bridges> = [];
  const subnets: z.input<typeof topology.subnets> = [];
  const guestItems: z.output<typeof guestRow>[] = [];
  const zoneNames = [...new Set([...(offset === 0 ? ['localnetwork'] : []), ...(runningZones.data?.items.map(x => x.zone) ?? [])])];
  for (const zone of detail === 'detailed' ? zoneNames : []) {
    const result = await section(list('bridgePorts', { node, zone }, bridgeInput).then(rows =>
      page(rows.map(row => ({ ...row, ports: row.ports.slice(0, 40), portsTruncated: row.ports.length > 40 })), 0, limit)));
    bridges.push({ zone, result });
  }
  const runningNames = new Set(vnetList.data?.map(x => x.vnet) ?? []);
  const interfaceNames = new Set(interfaceList.data?.filter(x => ['bridge', 'OVSBridge', 'vnet'].includes(x.type)).map(x => x.iface) ?? []);
  const vnetNames = [...new Set([...(runningVnets.data?.items ?? []), ...(pendingVnets.data?.items ?? [])].map(x => x.vnet))];
  for (const vnet of vnetNames) {
    const running = runningNames.has(vnet) || !vnetList.data
      ? await section(list('sdnSubnets', { view: 'running', vnet }, subnetRow).then(rows => page(rows, 0, limit)))
      : { data: page([], 0, limit) };
    const pending = await section(list('sdnSubnets', { view: 'pending', vnet }, subnetRow).then(rows => page(rows, 0, limit)));
    subnets.push({ vnet, running, pending });
  }
  for (const guest of guestPage.items) {
    let nicsTruncated = false;
    const nics = detail === 'summary' ? undefined : await section(
      client.read('guestConfig', { node, type: guest.type, vmid: guest.vmid }, signal, projectNics).then(raw => {
        nicsTruncated = raw.truncated;
        return raw.items.map(item => ({ ...item, association: !item.bridge ? 'unknown' as const :
          runningNames.has(item.bridge) ? 'vnet' as const : interfaceNames.has(item.bridge) ? 'bridge' as const :
          interfaceList.data && vnetList.data ? 'not_listed' as const : 'unknown' as const }));
      }));
    guestItems.push({ ...guest, status: guestStatus.safeParse(guest.status).data, nics, nicsTruncated });
  }
  const fabrics = detail === 'detailed' ? await section(client.read('fabrics', {}, signal, projection(fabricInventory))
    .then(value => ({ fabrics: page(value.fabrics, offset, limit), nodes: page(value.nodes, offset, limit) }))) : undefined;
  const sections = { fabrics, interfaces, runningZones, pendingZones, runningVnets, pendingVnets, bridges, subnets,
    guests: lxc.error && qemu.error ? { error: lxc.error } : { data: { ...guestPage, items: guestItems } } };
  const truncated = Boolean(fabrics?.data?.fabrics.truncated || fabrics?.data?.nodes.truncated) || [interfaces, runningZones, pendingZones, runningVnets, pendingVnets].some(x => x.data?.truncated)
    || guestPage.truncated || guestItems.some(x => x.nicsTruncated)
    || bridges.some(x => 'data' in x.result && (x.result.data.truncated || x.result.data.items.some(b => b.portsTruncated)))
    || subnets.some(x => [x.running, x.pending].some(v => 'data' in v && v.data.truncated));
  return { node, detail, offset, limit, truncated, sections,
    inventory: { lxc: lxc.data ? { data: lxc.data.length } : { error: lxc.error },
      qemu: qemu.data ? { data: qemu.data.length } : { error: qemu.error } },
    counts: { interfaces: interfaceList.data?.length, runningZones: zoneList.data?.length,
      runningVnets: vnetList.data?.length, guests: lxc.error && qemu.error ? undefined : visibleGuests.length,
      pendingChangesOnPage: (pendingZones.data?.items.filter(hasChange).length ?? 0)
        + (pendingVnets.data?.items.filter(hasChange).length ?? 0)
        + subnets.reduce((n, x) => n + ('data' in x.pending ? x.pending.data.items.filter(hasChange).length : 0), 0) } };
}

const policy = z.enum(['ACCEPT', 'DROP', 'REJECT']);
const optionFlag = z.union([z.object({ value: z.boolean(), source: z.enum(['explicit', 'default']) }), z.object({ source: z.literal('unknown') })]);
const optionPolicy = z.union([z.object({ value: policy, source: z.enum(['explicit', 'default']) }), z.object({ source: z.literal('unknown') })]);
const optionsInput = z.object({ enable: flag, nftables: flag, ipfilter: flag, macfilter: flag,
  policy_in: policy.optional().catch(undefined), policy_out: policy.optional().catch(undefined), policy_forward: policy.optional().catch(undefined) });
const options = z.object({ enable: optionFlag, nftables: optionFlag, ipfilter: optionFlag, macfilter: optionFlag,
  policy_in: optionPolicy, policy_out: optionPolicy, policy_forward: optionPolicy });
const addressList = z.string().max(160).regex(/^[+!@A-Za-z0-9_:.\/, -]+$/).optional();
const portList = z.string().max(100).regex(/^[A-Za-z0-9_:,.-]+$/).optional();
const rule = z.object({ pos: z.int().nonnegative().optional(), enable: flag, type: z.enum(['in', 'out', 'forward', 'group']),
  action: auditName, iface: name, proto: name, source: addressList, dest: addressList, sport: portList, dport: portList,
  macro: name, log: name, 'icmp-type': name, ipversion: z.union([z.literal(4), z.literal(6)]).optional(),
  comparable: z.boolean().optional() });
const ruleFields = new Set([...Object.keys(rule.shape), 'comment', 'digest']);
function projectRules(raw: unknown) {
  return parse(z.array(z.record(z.string(), z.unknown())), raw).map(value => {
    const projected = parse(rule, value);
    const retained = new Set(Object.entries(projected).filter(([, data]) => data !== undefined).map(([key]) => key));
    const comparable = Object.keys(value).every(key => ruleFields.has(key) &&
      (retained.has(key) || key === 'comment' || key === 'digest'));
    return { ...projected, comparable };
  });
}
const alias = z.object({ name: auditName, cidr });
const ipset = z.object({ name: auditName });
const ipsetEntry = z.object({ cidr: z.string().max(120).regex(/^[A-Za-z0-9_.:/-]+$/), nomatch: flag });
const group = z.object({ group: auditName });
export const firewallInput = z.strictObject({ target: firewallTarget, ...sectionsPaging,
  references: z.boolean().default(true) });
export const firewallOutput = z.object({
  target: firewallTarget, options: sectionSchema(options), rules: sectionSchema(pageSchema(rule)),
  effective: z.literal('not_verified'),
  aliases: sectionSchema(pageSchema(alias)).optional(),
  ipsets: sectionSchema(pageSchema(ipset.extend({ entries: sectionSchema(pageSchema(ipsetEntry)) }))).optional(),
  groups: sectionSchema(pageSchema(group.extend({ rules: sectionSchema(pageSchema(rule)) }))).optional(),
});
export async function readFirewall(client: ProxmoxClient, args: z.output<typeof firewallInput>, signal: AbortSignal) {
  const { target, offset, limit, references } = args;
  const readPage = <S extends z.ZodType>(endpoint: Parameters<ProxmoxClient['read']>[0], params: unknown, shape: S,
    start = offset) => client.read(endpoint, params, signal, rowProjection(shape)).then(rows => page(rows.sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b))), start, limit));
  const configured = await section(client.read('firewallOptions', target, signal, projection(optionsInput)).then(r => {
    const value = <T>(actual: T | undefined, fallback?: T) => actual !== undefined ? { value: actual, source: 'explicit' as const }
      : fallback === undefined ? { source: 'unknown' as const } : { value: fallback, source: 'default' as const };
    return { enable: value(r.enable),
      nftables: value(r.nftables), ipfilter: value(r.ipfilter), macfilter: value(r.macfilter),
      policy_in: value(r.policy_in), policy_out: value(r.policy_out), policy_forward: value(r.policy_forward) };
  }));
  const rules = await section(client.read('firewallRules', target, signal, projectRules)
    .then(rows => page(rows.sort((a, b) => (a.pos ?? Infinity) - (b.pos ?? Infinity)), offset, limit)));
  const result: z.output<typeof firewallOutput> = { target, options: configured, rules, effective: 'not_verified' };
  if (!references || target.scope === 'node' || target.scope === 'vnet') return result;
  result.aliases = await section(readPage('firewallAliases', target, alias));
  result.ipsets = await section(readPage('firewallIpsets', target, ipset).then(async sets => {
    const items = [];
    for (const { name } of sets.items) {
      items.push({ name, entries: await section(readPage('firewallIpsetEntries', { ...target, name }, ipsetEntry, 0)) });
    }
    return { ...sets, items };
  }));
  if (target.scope === 'datacenter') {
    result.groups = await section(readPage('firewallGroups', {}, group).then(async groups => {
      const items = [];
      for (const { group } of groups.items) {
        items.push({ group, rules: await section(client.read('firewallGroupRules', { name: group }, signal, projectRules).then(rows =>
        page(rows.sort((a, b) => (a.pos ?? Infinity) - (b.pos ?? Infinity)), 0, limit))) });
      }
      return { ...groups, items };
    }));
  }
  return result;
}

const securityLimits = ['ruleset nftables/iptables', 'conntrack', 'routing del kernel', 'conectividad y aislamiento efectivos',
  'firewall interno de invitados', 'ACL de otras identidades'];
const permissionName = /^(?:Sys|VM|Datastore|SDN|Pool|Mapping|Permissions|Realm|User|Group|Mapping|VM\.GuestAgent)\.[A-Z][A-Za-z0-9.]{0,40}$/;
const permissionPath = /^\/(?:[A-Za-z0-9_][A-Za-z0-9_.-]*(?:\/[A-Za-z0-9_][A-Za-z0-9_.-]*){0,5})?$/;
const permissionRows = z.array(z.object({ path: z.string(), privileges: z.array(z.string()) }));
function projectPermissions(raw: unknown) {
  const paths = parse(z.record(z.string(), z.unknown()), raw);
  return Object.entries(paths).flatMap(([path, entry]) => {
    if (!permissionPath.test(path) || path.length > 180) return [];
    const values = z.record(z.string(), z.union([z.literal(0), z.literal(1), z.boolean()])).safeParse(entry);
    return values.success ? [{ path, privileges: Object.keys(values.data).filter(name => permissionName.test(name)) }] : [];
  });
}
export const securityInput = topologyInput.extend({ detail: topologyInput.shape.detail.default('detailed') });
export const securityOutput = z.object({ node, topology: topologyOutput, layers: z.array(firewallOutput),
  permissions: sectionSchema(pageSchema(permissionRows.element)), findings: z.array(finding), notVerified: z.array(z.string()) });

export async function analyzeFirewall(client: ProxmoxClient, args: z.output<typeof securityInput>, signal: AbortSignal) {
  const topology = await readTopology(client, args, signal);
  const network = topology.sections;
  const targets: z.output<typeof firewallTarget>[] = [{ scope: 'datacenter' }, { scope: 'node', node: args.node }];
  for (const { vnet } of network.runningVnets.data?.items ?? []) targets.push({ scope: 'vnet', vnet });
  for (const { vmid, type } of network.guests.data?.items ?? []) targets.push({ scope: type, node: args.node, vmid });
  const findings: z.output<typeof finding>[] = [];
  const layers = [];
  for (const target of targets) {
    const config = await readFirewall(client, { target, offset: 0, limit: args.limit, references: false }, signal);
    layers.push(config);
    const resource = JSON.stringify(target);
    const opts = dataOf(config.options);
    if (opts?.enable && 'value' in opts.enable && opts.enable.value === false) {
      findings.push(assess('firewall', 'disabled', resource, target.scope === 'datacenter' ? 'high' : 'medium',
        'enable=0', 'firewall/options', 'La configuración deshabilita esta capa.', 'Revisar la política esperada para esta capa.', securityLimits));
    }
    if (target.scope === 'vnet' && opts?.policy_forward && 'value' in opts.policy_forward && opts.policy_forward.value === 'ACCEPT') {
      findings.push(assess('firewall', 'vnet-forward-accept', resource, 'medium', 'policy_forward=ACCEPT', 'firewall/options',
        'La política configurada de reenvío es permisiva.', 'Contrastar las reglas y las otras capas con la segmentación prevista.', securityLimits));
    }
    const seen = new Map<string, { action: string; pos?: number }>();
    for (const { enable, type, action, pos, comparable, ...match } of dataOf(config.rules)?.items ?? []) {
      if (!comparable || pos === undefined || enable !== true || type === 'group' || !['ACCEPT', 'DROP', 'REJECT'].includes(action)) continue;
      const key = JSON.stringify({ type, ...match });
      const earlier = seen.get(key);
      if (earlier?.pos !== undefined && pos !== undefined && earlier.pos < pos) {
        findings.push(assess('firewall', earlier.action === action ? 'duplicate-rule' : 'possible-shadow', resource, 'low',
          `posiciones ${earlier.pos}, ${pos}`, 'firewall/rules', 'Dos reglas habilitadas de esta capa tienen los mismos criterios.',
          'Revisar el orden y el efecto antes de cambiar las reglas.', securityLimits, 'inferred'));
      } else seen.set(key, { action, pos });
    }
  }
  const addresses = new Map<string, string>();
  for (const guest of network.guests.data?.items ?? []) {
    const layer = layers.find(({ target }) => 'vmid' in target && target.vmid === guest.vmid && target.scope === guest.type);
    const opts = dataOf(layer?.options);
    for (const nic of dataOf(guest.nics) ?? []) {
      const resource = `${guest.type}/${guest.vmid}/${nic.id}`;
      if (nic.firewall === false || nic.association === 'not_listed') {
        findings.push(assess('network', nic.association === 'not_listed' ? 'bridge-not-listed' : 'nic-firewall-disabled',
          resource, 'medium', nic.association === 'not_listed' ? `bridge=${nic.bridge}` : 'firewall=0', 'guest/config',
          'La NIC referencia un bridge ausente del inventario o tiene el firewall individual desactivado.',
          'Contrastar la NIC y sus capas de firewall con la topología esperada.', securityLimits));
      }
      if (nic.firewall === false && [opts?.ipfilter, opts?.macfilter].some(flag => flag && 'value' in flag && flag.value)) {
        findings.push(assess('firewall', 'nic-filter-mismatch', resource, 'low', 'firewall=0 con filtros individuales configurados',
          'guest/config + firewall/options', 'La configuración de la NIC y los filtros individuales difieren.',
          'Revisar el alcance previsto de los filtros.', securityLimits));
      }
      if (!nic.bridge || !['bridge', 'vnet'].includes(nic.association)) continue;
      for (const cidr of [nic.ipv4, nic.ipv6]) {
        if (!cidr) continue;
        const ip = cidr.split('/')[0]!;
        if (ip.includes('%')) continue;
        const normalized = isIP(ip) === 6 ? new URL(`http://[${ip}]`).hostname : ip;
        const key = JSON.stringify([nic.bridge, nic.vlan ?? null, normalized]);
        const earlier = addresses.get(key);
        if (earlier && earlier !== resource) findings.push(assess('network', 'duplicate-configured-ip', resource, 'medium',
          `${ip} en ${nic.bridge}, también configurada en ${earlier}`, 'guest/config', 'Coincide una IP configurada en el mismo bridge y VLAN declarada.',
          'Confirmar el segmento efectivo y corregir la asignación si corresponde.', securityLimits, 'inferred'));
        else addresses.set(key, resource);
      }
    }
  }
  if (topology.counts.pendingChangesOnPage) findings.push(assess('network', 'sdn-pending', args.node, 'info',
    String(topology.counts.pendingChangesOnPage), 'SDN pending=1', 'Hay cambios pendientes visibles.',
    'Revisar el impacto antes de desplegarlos.'));
  const permissions = await section(client.read('permissions', {}, signal, projectPermissions).then(rows => page(rows.sort((a, b) => a.path.localeCompare(b.path)), args.offset, args.limit)));
  for (const { path, privileges } of permissions.data?.items ?? []) {
    const broad = path === '/' && privileges.filter(value => /\.(?:Modify|Allocate|PowerMgmt|Admin|Configure)$/.test(value));
    if (broad && broad.length) findings.push(assess('access', 'broad-token-privileges', path, 'high', broad.join(', '),
      'access/permissions', 'La identidad actual tiene privilegios de escritura en la raíz.', 'Revisar el alcance del token.'));
  }
  return { node: args.node, topology, layers, permissions, findings, notVerified: securityLimits };
}
