import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { createInterface } from 'node:readline';
import test from 'node:test';
import { env, secret, tokenId } from './fixture.mjs';

import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { loadConfig } from '../dist/config.js';
import { ProxmoxClient } from '../dist/proxmox/client.js';
import { createServer } from '../dist/tools/index.js';
import { mockFetch } from './mock-fetch.mjs';

async function connect(t, fetch = mockFetch, settings = {}) {
  const input = new PassThrough();
  const output = new PassThrough();
  const config = loadConfig({ ...env, LOG_LEVEL: "silent", ...settings });
  const server = createServer(new ProxmoxClient(config, fetch), config);
  const transport = new StdioServerTransport(input, output, { maxBufferSize: 64 * 1024 });
  const reader = createInterface({ input: output });
  t.after(async () => {
    await server.close();
    reader.close();
  });
  await server.connect(transport);
  const responses = reader[Symbol.asyncIterator]();
  let id = 0;

  function send(message) {
    input.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
  }
  function start(method, params, requestId = ++id) {
    send({ id: requestId, method, params });
    return requestId;
  }
  async function request(method, params, requestId) {
    const expectedId = start(method, params, requestId);
    const { value, done } = await responses.next();
    assert.equal(done, false);
    assert.ok(!value.includes(secret) && !value.includes(tokenId));
    const message = JSON.parse(value);
    assert.equal(message.id, expectedId);
    assert.ok(Object.hasOwn(message, 'result'), JSON.stringify(message));
    return message.result;
  }
  async function call(name, args = {}, error) {
    const result = await request('tools/call', { name, arguments: args });
    if (error) {
      assert.equal(result.isError, true);
      assert.match(result.content[0].text, error);
    } else {
      assert.ok(!result.isError, JSON.stringify(result));
      assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
    }
    return result.structuredContent;
  }

  const protocolVersion = '2025-11-25';
  const init = await request('initialize', {
    protocolVersion, capabilities: {}, clientInfo: { name: 'proxmox-mcp-test', version: '1.0.0' },
  });
  assert.equal(init.protocolVersion, protocolVersion);
  assert.equal(init.serverInfo.name, 'proxmox-mcp');
  send({ method: 'notifications/initialized' });
  return { request, call, start, send };
}

test('STDIO negocia MCP, registra las 14 herramientas y ejecuta sus rutas simuladas',
  { timeout: 15000 }, async t => {
    const { request, call } = await connect(t);
    const list = await request('tools/list', {});
    const names = [
      'list_nodes', 'get_node_status', 'get_node_metrics', 'list_containers', 'list_vms',
      'get_guest_config', 'get_guest_status', 'get_guest_metrics', 'list_storage',
      'list_backup_jobs', 'list_recent_tasks', 'list_snapshots', 'list_cluster_resources',
      'get_infrastructure_overview',
    ];
    assert.deepEqual(list.tools.slice(0, 14).map(tool => tool.name), names);
    assert.equal(list.tools.length, 25);
    for (const tool of list.tools) {
      assert.equal(tool.inputSchema.additionalProperties, false, tool.name);
      assert.ok(tool.outputSchema.properties, tool.name);
      assert.deepEqual(tool.annotations, {
        readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true,
      });
    }

    const node = { node: 'pve-demo' };
    const ct = { ...node, type: 'lxc', vmid: 101 };
    const vm = { ...node, type: 'qemu', vmid: 202 };
    assert.deepEqual(await call('list_nodes', { limit: 1 }), {
      items: [{ node: 'pve-demo', status: 'online' }], offset: 0, nextOffset: 1, truncated: true,
    });
    assert.deepEqual((await call('get_node_status', node)).loadavg, [0.1, 0.2, 0.3]);
    const nodeMetrics = await call('get_node_metrics', { ...node, timeframe: 'day', seriesPoints: 2 });
    assert.deepEqual(nodeMetrics.metrics[0].series, [25, null]);
    assert.equal((await call('list_containers', node)).items[0].vmid, 101);
    assert.equal((await call('list_vms', node)).items[0].vmid, 202);
    assert.deepEqual(await call('get_guest_config', ct), {
      cores: 2, memory: 1024, onboot: false, security: {
        unprivileged: true, nesting: true, mknod: false, mount: true,
        deviceCount: 1, extraMountCount: 1, customLxc: true,
      },
    });
    assert.deepEqual(await call('get_guest_config', vm), { cores: 4, sockets: 1, memory: 4096, onboot: true });
    assert.equal((await call('get_guest_status', ct)).netout, 1024);
    await call('get_guest_status', vm, /invalid_response/);
    assert.equal((await call('get_guest_metrics', { ...vm, timeframe: 'month', cf: 'MAX' })).cf, 'MAX');
    assert.equal((await call('list_storage', node)).items[0].enabled, true);
    const job = (await call('list_backup_jobs')).items[0];
    assert.equal(job.enabled, true);
    assert.deepEqual(job['prune-backups'], { 'keep-last': 4, 'keep-weekly': 2 });
    const tasks = await call('list_recent_tasks', { ...node, limit: 1, typefilter: 'vzdump' });
    assert.deepEqual(tasks.items, [{ type: 'vzdump', vmid: 101, starttime: 10, endtime: 15, outcome: 'failed' }]);
    assert.equal(tasks.nextOffset, 1);
    const lastPage = await call('list_recent_tasks', { ...node, limit: 1, offset: 10000 });
    assert.equal(lastPage.offset, 10000);
    assert.equal(lastPage.truncated, true);
    assert.equal(lastPage.nextOffset, null);
    assert.deepEqual(lastPage.items, [{ type: 'vzdump', starttime: 5, outcome: 'unknown' }]);
    assert.deepEqual((await call('list_snapshots', ct)).items, [{ name: 'base', snaptime: 15, vmstate: false }]);
    assert.equal((await call('list_cluster_resources', { type: 'vm' })).items.length, 3);
    const overview = await call('get_infrastructure_overview', node);
    assert.deepEqual(overview.guests.data.items.map(item => item.vmid), [101, 800]);
    assert.deepEqual(overview.recentTasks.data.items.map(task => task.outcome), ['warning', 'unknown']);
    const partial = await call('get_infrastructure_overview', { node: 'offline', limit: 10 });
    assert.equal(partial.status.error, 'forbidden');
    assert.equal(partial.storage.error, 'upstream_error');
    assert.equal(partial.backupJobs.data.items.length, 1);

    await call('get_node_status', { node: '../other' }, /Argumentos inválidos/);
    await call('get_node_status', { ...node, [secret]: true }, /Argumentos inválidos/);
    await call('get_node_metrics', { ...node, timeframe: 'year' }, /Argumentos inválidos/);
    await call('get_guest_metrics', { ...vm, timeframe: 'day', seriesPoints: 25 }, /Argumentos inválidos/);
    await call('get_node_status', { node: 'offline' }, /forbidden/);

  });

test('STDIO pagina recursos estables aunque cambie el orden de la API', { timeout: 15000 }, async t => {
  const node = { node: 'pve-demo' };
  const cases = [
    ['list_nodes', {}, '/nodes', 'node', [{ node: 'B' }, { node: 'a' }, { node: 'c' }], ['B', 'a', 'c']],
    ['list_containers', node, '/nodes/pve-demo/lxc', 'vmid', [{ vmid: 800 }, { vmid: 1000 }, { vmid: 101 }], [101, 800, 1000]],
    ['list_vms', node, '/nodes/pve-demo/qemu', 'vmid', [{ vmid: 800 }, { vmid: 1000 }, { vmid: 101 }], [101, 800, 1000]],
    ['list_storage', node, '/nodes/pve-demo/storage', 'storage', [{ storage: 'a-10' }, { storage: 'a-2' }, { storage: 'local' }], ['a-10', 'a-2', 'local']],
    ['list_backup_jobs', {}, '/cluster/backup', 'id', [{ id: 'job-10' }, { id: 'job-2' }, { id: 'job-3' }], ['job-10', 'job-2', 'job-3']],
    ['list_cluster_resources', { type: 'vm' }, '/cluster/resources?type=vm', 'id',
      [{ id: 'lxc/101' }, { id: 'qemu/1000' }, { id: 'qemu/800' }], ['lxc/101', 'qemu/1000', 'qemu/800']],
    ['list_snapshots', { ...node, type: 'lxc', vmid: 101 }, '/nodes/pve-demo/lxc/101/snapshot', 'name',
      [{ name: 'b', snaptime: 20 }, { name: 'new', snaptime: 30 }, { name: 'a', snaptime: 20 },
        { name: 'undated' }, { name: 'current' }], ['new', 'a', 'b', 'undated']],
  ];

  for (const [name, args, route, key, rows, expected] of cases) {
    await t.test(name, async t => {
      let requestCount = 0;
      const { call } = await connect(t, async (url, options) => {
        assert.equal(`${url.pathname}${url.search}`, '/api2/json' + route);
        assert.equal(options.method, 'GET');
        return Response.json({ data: requestCount++ === 0 ? rows : rows.toReversed() });
      });
      const first = await call(name, { ...args, offset: 0, limit: 2 });
      assert.equal(first.nextOffset, 2);
      assert.equal(first.truncated, true);
      const second = await call(name, { ...args, offset: first.nextOffset, limit: 2 });
      assert.equal(second.offset, 2);
      assert.equal(second.nextOffset, null);
      assert.equal(second.truncated, false);
      assert.deepEqual([...first.items, ...second.items].map(item => item[key]), expected);
      assert.equal(requestCount, 1);
    });
  }
});

test('STDIO valida SDN, firewall por capas, almacenamiento y respaldo parcial', { timeout: 20000 }, async t => {
  const base = '/api2/json';
  const node = 'test';
  const route = '/nodes/test';
  const guest = route + '/lxc/101';
  const rules = [{ pos: 2, type: 'in', enable: 1, action: 'ACCEPT' },
    { pos: 0, type: 'in', enable: 1, action: 'ACCEPT' },
    { pos: 3, type: 'in', enable: 1, action: 'ACCEPT', iface: 'nombre@no-proyectable' },
    { pos: 4, type: 'in', enable: 1, action: 'ACCEPT', log: 'info' }];
  const fixtures = {
    [route + '/network']: [{ iface: 'vmbr0', type: 'bridge' }],
    [route + '/lxc']: [{ vmid: 101, status: 'running' }, { vmid: 102, status: 'stopped' }],
    [route + '/qemu']: [],
    [guest + '/config']: { net0: 'bridge=intnet,ip=198.51.100.2/24,ip6=fe80::1%eth0,firewall=0', mp0: '/private,mp=/photos', password: secret },
    [route + '/lxc/102/config']: { net0: 'bridge=intnet,ip=198.51.100.2/24' },
    [guest + '/status/current']: { status: 'running', cpu: -0.01, mem: 536870912, unsafe: secret },
    '/cluster/resources': [{ id: 'lxc/101', type: 'lxc', node, vmid: 101, status: 'running', maxcpu: 2 },
      { id: 'lxc/102', type: 'lxc', node, vmid: 102, status: 'stopped', maxcpu: 2 }],
    '/cluster/backup': [{ id: 'job', enabled: 1, storage: 'local' }],
    '/cluster/backup/job': { id: 'job', enabled: 1, 'prune-backups': { 'keep-last': '7' } },
    '/cluster/backup/job/included_volumes': { children: [{ id: 101, children: [{ id: '101:mp0', included: 0, name: '/private' }] }] },
    '/cluster/backup-info/not-backed-up': [{ vmid: 102 }],
    [route + '/storage']: [{ storage: 'local', content: 'backup' }],
    [route + '/storage/local/content']: [],
    [route + '/tasks']: [{ type: 'vzdump', id: '101', status: 'OK', starttime: 1, endtime: 2 }],
    [route + '/disks/list']: [{ devpath: '/dev/sda', size: 1000, health: 'PASSED' }],
    [route + '/disks/smart']: { health: 'PASSED', attributes: [{ name: 'Reallocated_Sector_Ct', raw: '20' }, { name: 'Temperature_Celsius', raw: '999' }] },
    [route + '/disks/zfs']: [{ name: 'pool', health: 'ONLINE' }],
    [route + '/disks/zfs/pool']: { state: 'ONLINE', children: [{ name: 'mirror-0', read: 1 }] },
    [route + '/disks/lvm']: { children: [{ name: 'vg', size: 200 }] },
    [route + '/disks/lvmthin']: [{ lv: 'thin', vg: 'vg', used: 95, lv_size: 100 }],
    '/storage': [{ storage: 'a', type: 'zfspool', pool: 'pool/a' }, { storage: 'b', type: 'zfspool', pool: 'pool/b' }],
  };
  const { call } = await connect(t, async (url, init) => {
    assert.equal(init.method, 'GET');
    const path = url.pathname.slice(base.length);
    if (path === '/cluster/sdn/vnets') return Response.json({ data: [{ vnet: 'intnet', zone: 'home',
      ...(url.searchParams.has('pending') ? { state: 'changed', pending: { tag: 10 } } : {}) }] });
    if (path === '/cluster/sdn/fabrics/all') return Response.json({ data: { fabrics: [], nodes: [] } });
    if (path === '/cluster/sdn/zones') return Response.json({ data: [{ zone: 'home', type: 'simple' }] });
    if (path.endsWith('/subnets')) return Response.json({ data: [{ subnet: 'home-198.51.100.0-24', gateway: '198.51.100.1', snat: 1 }] });
    if (path.endsWith('/rules')) return Response.json({ data: path === '/cluster/firewall/rules' ? rules : [rules[0]] });
    if (path.endsWith('/options')) return Response.json({ data: { enable: 1, policy_in: 'DROP' } });
    if (path.endsWith('/snapshot')) return Response.json({ data: [] });
    if (Object.hasOwn(fixtures, path)) return Response.json({ data: fixtures[path] });
    return new Response(null, { status: 403 });
  });
  const status = await call('get_guest_status', { node, type: 'lxc', vmid: 101 });
  assert.equal(status.cpu, undefined);
  assert.equal(status.mem, 536870912);
  const security = await call('analyze_firewall_security', { node });
  assert.deepEqual(security.layers[0].rules.data.items.map(rule => rule.pos), [0, 2, 3, 4]);
  assert.equal(security.findings.filter(x => x.id === 'firewall.duplicate-rule').length, 1);
  assert.ok(security.findings.some(x => x.id === 'network.duplicate-configured-ip'));
  assert.ok(security.topology.counts.pendingChangesOnPage);
  assert.equal(security.topology.sections.fabrics.data.fabrics.items.length, 0);
  assert.equal(security.permissions.error, 'forbidden');
  const disk = await call('get_disk_health', { node, smart: true, detail: 'detailed' });
  assert.ok(disk.findings.some(x => x.id === 'storage.smart-indicators' && x.evidence.includes('PASSED')));
  assert.ok(disk.findings.some(x => x.id === 'storage.zfs-errors' && x.evidence.includes('vdevs con errores')));
  assert.ok(disk.findings.some(x => x.id === 'storage.thin-data'));
  assert.deepEqual(disk.backing.data.items.map(x => x.group), ['zfs:pool', 'zfs:pool']);
  const backup = await call('get_backup_coverage', { node, detail: 'detailed' });
  const [active, stopped] = backup.guests.data.items;
  assert.equal(active.configuredCoverage, 'included');
  assert.equal(backup.volumes[0].definition.data['prune-backups']['keep-last'], 7);
  assert.equal(active.copyEvidence, 'not_verified');
  assert.equal(active.excludedMounts.data[0].kind, 'bind');
  assert.equal(stopped.configuredCoverage, 'outside');
  assert.equal(backup.findings.some(x => x.id === 'backup.active-outside-schedule'), false);
  const health = await call('get_infrastructure_health', { node, sections: ['backup', 'capacity'] });
  assert.equal(health.operation.partial, true);
  assert.equal(health.capacity.data.status.error, 'forbidden');
  assert.equal(health.storage, undefined);
});

test('STDIO limita la respuesta serializada', async t => {
  const { call } = await connect(t, async () => Response.json({ data: Array.from({ length: 50 }, (_, i) => ({
    vmid: 100 + i, name: 'a'.repeat(128), status: 'running',
  })) }), { PROXMOX_OUTPUT_BYTES: '4096' });
  await call('list_containers', { node: 'test', limit: 50 }, /response_too_large/);
});

test('STDIO compara períodos compatibles y estima capacidad con reservas', async t => {
  const { call } = await connect(t, async url => {
    const path = url.pathname;
    if (path.endsWith('/rrddata')) return Response.json({ data: Array.from({ length: 1440 }, (_, i) => ({
      time: 1_000_000 + i * 60, cpu: i < 720 ? 0.1 : 0.3,
    })) });
    if (path.endsWith('/storage/main/status')) return Response.json({ data: {
      active: 1, enabled: 1, total: 100 * 1024 ** 3, avail: 50 * 1024 ** 3,
    } });
    if (path.endsWith('/status')) return Response.json({ data: {
      cpuinfo: { cpus: 4 }, memory: { total: 8 * 1024 ** 3, available: 4 * 1024 ** 3 },
    } });
    return Response.json({ data: [{ id: 'lxc/101', type: 'lxc', node: 'test', vmid: 101,
      status: 'running', maxcpu: 2, maxmem: 1024 ** 3 }] });
  });
  const comparison = await call('compare_guest_metrics', { node: 'test', type: 'lxc', vmid: 101, timeframe: 'day' });
  assert.equal(comparison.differences.find(item => item.name === 'cpu').p95Delta, 20);
  const result = await call('analyze_capacity', { node: 'test', request: {
    storage: 'main', vcpus: 1, diskGiB: 5, memoryMiB: 1024,
  } });
  assert.deepEqual(result.estimate, { memoryFits: true, cpuFits: true, storageFits: true, result: 'within_model' });
});

test('STDIO cancela un MCP activo y reutiliza el cupo para otra consulta', { timeout: 3000 }, async t => {
  const started = Promise.withResolvers();
  const aborted = Promise.withResolvers();
  const { call, start, send } = await connect(t, async (url, init) => {
    if (!url.pathname.endsWith('/status')) return Response.json({ data: [{ node: 'test' }] });
    return new Promise((_, reject) => {
      init.signal.addEventListener('abort', () => {
        aborted.resolve();
        reject(init.signal.reason);
      }, { once: true });
      started.resolve();
    });
  }, { PROXMOX_CONCURRENCY: '1' });
  const id = start('tools/call', { name: 'get_node_status', arguments: { node: 'test' } });
  await started.promise;
  send({ method: 'notifications/cancelled', params: { requestId: id } });
  await aborted.promise;
  assert.equal((await call('list_nodes')).items[0].node, 'test');
});

test('STDIO mide el resultado con su ID JSON-RPC y filtra valores APT inválidos', async t => {
  const { call, request } = await connect(t, async url => {
    if (url.pathname.endsWith('/repositories')) return Response.json({ data: {
      files: [{ repositories: [{ Enabled: 1, Suites: ['trixie', 'https://repo.invalid/path'], Components: ['main'] }] }],
    } });
    if (url.pathname.endsWith('/nodes')) return Response.json({ data: [{ node: 'n'.repeat(62), status: 'online' }] });
    if (url.pathname.endsWith('/status')) return Response.json({ data: { cpu: 0.1 } });
    return Response.json({ data: [] });
  }, { PROXMOX_OUTPUT_BYTES: '4096' });
  const service = await call('get_node_services', { node: 'test', detail: 'detailed' });
  assert.deepEqual(service.repositories.data.files[0].repositories[0].Suites, ['trixie']);
  const id = 'r'.repeat(3890);
  const result = await request('tools/call', { name: 'list_nodes', arguments: {} }, id);
  assert.match(result.content[0].text, /response_too_large/);
  assert.ok(Buffer.byteLength(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n') <= 4096);
});
