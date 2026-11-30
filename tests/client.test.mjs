import assert from 'node:assert/strict';
import test from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';
import { loadConfig } from '../dist/config.js';
import { buildUrl } from '../dist/proxmox/endpoints.js';
import { MAX_RESPONSE_BYTES, ProxmoxClient } from '../dist/proxmox/client.js';
import { env, secret, tokenId } from './fixture.mjs';

const config = loadConfig(env);

test('valida configuración al inicio y omite sus valores en los errores', () => {
  assert.equal(config.origin, 'https://proxmox.invalid:8443');
  assert.equal(loadConfig({ ...env, PROXMOX_URL: 'https://[::1]:8006/api2/json/' }).origin, 'https://[::1]:8006');
  assert.equal(loadConfig({ ...env, PROXMOX_TIMEOUT_MS: undefined }).timeoutMs, 5000);
  for (const [key, value] of [
    ['PROXMOX_URL', 'http://proxmox.invalid'], ['PROXMOX_URL', 'https://user:pass@proxmox.invalid'],
    ['PROXMOX_URL', 'https://proxmox.invalid:0'], ['PROXMOX_URL', 'https://proxmox.invalid/%2E%2E'], ['PROXMOX_URL', 'https://proxmox.invalid?foo=1'],
    ['PROXMOX_TOKEN_ID', 'mock@pve'], ['PROXMOX_TOKEN_SECRET', 'fake\r\nHeader: leak'],
    ['PROXMOX_TOKEN_SECRET', undefined], ['PROXMOX_TIMEOUT_MS', '1e3'], ['LOG_LEVEL', 'trace'],
  ]) {
    assert.throws(() => loadConfig({ ...env, [key]: value }), error =>
      error.message.includes(key) && !error.message.includes(secret) && !error.message.includes(tokenId) &&
      (value === undefined || !error.message.includes(value)));
  }
  assert.throws(() => loadConfig({ ...env, NODE_TLS_REJECT_UNAUTHORIZED: '0' }), /TLS/);
  assert.throws(() => loadConfig({ ...env, NODE_USE_ENV_PROXY: '1' }), /proxy/);
  assert.throws(() => loadConfig(env, ['--use-env-proxy']), /proxy/);
  assert.throws(() => loadConfig({ ...env, NODE_OPTIONS: '--use-env-proxy' }), /proxy/);
});

test('construye rutas fijas y parámetros estrictos', () => {
  const args = { node: 'pve-demo', type: 'qemu', vmid: 123, timeframe: 'week', cf: 'MAX' };
  const url = buildUrl(config.origin, 'guestMetrics', args);
  assert.equal(url.href, 'https://proxmox.invalid:8443/api2/json/nodes/pve-demo/qemu/123/rrddata?timeframe=week&cf=MAX');
  for (const node of ['..', 'other/node', 'https://other.invalid:8443', '%2e%2e', 'a?x=1', 'a\\b', 'n\n']) {
    assert.throws(() => buildUrl(config.origin, 'guestMetrics', { ...args, node }));
  }
  for (const patch of [{ vmid: 99 }, { vmid: '123' }, { vmid: 123.5 }, { type: 'vm' },
    { cf: 'LAST' }, { timeframe: 'day&cf=MAX' }, { url: 'https://other.invalid' }, { method: 'POST' }]) {
    assert.throws(() => buildUrl(config.origin, 'guestMetrics', { ...args, ...patch }));
  }
  for (const value of ['..', '%2e%2e', 'name/path', 'name\\path', 'name?query=1']) {
    assert.throws(() => buildUrl(config.origin, 'storageStatus', { node: 'pve-demo', storage: value }));
    assert.throws(() => buildUrl(config.origin, 'backupJob', { id: value }));
    assert.throws(() => buildUrl(config.origin, 'firewallIpsetEntries', { scope: 'datacenter', name: value }));
  }
  for (const disk of ['/dev/sda1', '/dev/../sda', '/dev/disk/by-id/drive']) {
    assert.throws(() => buildUrl(config.origin, 'smart', { node: 'pve-demo', disk }));
  }
  for (const endpoint of ['toString', '__proto__', '/access/permissions', '/nodes/pve-demo/apt/update']) {
    assert.throws(() => buildUrl(config.origin, endpoint, {}));
  }
});

test('usa GET y rechaza redirecciones sin una segunda solicitud', async () => {
  const calls = [];
  const client = new ProxmoxClient(config, async (url, init) => {
    calls.push({ url, init });
    return new Response('', { status: 302, headers: { location: 'https://other.invalid/' } });
  });
  await assert.rejects(client.read('nodes', {}), { code: 'redirect' });
  await assert.rejects(client.read('nodes', { method: 'POST' }), { code: 'invalid_arguments' });
  await assert.rejects(client.read('evil', {}), { code: 'invalid_arguments' });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].init.method, 'GET');
  assert.equal(calls[0].init.redirect, 'manual');
  assert.equal(calls[0].init.headers.Authorization, `PVEAPIToken=${tokenId}=${secret}`);
  assert.equal(calls[0].url.origin, config.origin);
});

test('mapea errores HTTP y de red sin cabeceras ni cuerpo remoto', async () => {
  for (const [status, code] of [[401, 'unauthorized'], [403, 'forbidden'], [404, 'not_found'],
    [400, 'invalid_parameters'], [422, 'invalid_parameters'], [501, 'not_implemented'],
    [429, 'rate_limited'], [500, 'upstream_error'], [503, 'upstream_error'], [418, 'http_error']]) {
    const client = new ProxmoxClient(config, async () => new Response(secret, {
      status, headers: { authorization: tokenId },
    }));
    await assert.rejects(client.read('nodes', {}), error => error.code === code &&
      !error.message.includes(secret) && !error.message.includes(tokenId));
  }
  const client = new ProxmoxClient(config, async () => { throw new Error(secret); });
  await assert.rejects(client.read('nodes', {}), error =>
    error.code === 'connection' && !error.message.includes(secret) && !error.cause);
});

test('rechaza JSON inválido, envelopes inesperados y respuestas grandes', async () => {
  for (const body of ['', 'bogus', '[]', '{}', '{"data":']) {
    const client = new ProxmoxClient(config, async () => new Response(body));
    await assert.rejects(client.read('nodes', {}), { code: 'invalid_response' });
  }
  let disposed = 0;
  for (const response of [
    () => new Response(new ReadableStream({ cancel() { disposed++; } }),
      { headers: { 'content-length': String(MAX_RESPONSE_BYTES + 1) } }),
    () => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array(MAX_RESPONSE_BYTES));
        controller.enqueue(new Uint8Array(1));
      },
      cancel() { disposed++; },
    })),
  ]) {
    const client = new ProxmoxClient(config, async () => response());
    await assert.rejects(client.read('nodes', {}), { code: 'response_too_large' });
  }
  assert.equal(disposed, 2);
});

test('limita concurrencia, encola y libera cupos después de timeout o cancelación', async () => {
  let hold = true;
  let hits = 0;
  const client = new ProxmoxClient({ ...config, queue: 1, timeoutMs: 100 }, async (_url, init) => {
    hits++;
    if (hold) await wait(1000, null, { signal: init.signal });
    return Response.json({ data: [] });
  });
  const abort = new AbortController();
  const pending = Array.from({ length: 4 }, (_, index) =>
    assert.rejects(client.read('nodeStatus', { node: 'node' + index }, index === 0 ? abort.signal : undefined),
      { code: index === 0 ? 'cancelled' : 'timeout' }));
  await wait(0);
  const queued = assert.rejects(client.read('nodes', {}), { code: 'timeout' });
  await assert.rejects(client.read('resources', {}), { code: 'busy' });
  assert.equal(hits, 4);
  abort.abort();
  await Promise.all([...pending, queued]);
  hold = false;
  assert.deepEqual(await client.read('nodes', {}), []);
});

test('deduplica la solicitud y respeta la cancelación de cada consumidor', async () => {
  let release;
  let calls = 0;
  const client = new ProxmoxClient(config, async () => {
    calls++;
    await new Promise(resolve => { release = resolve; });
    return Response.json({ data: { safe: 7, secret } });
  });
  const projection = raw => raw.safe;
  const controller = new AbortController();
  const cancelled = assert.rejects(client.read('nodes', {}, controller.signal, projection), { code: 'cancelled' });
  const shared = client.read('nodes', {}, undefined, projection);
  await wait(0);
  controller.abort();
  await cancelled;
  release();
  assert.equal(await shared, 7);
  assert.equal(await client.read('nodes', {}, undefined, projection), 7);
  assert.equal(calls, 1);
});

test('expira proyecciones, permite datos frescos y limita presupuesto y reintentos', async t => {
  const { ReadScope, readScope } = await import('../dist/proxmox/load.js');
  let calls = 0;
  const client = new ProxmoxClient(config, async () => Response.json({ data: ++calls }));
  const project = raw => raw;
  const ctl = new AbortController();
  const otherProjection = raw => ({ number: raw });
  const clock = performance.now.bind(performance);
  let elapsed = 0;
  const monotonic = t.mock.method(performance, 'now', () => clock() + elapsed);
  try {
    assert.equal(await client.read('nodes', {}, undefined, project), 1);
    assert.equal(await client.read('nodes', {}, undefined, project), 1);
    elapsed += 5001;
    assert.equal(await client.read('nodes', {}, undefined, project), 2);
    assert.deepEqual(await client.read('nodes', {}, undefined, otherProjection), { number: 3 });
    assert.equal(await client.read('nodes', {}, undefined, project), 2);
    const scope = new ReadScope(true, 1, 2000, ctl.signal);
    await readScope.run(scope, async () => {
      assert.equal(await client.read('nodes', {}, undefined, project), 4);
      await assert.rejects(client.read('containers', { node: 'test' }), { code: 'budget' });
    });
    assert.equal(scope.metadata().requests, 1);
    assert.deepEqual(await client.read('nodes', {}, undefined, otherProjection), { number: 5 });
  } finally {
    monotonic.mock.restore();
  }
  let retries = 0;
  const retry = new ProxmoxClient(config, async () => ++retries === 1
    ? new Response(null, { status: 429, headers: { 'Retry-After': '0' } })
    : Response.json({ data: 9 }));
  assert.equal(await retry.read('nodes', {}), 9);
  assert.equal(retries, 2);
  let rejected = 0;
  const slow = new ProxmoxClient(config, async () => {
    rejected++;
    return new Response(null, { status: 429, headers: { 'Retry-After': '60' } });
  });
  await assert.rejects(slow.read('nodes', {}), { code: 'rate_limited' });
  assert.equal(rejected, 1);
  let limitedCalls = 0;
  const limited = new ProxmoxClient(config, async () => {
    limitedCalls++;
    return new Response(null, { status: 503, headers: { 'Retry-After': '0' } });
  });
  const scope = new ReadScope(false, 1, 2000, ctl.signal);
  await readScope.run(scope, () => assert.rejects(limited.read('nodes', {}), { code: 'upstream_error' }));
  assert.equal(limitedCalls, 1);
  assert.ok(scope.metadata().limits.includes('budget'));
});

test('la ráfaga, la reposición y la cola se comparten entre herramientas', async t => {
  const { ReadScope, readScope } = await import('../dist/proxmox/load.js');
  let elapsed = 0;
  t.mock.method(performance, 'now', () => elapsed);
  let calls = 0;
  const client = new ProxmoxClient({ ...config, rate: 1, burst: 2 }, async () => {
    calls++;
    return Response.json({ data: [] });
  });
  const scope = new ReadScope(false, 10, 150, new AbortController().signal);
  await readScope.run(scope, async () => {
    const hold = wait(160);
    const results = await Promise.allSettled(['a', 'b', 'c'].map(node => client.read('nodeStatus', { node })));
    await hold;
    assert.equal(results[2].reason.code, 'timeout');
  });
  assert.equal(calls, 2);
  assert.ok(scope.metadata().limits.includes('deadline'));
  elapsed = 1000;
  const second = new ReadScope(true, 10, 100, new AbortController().signal);
  await readScope.run(second, async () => {
    await client.read('nodes', {});
    await assert.rejects(client.read('storage', { node: 'a' }), { code: 'timeout' });
  });
  assert.equal(calls, 3);
  assert.equal(second.requests, 1);
});

test('la caché expulsa la entrada menos reciente y separa clientes', async t => {
  let elapsed = 0;
  t.mock.method(performance, 'now', () => elapsed);
  let calls = 0;
  const client = new ProxmoxClient({ ...config, rate: 10 }, async () => Response.json({ data: ++calls }));
  const project = value => value;
  const read = name => {
    elapsed += 100;
    return client.read('guestConfig', { node: name, vmid: 101, type: 'lxc' }, undefined, project);
  };
  for (let i = 0; i < 256; i++) await read('node' + i);
  assert.equal(await read('node0'), 1);
  await read('node256');
  assert.equal(await read('node0'), 1);
  assert.equal(await read('node1'), 258);
  const other = new ProxmoxClient(config, async () => Response.json({ data: 'other' }));
  assert.equal(await other.read('guestConfig', { node: 'node0', vmid: 101, type: 'lxc' }, undefined, project), 'other');
});

test('la caché aplica el límite de bytes a las proyecciones serializadas', async () => {
  const payload = 'x'.repeat(2_000_000);
  let calls = 0;
  const client = new ProxmoxClient(config, async () => {
    calls++;
    return Response.json({ data: payload });
  });
  const project = value => value.length;
  const large = value => value;
  for (let i = 0; i < 9; i++) {
    await client.read('guestConfig', { node: 'node' + i, vmid: 101, type: 'lxc' }, undefined, large);
  }
  assert.equal(await client.read('guestConfig', { node: 'node8', vmid: 101, type: 'lxc' }, undefined, large), payload);
  assert.equal(calls, 9);
  const first = { node: 'node0', vmid: 101, type: 'lxc' };
  assert.equal((await client.read('guestConfig', first, undefined, large)).length, payload.length);
  assert.equal(calls, 10);
  assert.equal(await client.read('guestConfig', first, undefined, project), payload.length);
});
