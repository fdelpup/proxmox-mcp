import assert from 'node:assert/strict';
import test from 'node:test';
import { projectConfig } from '../dist/proxmox/schemas.js';
import { secret, tokenId } from './fixture.mjs';

test('normaliza los formatos de memoria QEMU a MiB y conserva el contrato LXC', () => {
  for (const memory of [4096, '4096', 'current=4096']) {
    assert.deepEqual(projectConfig({ memory, balloon: 0, onboot: true, template: 0 }, false), {
      memory: 4096, balloon: 0, onboot: true, template: false,
    });
  }
  assert.throws(() => projectConfig({ memory: '4096' }, true), { code: 'invalid_response' });
});

test('rechaza valores QEMU inválidos y el diagnóstico solo informa campos permitidos y tipos', () => {
  for (const memory of [null, {}, 15, 16.5, '4096.0', 'current=4096,other=8192', '9007199254740992']) {
    assert.throws(() => projectConfig({ memory }, false), { code: 'invalid_response' });
  }
  const reports = [];
  assert.throws(() => projectConfig({
    memory: `current=${secret}`, cores: { [secret]: tokenId }, onboot: secret,
    cipassword: secret, sshkeys: tokenId, [tokenId]: secret,
  }, false, fields => reports.push(fields)), {
    code: 'invalid_response', message: 'Proxmox devolvió datos inválidos o incompatibles.',
  });
  assert.deepEqual(reports, [[
    'cores: número', 'memory: entero ≥ 16 o cadena [current=]<entero>', 'onboot: booleano o entero 0/1',
  ]]);
});
