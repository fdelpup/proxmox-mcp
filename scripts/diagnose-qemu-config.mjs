import { loadConfig } from '../dist/config.js';
import { ProxmoxClient, ReadError } from '../dist/proxmox/client.js';
import { projectConfig } from '../dist/proxmox/schemas.js';

const [node, vmid] = process.argv.slice(2);
if (process.getuid?.() === 0 || process.geteuid?.() === 0) {
  console.error('Ejecuta el diagnóstico como usuario sin privilegios root.');
  process.exitCode = 1;
} else {
  try {
    const client = new ProxmoxClient(loadConfig(process.env, process.execArgv));
    const raw = await client.read('guestConfig', { node, type: 'qemu', vmid: Number(vmid) });
    projectConfig(raw, false, fields => fields.forEach(field => console.log(field)));
    if (typeof raw.memory === 'string') console.log('memory: número en el esquema anterior');
    console.log('compatible');
  } catch (error) {
    console.error(error instanceof ReadError ? error.code : 'internal');
    process.exitCode = 1;
  }
}
