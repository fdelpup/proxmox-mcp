import { StdioServerTransport } from '@modelcontextprotocol/server/stdio';
import { ConfigError, loadConfig } from './config.js';
import { ProxmoxClient } from './proxmox/client.js';
import { createServer } from './tools/index.js';

try {
  if (process.getuid?.() === 0 || process.geteuid?.() === 0) {
    throw new ConfigError('Ejecuta el servidor como usuario sin privilegios root.');
  }
  const config = loadConfig(process.env, process.execArgv);
  const server = createServer(new ProxmoxClient(config), config);
  const transport = new StdioServerTransport(process.stdin, process.stdout, { maxBufferSize: 64 * 1024 });
  await server.connect(transport);
  if (config.logLevel === 'info') process.stderr.write('proxmox-mcp: STDIO iniciado.\n');
} catch (error) {
  const message = error instanceof ConfigError ? error.message : 'No se pudo iniciar el servidor STDIO.';
  process.stderr.write(`proxmox-mcp: ${message}\n`);
  process.exitCode = 1;
}
