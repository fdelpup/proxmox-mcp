import { z } from 'zod';
import type { ProxmoxClient } from '../proxmox/client.js';
import { node, rrdArgs } from '../proxmox/endpoints.js';
import { analyzeFirewall, readTopology, section, sectionSchema, sectionsPaging, securityOutput, topologyOutput } from './audit-data.js';
import { readBackup, readServices, backupOutput, servicesOutput } from './recovery.js';
import { readDisks, diskOutput } from './storage.js';
import { readCapacity, readUsage, capacityOutput, usageOutput } from './capacity.js';

const output = { topology: topologyOutput, firewall: securityOutput, storage: diskOutput, backup: backupOutput,
  maintenance: servicesOutput, performance: usageOutput, capacity: capacityOutput };
const sectionName = z.enum(['topology', 'firewall', 'storage', 'backup', 'maintenance', 'performance', 'capacity']);
const detail = z.enum(['summary', 'detailed']);
export const healthInput = z.strictObject({ node, ...sectionsPaging, detail: detail.default('summary'),
  sections: z.array(sectionName).min(1).max(7).default(['capacity', 'storage', 'backup', 'maintenance']),
  timeframe: rrdArgs.timeframe.default('week'), smart: z.boolean().default(false) });
export const healthOutput = z.object({ node, detail, coverage: z.array(sectionName),
  topology: sectionSchema(output.topology).optional(), firewall: sectionSchema(output.firewall).optional(),
  storage: sectionSchema(output.storage).optional(), backup: sectionSchema(output.backup).optional(),
  maintenance: sectionSchema(output.maintenance).optional(), performance: sectionSchema(output.performance).optional(),
  capacity: sectionSchema(output.capacity).optional() });

export async function readHealth(client: ProxmoxClient, args: z.output<typeof healthInput>, signal: AbortSignal, outputBytes: number) {
  const { node, detail, limit, offset, timeframe, smart } = args;
  const common = { node, detail, limit, offset };
  const readers = {
    topology: () => readTopology(client, common, signal),
    firewall: () => analyzeFirewall(client, common, signal),
    storage: () => readDisks(client, { ...common, smart }, signal),
    backup: () => readBackup(client, common, signal),
    maintenance: () => readServices(client, common, signal),
    performance: () => readUsage(client, { node, limit, offset, timeframe, guests: detail === 'detailed' }, signal),
    capacity: () => readCapacity(client, { node, reservePct: 20 }, signal),
  };
  const coverage = [...new Set(args.sections)];
  // An audit of the firewall already contains its own topology.
  const result: Record<string, unknown> = { node, detail, coverage };
  function retain(key: keyof typeof output, value: unknown) {
    result[key] = value;
    const text = JSON.stringify(result);
    const size = Buffer.byteLength(text) + Buffer.byteLength(JSON.stringify(text));
    if (size + 2048 > outputBytes) result[key] = { error: 'response_too_large' };
  }
  for (const key of coverage) {
    if (key === 'topology' && coverage.includes('firewall')) continue;
    if (key === 'firewall') {
      const firewall = await section(readers.firewall());
      retain('firewall', firewall);
      if (coverage.includes('topology')) retain('topology', firewall.data ? { data: firewall.data.topology } : firewall);
    } else {
      retain(key, await section<unknown>(readers[key]()));
    }
  }
  return result;
}
