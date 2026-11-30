import assert from 'node:assert/strict';
import test from 'node:test';
import { summarize } from '../dist/utils/metrics.js';

const MiB = 1024 ** 2;

test('calcula estadísticas y conserva huecos y ceros observados', () => {
  const rows = [
    { time: 4, cpu: 0.9, memused: 12 * MiB, memtotal: 16 * MiB, arcsize: 2 * MiB },
    { time: 2, cpu: 0.15 },
    { time: 1, cpu: 0, netin: 2 * MiB, pressurecpusome: 2 },
    { time: 5, cpu: null, memused: null, pressurecpusome: 4 },
    { time: 3, cpu: 0.8, memused: 0, memtotal: 0, unexpected: 90 },
  ];
  const result = summarize(rows, 'node', 'day', 'AVERAGE', 5);
  const cpu = result.metrics.find(metric => metric.name === 'cpu');
  assert.deepEqual(cpu, {
    name: 'cpu', unit: '%', last: 90, mean: 46.25, median: 47.5, p95: 90, p99: 90, max: 90, min: 0,
    peakTime: 4, trendPerDay: undefined, saturation: [{ from: 4, to: 4, samples: 1 }], saturationTruncated: false,
    valid: 4, missing: 1, coveragePct: 80, firstTime: 1, lastTime: 4,
    above: { threshold: 80, pct: 25 }, series: [0, 15, 80, 90, null],
  });
  const stats = new Map(result.metrics.map(metric => [metric.name, metric]));
  assert.equal(stats.get('memoryUtilization').last, 75);
  assert.equal(stats.get('memoryUtilization').missing, 4);
  assert.equal(stats.get('netIn').last, 2);
  assert.equal(stats.get('psiCpuSome').last, 4);
  assert.equal(stats.get('zfsArc').last, 2);
  assert.equal(stats.has('memoryAvailable'), false);
  assert.equal(stats.has('unexpected'), false);
  assert.deepEqual(result.seriesTimes, [1, 2, 3, 4, 5]);
});

test('distingue consolidación MAX, deduplica y reduce la serie temporal', () => {
  const rows = Array.from({ length: 1440 }, (_, time) => ({ time, diskread: MiB, mem: MiB, maxmem: 2 * MiB }));
  rows.push({ time: 1439, diskread: 3 * MiB, mem: MiB, maxmem: 2 * MiB });
  const result = summarize(rows, 'guest', 'month', 'MAX', 24);
  assert.equal(result.rows, 1440);
  assert.equal(result.seriesTimes.length, 24);
  assert.equal(result.seriesTimes[0], 0);
  assert.equal(result.seriesTimes.at(-1), 1439);
  assert.equal(result.metrics.find(metric => metric.name === 'diskRead').last, 3);
  assert.equal(result.metrics.some(metric => metric.name === 'memoryUtilization'), false);
  assert.deepEqual(summarize([], 'node', 'week', 'AVERAGE'), {
    timeframe: 'week', cf: 'AVERAGE', stepSeconds: undefined, windowCoveragePct: 0, rows: 0, from: null, to: null, metrics: [],
  });
  assert.throws(() => summarize([{ time: '1' }], 'node', 'day', 'AVERAGE'), { code: 'invalid_response' });
});

test('los huecos RRD no equivalen a cobertura ni a saturación continua', () => {
  const rows = Array.from({ length: 26 }, (_, i) => ({ time: 1_000_000 + i * 86400, cpu: i < 19 ? 0.99 : 0.95 }));
  const result = summarize(rows, 'node', 'week', 'AVERAGE');
  assert.equal(result.stepSeconds, 86400);
  assert.equal(result.rows, 7);
  assert.ok(result.windowCoveragePct < 3);
  const cpu = result.metrics.find(item => item.name === 'cpu');
  assert.equal(cpu.coveragePct, 100);
  assert.equal(cpu.max, 95);
  assert.equal(cpu.trendPerDay, undefined);
  assert.ok(cpu.saturation.every(interval => interval.samples === 1));
});
