import { z } from 'zod';
import { cf, timeframe } from '../proxmox/endpoints.js';
import { number, parse } from '../proxmox/schemas.js';

const MiB = 1024 ** 2;
const GiB = 1024 ** 3;
const positive = (value: unknown) =>
  typeof value === 'number' && Number.isFinite(value) && value >= 0 &&
  value <= Number.MAX_SAFE_INTEGER ? value : undefined;
const round = (value: number) => Number(value.toFixed(3));

type Unit = '%' | 'MiB' | 'GiB' | 'MiB/s' | 'load' | 'CPU';
type Metric = readonly [key: string, unit: Unit, divisor: number, above?: number, total?: string];

const common = {
  cpu: ['cpu', '%', 0.01, 80],
  psiCpuSome: ['pressurecpusome', '%', 1, 10],
  psiMemorySome: ['pressurememorysome', '%', 1, 10],
  psiMemoryFull: ['pressurememoryfull', '%', 1, 5],
  psiIoSome: ['pressureiosome', '%', 1, 10],
  psiIoFull: ['pressureiofull', '%', 1, 5],
  netIn: ['netin', 'MiB/s', MiB],
  netOut: ['netout', 'MiB/s', MiB],
} as const satisfies Record<string, Metric>;

const nodeMetrics = {
  ...common,
  memoryUsed: ['memused', 'MiB', MiB],
  memoryTotal: ['memtotal', 'MiB', MiB],
  memoryAvailable: ['memavailable', 'MiB', MiB],
  memoryUtilization: ['memused', '%', 0.01, 85, 'memtotal'],
  swapUsed: ['swapused', 'MiB', MiB],
  swapTotal: ['swaptotal', 'MiB', MiB],
  swapUtilization: ['swapused', '%', 0.01, 25, 'swaptotal'],
  load1m: ['loadavg', 'load', 1],
  cpuCapacity: ['maxcpu', 'CPU', 1],
  rootUsed: ['rootused', 'GiB', GiB],
  rootTotal: ['roottotal', 'GiB', GiB],
  rootUtilization: ['rootused', '%', 0.01, 85, 'roottotal'],
  ioWait: ['iowait', '%', 0.01, 10],
  zfsArc: ['arcsize', 'MiB', MiB],
} as const satisfies Record<string, Metric>;

const guestMetrics = {
  ...common,
  psiCpuFull: ['pressurecpufull', '%', 1, 5],
  cpuCapacity: ['maxcpu', 'CPU', 1],
  memoryUsed: ['mem', 'MiB', MiB],
  memoryLimit: ['maxmem', 'MiB', MiB],
  memoryUtilization: ['mem', '%', 0.01, 85, 'maxmem'],
  memoryOnHost: ['memhost', 'MiB', MiB],
  diskUsed: ['disk', 'GiB', GiB],
  diskCapacity: ['maxdisk', 'GiB', GiB],
  diskUtilization: ['disk', '%', 0.01, 85, 'maxdisk'],
  diskRead: ['diskread', 'MiB/s', MiB],
  diskWrite: ['diskwrite', 'MiB/s', MiB],
} as const satisfies Record<string, Metric>;

const storageMetrics = {
  storageUsed: ['used', 'GiB', GiB],
  storageTotal: ['total', 'GiB', GiB],
  storageUtilization: ['used', '%', 0.01, 85, 'total'],
} as const satisfies Record<string, Metric>;

const epoch = z.int().min(0);
const rawRows = z.array(z.object({ time: epoch }).catchall(z.unknown())).max(2400);
const metricName = z.enum([...new Set([...Object.keys(nodeMetrics), ...Object.keys(guestMetrics), ...Object.keys(storageMetrics)])]);
const MAX_SERIES_POINTS = 24;
const metricStats = z.object({
  name: metricName, unit: z.enum(['%', 'MiB', 'GiB', 'MiB/s', 'load', 'CPU']),
  last: number, mean: number, median: number, p95: number, p99: number, max: number, min: number,
  peakTime: epoch, trendPerDay: z.number().optional(),
  saturation: z.array(z.object({ from: epoch, to: epoch, samples: z.int() })).max(12).optional(),
  saturationTruncated: z.boolean().optional(),
  valid: z.int().positive(), missing: z.int().nonnegative(), coveragePct: number,
  firstTime: epoch, lastTime: epoch,
  above: z.object({ threshold: number, pct: number }).optional(),
  series: z.array(number.nullable()).max(MAX_SERIES_POINTS).optional(),
});
export const metricsOutput = z.object({
  timeframe, cf, stepSeconds: z.int().positive().optional(), windowCoveragePct: number, rows: z.int().nonnegative(), from: epoch.nullable(), to: epoch.nullable(),
  seriesTimes: z.array(epoch).max(MAX_SERIES_POINTS).optional(),
  metrics: z.array(metricStats).max(24),
});
export const seriesPoints = z.int().min(2).max(MAX_SERIES_POINTS);

const numericFields = new Set([...Object.values(nodeMetrics), ...Object.values(guestMetrics), ...Object.values(storageMetrics)].flatMap(
  ([key, , , , total]: Metric) => total ? [key, total] : [key]));
export function projectRrd(raw: unknown) {
  return parse(rawRows, raw).map(({ time, ...row }) => ({ ...Object.fromEntries(Object.entries(row)
    .filter(([key, value]) => numericFields.has(key) && positive(value) !== undefined)), time }));
}

export function summarize(raw: unknown, kind: 'node' | 'guest' | 'storage', frame: z.infer<typeof timeframe>,
  consolidation: z.infer<typeof cf>, points?: number) {
  const unique = new Map(parse(rawRows, raw).map(row => [row.time, row]));
  const sortedRows = [...unique.values()].sort((a, b) => a.time - b.time);
  const windowSeconds = { day: 86400, week: 604800, month: 2592000 }[frame];
  const windowStart = (sortedRows.at(-1)?.time ?? 0) - windowSeconds;
  const rows = sortedRows.filter(row => row.time > windowStart);
  const count = points === undefined ? 0 : Math.min(points, rows.length);
  const selected = Array.from({ length: count }, (_, i) =>
    count === 1 ? 0 : Math.round(i * (rows.length - 1) / (count - 1)));
  const steps = rows.slice(1).map((row, i) => row.time - rows[i]!.time).sort((a, b) => a - b);
  const stepSeconds = steps[Math.floor(steps.length / 2)];
  // A gap between timestamps is not evidence of a larger RRD bucket.
  const coverageStep = Math.min(stepSeconds ?? 0, frame === 'day' ? 60 : 1800);
  const coveredSeconds = rows.reduce((seconds, row, i) => seconds +
    Math.max(0, row.time - Math.max(windowStart, row.time - coverageStep, rows[i - 1]?.time ?? windowStart)), 0);
  const windowCoveragePct = round(coveredSeconds / windowSeconds * 100);
  const definitions: Record<string, Metric> = kind === 'node' ? nodeMetrics : kind === 'guest' ? guestMetrics : storageMetrics;
  const result: z.infer<typeof metricStats>[] = [];

  for (const [name, [key, unit, divisor, threshold, total]] of Object.entries(definitions)) {
    // Independent MAX series cannot establish the maximum of a per-sample ratio.
    if (total && consolidation === 'MAX') continue;
    const values = rows.map(row => {
      const value = positive(row[key]);
      if (value === undefined) return null;
      const capacity = total ? positive(row[total]) : 1;
      if (!capacity) return null;
      return positive(value / capacity / divisor) ?? null;
    });
    const valid = values.flatMap((value, i) => value === null ? [] : [{ value, time: rows[i]!.time }]);
    if (!valid.length) continue;

    const sorted = valid.map(sample => sample.value).sort((a, b) => a - b);
    const middle = Math.floor(sorted.length / 2);
    const median = sorted.length % 2 === 0
      ? (sorted[middle - 1]! + sorted[middle]!) / 2 : sorted[middle]!;
    const latest = valid.at(-1)!;
    const peak = valid.find(sample => sample.value === sorted.at(-1))!;
    const saturation: { from: number; to: number; samples: number }[] = [];
    if (threshold !== undefined && stepSeconds) {
      for (const sample of valid) {
        if (sample.value <= threshold) continue;
        const last = saturation.at(-1);
        if (last && sample.time - last.to === coverageStep) {
          last.to = sample.time;
          last.samples++;
        } else saturation.push({ from: sample.time, to: sample.time, samples: 1 });
      }
    }
    const half = Math.floor(rows.length / 2);
    const first = values.slice(0, half).filter(value => value !== null);
    const second = values.slice(half).filter(value => value !== null);
    const average = (set: number[]) => set.reduce((sum, val) => sum + val, 0) / set.length;
    const trendPerDay = windowCoveragePct >= 70 && stepSeconds && steps.every(step => step === stepSeconds) && half >= 4 &&
      first.length >= half * 0.8 && second.length >= (rows.length - half) * 0.8
      ? round((average(second) - average(first)) * 86400 / (half * stepSeconds)) : undefined;
    result.push({
      name, unit, last: round(latest.value),
      mean: round(sorted.reduce((sum, value) => sum + value, 0) / sorted.length),
      median: round(median), p95: round(sorted[Math.ceil(sorted.length * 0.95) - 1]!),
      p99: round(sorted[Math.ceil(sorted.length * 0.99) - 1]!), peakTime: peak.time, trendPerDay,
      saturation: threshold === undefined ? undefined : saturation.slice(0, 12),
      saturationTruncated: threshold === undefined ? undefined : saturation.length > 12,
      max: round(sorted.at(-1)!), min: round(sorted[0]!),
      valid: valid.length, missing: rows.length - valid.length,
      coveragePct: round(valid.length / rows.length * 100),
      firstTime: valid[0]!.time, lastTime: latest.time,
      ...(threshold === undefined ? {} : {
        above: { threshold, pct: round(100 * sorted.filter(value => value > threshold).length / sorted.length) },
      }),
      ...(points === undefined ? {} : {
        series: selected.map(i => values[i] === null ? null : round(values[i]!)),
      }),
    });
  }
  return {
    timeframe: frame, cf: consolidation, stepSeconds, windowCoveragePct, rows: rows.length,
    from: rows[0]?.time ?? null, to: rows.at(-1)?.time ?? null,
    ...(points === undefined ? {} : { seriesTimes: selected.map(i => rows[i]!.time) }),
    metrics: result,
  };
}
