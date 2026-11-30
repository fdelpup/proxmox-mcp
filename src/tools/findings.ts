import { z } from 'zod';

export const finding = z.object({
  id: z.string(), category: z.string(), severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
  resource: z.string(), evidence: z.string(), source: z.string(), observedAt: z.string(),
  explanation: z.string(), recommendation: z.string(),
  confidence: z.enum(['high', 'medium', 'low']),
  kind: z.enum(['observed', 'calculated', 'inferred', 'unavailable', 'not_verified', 'recommended']),
  limitations: z.array(z.string()),
});

export function assess(category: string, id: string, resource: string, severity: z.output<typeof finding>['severity'],
  evidence: string, source: string, explanation: string, recommendation: string,
  limitations: string[] = [], kind: z.output<typeof finding>['kind'] = 'observed'): z.output<typeof finding> {
  return { id: category + '.' + id, category, resource, severity, evidence, source,
    explanation, recommendation, limitations, kind, observedAt: new Date().toISOString(),
    confidence: kind === 'inferred' ? 'medium' : 'high' };
}
