import type { Action, Finding, InspectionVerdict } from '@vexguard/core';

export class VexGuardBlockedError extends Error {
  readonly traceId: string;
  readonly action: Action;
  readonly riskScore: number;
  readonly findings: Finding[];
  readonly verdict: InspectionVerdict;
  readonly toolName?: string;

  constructor(verdict: InspectionVerdict, options?: { message?: string; toolName?: string }) {
    const primary = verdict.findings[0]?.title ?? 'Security policy violation';
    super(options?.message ?? `Blocked by VexGuard: ${primary} (trace ${verdict.traceId})`);
    this.name = 'VexGuardBlockedError';
    this.traceId = verdict.traceId;
    this.action = verdict.action;
    this.riskScore = verdict.riskScore;
    this.findings = verdict.findings;
    this.verdict = verdict;
    this.toolName = options?.toolName;
  }
}
