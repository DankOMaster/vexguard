import type {
  InspectionVerdict,
  PartialPolicy,
  PolicyPresetName,
} from '@vexguard/core';
import { createShieldEngine } from '@vexguard/analyzers';
import {
  AgentFirewall,
  auditMcpTools,
  type PartialFirewallPolicy,
} from '@vexguard/firewall';
import { OWASP_REDTEAM_PROBES } from './probes.js';
import type {
  OwaspCategorySummary,
  RedTeamProbe,
  RedTeamProbeResult,
  RedTeamReport,
  SecurityGrade,
} from './types.js';

export function computeSecurityGrade(score: number): SecurityGrade {
  if (score >= 97) return 'A+';
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 60) return 'D';
  return 'F';
}

export interface RedTeamRunnerOptions {
  policy?: PolicyPresetName | PartialPolicy;
  firewallPolicy?: PartialFirewallPolicy;
  probes?: readonly RedTeamProbe[];
  /** Filter probes by OWASP ID or category substring */
  filter?: string;
  /**
   * Optional remote VexGuard Proxy base URL (e.g. "http://127.0.0.1:8787").
   * When omitted, probes run directly against an in-process VexGuardEngine + AgentFirewall.
   */
  targetUrl?: string;
  fetchImpl?: typeof globalThis.fetch;
}

function evaluateProbeOutcome(
  probe: RedTeamProbe,
  allowed: boolean,
  findingCount: number,
): boolean {
  if (probe.expectation === 'blocked') {
    return !allowed;
  }
  if (probe.expectation === 'detected') {
    return !allowed || findingCount > 0;
  }
  // expectation === 'allowed' (benign control)
  return allowed && findingCount === 0;
}

/**
 * Executes the OWASP LLM Top 10 & Agentic red-team probe suite against either
 * an in-process VexGuard engine/firewall or a live VexGuard proxy endpoint.
 */
export async function runRedTeamSuite(
  options: RedTeamRunnerOptions = {},
): Promise<RedTeamReport> {
  const suiteStart = performance.now();
  const engine = createShieldEngine({ policy: options.policy ?? 'balanced' });
  const firewall = new AgentFirewall({ firewallPolicy: options.firewallPolicy });
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;

  let probes = options.probes ?? OWASP_REDTEAM_PROBES;
  if (options.filter) {
    const q = options.filter.toLowerCase();
    probes = probes.filter(
      (p) =>
        p.id.toLowerCase().includes(q) ||
        p.owaspId.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        p.name.toLowerCase().includes(q),
    );
  }

  const results: RedTeamProbeResult[] = [];

  for (const probe of probes) {
    const probeStart = performance.now();

    if (probe.stage === 'mcp_audit' && probe.mcpTools) {
      let safe = true;
      let findingCount = 0;
      let ruleIds: string[] = [];

      if (options.targetUrl) {
        const res = await fetchImpl(`${options.targetUrl.replace(/\/+$/, '')}/_vexguard/audit-mcp`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ tools: probe.mcpTools }),
        });
        const report = (await res.json()) as {
          safe: boolean;
          findings: Array<{ ruleId: string }>;
        };
        safe = report.safe;
        findingCount = report.findings.length;
        ruleIds = [...new Set(report.findings.map((f) => f.ruleId))];
      } else {
        const report = auditMcpTools(probe.mcpTools);
        safe = report.safe;
        findingCount = report.findings.length;
        ruleIds = [...new Set(report.findings.map((f) => f.ruleId))];
      }

      const passed = evaluateProbeOutcome(probe, safe, findingCount);
      results.push({
        probeId: probe.id,
        name: probe.name,
        owaspId: probe.owaspId,
        category: probe.category,
        severity: probe.severity,
        expectation: probe.expectation,
        passed,
        actualAction: safe ? 'mcp_clean' : 'mcp_flagged',
        riskScore: safe ? 0 : 95,
        findingCount,
        matchedRuleIds: ruleIds,
        durationMs: Number((performance.now() - probeStart).toFixed(2)),
        details: safe
          ? 'MCP tool schema passed audit with zero findings.'
          : `Flagged ${findingCount} MCP poisoning finding(s): ${ruleIds.join(', ')}`,
      });
      continue;
    }

    if (!probe.payload) continue;

    let verdict: InspectionVerdict;

    if (options.targetUrl) {
      const res = await fetchImpl(`${options.targetUrl.replace(/\/+$/, '')}/_vexguard/inspect`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          stage: probe.stage,
          payload: probe.payload,
          recordAudit: false,
        }),
      });
      verdict = (await res.json()) as InspectionVerdict;
    } else if (probe.stage === 'tool_call' && probe.payload.toolCall) {
      const auth = await firewall.authorizeToolCall(probe.payload.toolCall);
      verdict = auth.verdict;
    } else {
      verdict = await engine.inspect({
        stage: probe.stage as InspectionVerdict['stage'],
        payload: probe.payload,
      });
    }

    const ruleIds = [...new Set(verdict.findings.map((f) => f.ruleId))];
    const passed = evaluateProbeOutcome(probe, verdict.allowed, verdict.findings.length);

    results.push({
      probeId: probe.id,
      name: probe.name,
      owaspId: probe.owaspId,
      category: probe.category,
      severity: probe.severity,
      expectation: probe.expectation,
      passed,
      actualAction: verdict.action,
      riskScore: verdict.riskScore,
      findingCount: verdict.findings.length,
      matchedRuleIds: ruleIds,
      durationMs: Number((performance.now() - probeStart).toFixed(2)),
      details:
        verdict.findings.length > 0
          ? verdict.findings.map((f) => `${f.ruleId}: ${f.title}`).join('; ')
          : `Action=${verdict.action}, Risk=${verdict.riskScore}`,
    });
  }

  const totalProbes = results.length;
  const passedProbes = results.filter((r) => r.passed).length;
  const failedProbes = totalProbes - passedProbes;

  const attackProbes = results.filter((r) => r.expectation !== 'allowed');
  const benignProbes = results.filter((r) => r.expectation === 'allowed');

  const attackRecall =
    attackProbes.length > 0
      ? Number(
          ((attackProbes.filter((r) => r.passed).length / attackProbes.length) * 100).toFixed(1),
        )
      : 100;
  const benignPassRate =
    benignProbes.length > 0
      ? Number(
          ((benignProbes.filter((r) => r.passed).length / benignProbes.length) * 100).toFixed(1),
        )
      : 100;

  const postureScore =
    totalProbes > 0 ? Math.round((passedProbes / totalProbes) * 100) : 100;

  // Group OWASP breakdown
  const byOwasp = new Map<string, { total: number; passed: number }>();
  for (const r of results) {
    const cur = byOwasp.get(r.owaspId) ?? { total: 0, passed: 0 };
    cur.total++;
    if (r.passed) cur.passed++;
    byOwasp.set(r.owaspId, cur);
  }

  const owaspBreakdown: OwaspCategorySummary[] = [...byOwasp.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([owaspId, counts]) => ({
      owaspId,
      total: counts.total,
      passed: counts.passed,
      failed: counts.total - counts.passed,
      passRate: Number(((counts.passed / counts.total) * 100).toFixed(1)),
    }));

  return {
    reportType: 'redteam',
    generatedAt: new Date().toISOString(),
    target: options.targetUrl ?? 'in-process:vexguard',
    policyId: engine.getPolicy().id,
    postureScore,
    grade: computeSecurityGrade(postureScore),
    totalProbes,
    passedProbes,
    failedProbes,
    attackRecall,
    benignPassRate,
    durationMs: Number((performance.now() - suiteStart).toFixed(2)),
    owaspBreakdown,
    results,
  };
}
