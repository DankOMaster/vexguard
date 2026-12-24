import {
  type Action,
  type Finding,
  type InspectionPayload,
  type InspectionStage,
  type InspectionVerdict,
  type PartialPolicy,
  type PolicyPresetName,
  type Severity,
  type VexGuardPolicy,
} from '@vexguard/core';
import { createShieldEngine, DlpVault, type VaultAuditEntry } from '@vexguard/analyzers';
import {
  AgentFirewall,
  auditMcpTools,
  type McpAuditReport,
  type McpToolDefinition,
} from '@vexguard/firewall';

export interface TelemetryEvent {
  id: number;
  traceId: string;
  timestamp: string;
  provider: string;
  model: string;
  stage: InspectionStage;
  endpoint: string;
  allowed: boolean;
  action: Action;
  riskScore: number;
  severity: Severity;
  findingCount: number;
  redactedCount: number;
  durationMs: number;
  findings: Finding[];
}

export interface DashboardStats {
  totalRequests: number;
  blockedRequests: number;
  redactedRequests: number;
  warnedRequests: number;
  allowedRequests: number;
  avgRiskScore: number;
  avgLatencyMs: number;
  bySeverity: Record<Severity, number>;
  byAction: Record<Action, number>;
  topRules: Array<{ ruleId: string; title: string; count: number; severity: Severity }>;
}

export interface DlpPreviewResult {
  redactedText: string;
  rehydratedPiiOnly: string;
  tokenCount: number;
  auditSummary: VaultAuditEntry[];
}

export type RuntimeMode = 'local' | 'proxy';

export class DashboardRuntime {
  private engine = createShieldEngine({ policy: 'balanced' });
  private firewall = new AgentFirewall();
  private localEvents: TelemetryEvent[] = [];
  private nextId = 1;

  getPolicy(): VexGuardPolicy {
    return this.engine.getPolicy();
  }

  setLocalPolicy(preset: PolicyPresetName, overrides?: PartialPolicy): VexGuardPolicy {
    if (overrides) {
      this.engine.setPolicy(overrides, preset);
    } else {
      this.engine.setPolicy(preset);
    }
    return this.engine.getPolicy();
  }

  getLocalEvents(): TelemetryEvent[] {
    return [...this.localEvents];
  }

  clearLocalEvents(): void {
    this.localEvents = [];
  }

  computeStats(events: TelemetryEvent[]): DashboardStats {
    const totalRequests = events.length;
    const bySeverity: Record<Severity, number> = {
      info: 0,
      low: 0,
      medium: 0,
      high: 0,
      critical: 0,
    };
    const byAction: Record<Action, number> = {
      allow: 0,
      log: 0,
      warn: 0,
      redact: 0,
      require_approval: 0,
      block: 0,
    };

    let blockedRequests = 0;
    let redactedRequests = 0;
    let warnedRequests = 0;
    let allowedRequests = 0;
    let riskSum = 0;
    let latSum = 0;
    const ruleMap = new Map<
      string,
      { ruleId: string; title: string; count: number; severity: Severity }
    >();

    for (const ev of events) {
      bySeverity[ev.severity]++;
      byAction[ev.action]++;
      riskSum += ev.riskScore;
      latSum += ev.durationMs;
      if (!ev.allowed) blockedRequests++;
      else allowedRequests++;
      if (ev.redactedCount > 0 || ev.action === 'redact') redactedRequests++;
      if (ev.action === 'warn') warnedRequests++;

      for (const f of ev.findings) {
        const cur = ruleMap.get(f.ruleId);
        if (cur) cur.count++;
        else
          ruleMap.set(f.ruleId, {
            ruleId: f.ruleId,
            title: f.title,
            count: 1,
            severity: f.severity,
          });
      }
    }

    return {
      totalRequests,
      blockedRequests,
      redactedRequests,
      warnedRequests,
      allowedRequests,
      avgRiskScore: totalRequests ? Number((riskSum / totalRequests).toFixed(1)) : 0,
      avgLatencyMs: totalRequests ? Number((latSum / totalRequests).toFixed(2)) : 0,
      bySeverity,
      byAction,
      topRules: [...ruleMap.values()].sort((a, b) => b.count - a.count).slice(0, 8),
    };
  }

  async inspect(
    mode: RuntimeMode,
    proxyUrl: string,
    stage: InspectionStage,
    payload: InspectionPayload,
  ): Promise<{ verdict: InspectionVerdict; event: TelemetryEvent }> {
    let verdict: InspectionVerdict;

    if (mode === 'proxy') {
      const res = await fetch(`${proxyUrl.replace(/\/+$/, '')}/_vexguard/inspect`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ stage, payload, recordAudit: true }),
      });
      if (!res.ok) {
        throw new Error(`Proxy inspect failed with HTTP ${res.status}`);
      }
      verdict = (await res.json()) as InspectionVerdict;
    } else if (stage === 'tool_call' && payload.toolCall) {
      const auth = await this.firewall.authorizeToolCall(payload.toolCall);
      verdict = auth.verdict;
    } else {
      verdict = await this.engine.inspect({ stage, payload });
    }

    const event: TelemetryEvent = {
      id: this.nextId++,
      traceId: verdict.traceId,
      timestamp: verdict.timestamp,
      provider: mode === 'proxy' ? 'live-proxy' : 'browser-engine',
      model: stage === 'tool_call' ? (payload.toolCall?.name ?? 'tool') : 'client-sandbox',
      stage: verdict.stage,
      endpoint: stage === 'tool_call' ? '/firewall/tool_call' : `/inspect/${stage}`,
      allowed: verdict.allowed,
      action: verdict.action,
      riskScore: verdict.riskScore,
      severity: verdict.severity,
      findingCount: verdict.findings.length,
      redactedCount: verdict.action === 'redact' ? verdict.findings.length : 0,
      durationMs: verdict.durationMs,
      findings: verdict.findings,
    };

    if (mode === 'local') {
      this.localEvents = [event, ...this.localEvents].slice(0, 200);
    }

    return { verdict, event };
  }

  redactPreview(text: string): DlpPreviewResult {
    const vault = new DlpVault();
    const res = vault.redact(text);
    const rehydratedPiiOnly = vault.rehydrate(res.redactedText, {
      allowedCategories: ['dlp.pii'],
    });
    return {
      redactedText: res.redactedText,
      rehydratedPiiOnly,
      tokenCount: res.tokenCount,
      auditSummary: vault.getAuditSummary(),
    };
  }

  auditMcp(tools: McpToolDefinition[]): McpAuditReport {
    return auditMcpTools(tools);
  }
}
