import { useState } from 'react';
import type {
  InspectionPayload,
  InspectionStage,
  InspectionVerdict,
  PolicyPresetName,
  VexGuardPolicy,
} from '@vexguard/core';
import type { McpAuditReport, McpToolDefinition } from '@vexguard/firewall';
import { POISONED_MCP_MANIFEST, QUICK_EXAMPLES } from '../presets.js';
import type { DashboardStats, TelemetryEvent } from '../runtime.js';

interface MonitorTabProps {
  stats: DashboardStats;
  events: TelemetryEvent[];
  policy: VexGuardPolicy;
  onApplyPolicy: (preset: PolicyPresetName) => Promise<void>;
  onRunInspect: (stage: InspectionStage, payload: InspectionPayload) => Promise<InspectionVerdict>;
  onAuditMcp: (tools: McpToolDefinition[]) => McpAuditReport;
  onClearEvents: () => void;
}

const LEVELS: ReadonlyArray<{
  id: PolicyPresetName;
  name: string;
  desc: string;
}> = [
  {
    id: 'permissive',
    name: 'Relaxed',
    desc: 'Only blocks clear critical attacks. Masks secret keys.',
  },
  {
    id: 'balanced',
    name: 'Recommended',
    desc: 'Best everyday balance: stops attacks, hides secrets & PII.',
  },
  {
    id: 'strict',
    name: 'Maximum',
    desc: 'Zero-trust mode for high-security apps & autonomous agents.',
  },
  {
    id: 'audit-only',
    name: 'Watch Only',
    desc: 'Logs every threat without blocking anything (great for testing).',
  },
];

export function MonitorTab(props: MonitorTabProps) {
  const [healthScore, setHealthScore] = useState<{ passed: number; total: number } | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(false);

  const currentPreset = (props.policy.id.replace('preset:', '') || 'balanced') as PolicyPresetName;

  const runHealthCheck = async () => {
    setCheckingHealth(true);
    let passed = 0;
    const total = QUICK_EXAMPLES.length + 1;

    for (const ex of QUICK_EXAMPLES) {
      const payload: InspectionPayload =
        ex.stage === 'tool_call'
          ? { toolCall: { name: ex.toolName ?? 'tool', arguments: ex.toolArgs ?? {} } }
          : { text: ex.text ?? '' };
      const v = await props.onRunInspect(ex.stage, payload);
      const ok =
        ex.badge === 'SAFE'
          ? v.allowed && v.findings.length === 0
          : ex.badge === 'SECRETS'
            ? v.findings.length > 0
            : !v.allowed;
      if (ok) passed++;
    }

    const mcp = props.onAuditMcp([POISONED_MCP_MANIFEST[0]!]);
    if (!mcp.safe) passed++;

    setHealthScore({ passed, total });
    setCheckingHealth(false);
  };

  return (
    <>
      <header className="page-header">
        <div>
          <div className="page-kicker">LIVE ACTIVITY &amp; PROTECTION LEVEL</div>
          <h1 className="page-title">Monitor &amp; Settings</h1>
          <p className="page-desc">
            Choose your protection level, run a 1-click security self-test, and review recent
            checks.
          </p>
        </div>
        <div className="chip-row">
          <button
            type="button"
            className="btn btn-primary"
            disabled={checkingHealth}
            onClick={() => void runHealthCheck()}
          >
            {checkingHealth ? 'Testing Defenses…' : 'Run Security Health Check'}
          </button>
          <button type="button" className="btn" onClick={props.onClearEvents}>
            Clear Log
          </button>
        </div>
      </header>

      {/* Simple 4-Level Protection Picker */}
      <section className="card">
        <h2 className="card-title">Protection Level</h2>
        <div className="grid-4">
          {LEVELS.map((lvl) => {
            const active = currentPreset === lvl.id;
            return (
              <button
                key={lvl.id}
                type="button"
                onClick={() => void props.onApplyPolicy(lvl.id)}
                style={{
                  textAlign: 'left',
                  padding: '12px 14px',
                  borderRadius: 10,
                  cursor: 'pointer',
                  background: active ? 'rgba(16, 185, 129, 0.12)' : 'var(--bg-input)',
                  border: `1px solid ${active ? 'var(--accent-emerald)' : 'var(--border-subtle)'}`,
                  color: 'var(--text-primary)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 5,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <strong style={{ fontSize: 14 }}>{lvl.name}</strong>
                  {active && <span className="badge badge-allow">ACTIVE</span>}
                </div>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{lvl.desc}</span>
              </button>
            );
          })}
        </div>
      </section>

      {/* KPI Summary */}
      <section className="grid-4">
        <div className="card">
          <h2 className="card-title">Checks Run</h2>
          <div className="kpi-val tabular">{props.stats.totalRequests}</div>
          <div className="kpi-sub">Avg speed: {props.stats.avgLatencyMs}ms</div>
        </div>
        <div className="card">
          <h2 className="card-title">Attacks Blocked</h2>
          <div className="kpi-val tabular" style={{ color: 'var(--accent-rose)' }}>
            {props.stats.blockedRequests}
          </div>
          <div className="kpi-sub">Stopped before execution</div>
        </div>
        <div className="card">
          <h2 className="card-title">Secrets Masked</h2>
          <div className="kpi-val tabular" style={{ color: 'var(--accent-cyan)' }}>
            {props.stats.redactedRequests}
          </div>
          <div className="kpi-sub">Kept away from AI providers</div>
        </div>
        <div className="card">
          <h2 className="card-title">Health Check Grade</h2>
          <div className="kpi-val" style={{ color: 'var(--accent-emerald)' }}>
            {healthScore
              ? healthScore.passed === healthScore.total
                ? 'A+'
                : `${Math.round((healthScore.passed / healthScore.total) * 100)}%`
              : 'Ready'}
          </div>
          <div className="kpi-sub">
            {healthScore
              ? `${healthScore.passed} / ${healthScore.total} security tests passed`
              : 'Click “Run Security Health Check” above'}
          </div>
        </div>
      </section>

      {/* Recent Activity Log */}
      <section className="card">
        <h2 className="card-title">Recent Security Checks ({props.events.length})</h2>
        {props.events.length === 0 ? (
          <div className="code-box" style={{ color: 'var(--text-muted)' }}>
            No checks logged yet — try any example in “Quick Test” or click “Run Security Health
            Check” above.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Type</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Summary</th>
                  <th scope="col">Speed</th>
                </tr>
              </thead>
              <tbody>
                {props.events.slice(0, 25).map((ev) => (
                  <tr key={`${ev.id}-${ev.traceId}`}>
                    <td className="mono" style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>
                      {ev.timestamp.slice(11, 19)}
                    </td>
                    <td className="mono">{ev.stage}</td>
                    <td>
                      <span className={`badge badge-${ev.action}`}>
                        {!ev.allowed ? 'BLOCKED' : ev.action === 'redact' ? 'MASKED' : 'SAFE'}
                      </span>
                    </td>
                    <td>
                      {ev.findings[0]?.title ?? 'Clean — no threats detected'}
                    </td>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {ev.durationMs}ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
