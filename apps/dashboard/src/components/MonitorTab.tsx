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
import type { DashboardStats, RuntimeMode, TelemetryEvent } from '../runtime.js';
import { ActivityIcon, ShieldIcon } from './Icons.js';

interface MonitorTabProps {
  stats: DashboardStats;
  events: TelemetryEvent[];
  policy: VexGuardPolicy;
  mode: RuntimeMode;
  proxyUrl: string;
  onModeChange: (mode: RuntimeMode) => void;
  onProxyUrlChange: (url: string) => void;
  onApplyPolicy: (preset: PolicyPresetName) => Promise<void>;
  onRunInspect: (stage: InspectionStage, payload: InspectionPayload) => Promise<InspectionVerdict>;
  onAuditMcp: (tools: McpToolDefinition[]) => McpAuditReport;
  onClearEvents: () => void;
}

const LEVELS: ReadonlyArray<{ id: PolicyPresetName; name: string; desc: string }> = [
  { id: 'permissive', name: 'Relaxed', desc: 'Blocks only clear critical attacks; masks secret keys.' },
  { id: 'balanced', name: 'Recommended', desc: 'Balanced everyday defense for prompts, secrets & agents.' },
  { id: 'strict', name: 'Maximum', desc: 'Zero-trust posture with strict thresholds & fail-closed.' },
  { id: 'audit-only', name: 'Watch Only', desc: 'Logs every threat without blocking (safe shadow mode).' },
];

export function MonitorTab(props: MonitorTabProps) {
  const [healthScore, setHealthScore] = useState<{ passed: number; total: number } | null>(null);
  const [checking, setChecking] = useState(false);

  const currentPreset = (props.policy.id.replace('preset:', '') || 'balanced') as PolicyPresetName;

  const runHealthCheck = async () => {
    setChecking(true);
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
    setChecking(false);
  };

  return (
    <>
      <section className="hero-head">
        <div>
          <div className="hero-kicker">
            <ActivityIcon size={13} />
            <span>TELEMETRY, HEALTH CHECK &amp; POLICY</span>
          </div>
          <h1 className="hero-title">Live Monitor &amp; Protection Settings</h1>
          <p className="hero-sub">
            Tune protection sensitivity, connect to a live local proxy over SSE, run an instant
            OWASP self-test, and review recent inspection events.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button
            type="button"
            className="btn btn-primary"
            disabled={checking}
            onClick={() => void runHealthCheck()}
          >
            <ShieldIcon size={15} />
            <span>{checking ? 'Testing Defenses…' : 'Run Security Health Check'}</span>
          </button>
          <button type="button" className="btn btn-ghost" onClick={props.onClearEvents}>
            Clear Log
          </button>
        </div>
      </section>

      <section className="grid-4">
        <div className="kpi-card">
          <span className="kpi-label">Checks Run</span>
          <span className="kpi-num tabular">{props.stats.totalRequests}</span>
          <span className="kpi-note">Avg speed {props.stats.avgLatencyMs}ms</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Attacks Blocked</span>
          <span className="kpi-num tabular" style={{ color: 'var(--rose)' }}>
            {props.stats.blockedRequests}
          </span>
          <span className="kpi-note">Stopped before execution</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Secrets Masked</span>
          <span className="kpi-num tabular" style={{ color: 'var(--sky)' }}>
            {props.stats.redactedRequests}
          </span>
          <span className="kpi-note">Tokenized before upstream</span>
        </div>
        <div className="kpi-card">
          <span className="kpi-label">Self-Test Grade</span>
          <span className="kpi-num" style={{ color: 'var(--emerald)' }}>
            {healthScore
              ? healthScore.passed === healthScore.total
                ? 'A+'
                : `${Math.round((healthScore.passed / healthScore.total) * 100)}%`
              : 'Ready'}
          </span>
          <span className="kpi-note">
            {healthScore
              ? `${healthScore.passed}/${healthScore.total} security checks passed`
              : 'Run Health Check above'}
          </span>
        </div>
      </section>

      <section className="grid-2">
        <div className="surface">
          <span className="pane-label">Protection Level</span>
          <div className="grid-2" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10 }}>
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
                    background: active ? 'var(--emerald-soft)' : 'var(--bg-input)',
                    border: `1px solid ${active ? 'var(--emerald-border)' : 'var(--border-hairline)'}`,
                    color: 'var(--text-primary)',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 4,
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong style={{ fontSize: 13.5 }}>{lvl.name}</strong>
                    {active && <span className="badge badge-safe">ON</span>}
                  </div>
                  <span style={{ fontSize: 12, color: 'var(--text-secondary)', lineHeight: 1.45 }}>
                    {lvl.desc}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="surface">
          <span className="pane-label">Runtime Connection</span>
          <div className="scenario-rail">
            <button
              type="button"
              className={`scenario-btn ${props.mode === 'local' ? 'active' : ''}`}
              onClick={() => props.onModeChange('local')}
            >
              Built-in Browser Engine
            </button>
            <button
              type="button"
              className={`scenario-btn ${props.mode === 'proxy' ? 'active' : ''}`}
              onClick={() => props.onModeChange('proxy')}
            >
              Connect to Local Proxy (SSE)
            </button>
          </div>

          {props.mode === 'proxy' ? (
            <label style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                PROXY URL (RUN `node packages/cli/dist/bin.js proxy` FIRST)
              </span>
              <input
                className="input mono"
                value={props.proxyUrl}
                onChange={(e) => props.onProxyUrlChange(e.target.value)}
                placeholder="http://127.0.0.1:8787"
              />
            </label>
          ) : (
            <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.55 }}>
              VexGuard’s full detection engine runs locally inside your browser tab right now. Switch
              to <strong>Connect to Local Proxy</strong> to stream real OpenAI, Anthropic, or Ollama
              requests live over Server-Sent Events.
            </p>
          )}
        </div>
      </section>

      <section className="surface">
        <div className="pane-head">
          <span className="pane-label">Recent Activity Log ({props.events.length})</span>
          <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
            Newest first
          </span>
        </div>

        {props.events.length === 0 ? (
          <div className="code-block" style={{ color: 'var(--text-muted)' }}>
            No checks logged yet. Click “Run Security Health Check” above or test any scenario in
            “Test Shield”.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Stage</th>
                  <th scope="col">Verdict</th>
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
                      <span
                        className={`badge ${
                          !ev.allowed
                            ? 'badge-blocked'
                            : ev.action === 'redact'
                              ? 'badge-masked'
                              : 'badge-safe'
                        }`}
                      >
                        {!ev.allowed ? 'BLOCKED' : ev.action === 'redact' ? 'MASKED' : 'SAFE'}
                      </span>
                    </td>
                    <td>{ev.findings[0]?.title ?? 'Clean — no threats detected'}</td>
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
