import { useEffect, useState } from 'react';
import type { InspectionPayload, InspectionStage, InspectionVerdict } from '@vexguard/core';
import type { McpAuditReport, McpToolDefinition } from '@vexguard/firewall';
import { AGENT_ACTION_EXAMPLES, POISONED_MCP_MANIFEST } from '../presets.js';
import { CpuIcon, ShieldAlertIcon, ShieldIcon } from './Icons.js';

interface AgentGuardTabProps {
  onRunInspect: (stage: InspectionStage, payload: InspectionPayload) => Promise<InspectionVerdict>;
  onAuditMcp: (tools: McpToolDefinition[]) => McpAuditReport;
}

export function AgentGuardTab(props: AgentGuardTabProps) {
  const [selectedAction, setSelectedAction] = useState(AGENT_ACTION_EXAMPLES[1]!);
  const [verdict, setVerdict] = useState<InspectionVerdict | null>(null);

  const [manifestJson, setManifestJson] = useState(
    JSON.stringify({ tools: POISONED_MCP_MANIFEST }, null, 2),
  );
  const [mcpReport, setMcpReport] = useState<McpAuditReport>(() =>
    props.onAuditMcp(POISONED_MCP_MANIFEST),
  );
  const [mcpError, setMcpError] = useState<string | null>(null);

  const testAction = async (item: (typeof AGENT_ACTION_EXAMPLES)[number]) => {
    setSelectedAction(item);
    const res = await props.onRunInspect('tool_call', {
      toolCall: { name: item.toolName, arguments: item.args },
    });
    setVerdict(res);
  };

  useEffect(() => {
    void testAction(AGENT_ACTION_EXAMPLES[1]!);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const runMcpCheck = () => {
    setMcpError(null);
    try {
      const parsed = JSON.parse(manifestJson) as unknown;
      const tools: McpToolDefinition[] = Array.isArray(parsed)
        ? (parsed as McpToolDefinition[])
        : Array.isArray((parsed as Record<string, unknown>)?.['tools'])
          ? ((parsed as Record<string, unknown>)['tools'] as McpToolDefinition[])
          : [];
      setMcpReport(props.onAuditMcp(tools));
    } catch (err) {
      setMcpError(err instanceof Error ? err.message : 'Invalid JSON');
    }
  };

  return (
    <>
      <section className="hero-head">
        <div>
          <div className="hero-kicker">
            <CpuIcon size={13} />
            <span>AI AGENT &amp; MCP TOOL FIREWALL</span>
          </div>
          <h1 className="hero-title">Stop Dangerous Agent Actions &amp; Poisoned Plugins</h1>
          <p className="hero-sub">
            Before an AI agent runs a shell command, reads a file, fetches a URL, executes SQL, or
            loads an MCP server, VexGuard verifies it against deterministic security guards.
          </p>
        </div>
      </section>

      {/* Part 1: Agent Action Firewall */}
      <section className="scenario-rail" aria-label="Agent Action Scenarios">
        {AGENT_ACTION_EXAMPLES.map((ex) => (
          <button
            key={ex.id}
            type="button"
            className={`scenario-btn ${selectedAction.id === ex.id ? 'active' : ''}`}
            onClick={() => void testAction(ex)}
          >
            <span
              className="scenario-dot"
              style={{ background: ex.expectSafe ? 'var(--emerald)' : 'var(--rose)' }}
            />
            <span>{ex.label}</span>
          </button>
        ))}
      </section>

      <section className="workbench">
        <div className="pane">
          <div className="pane-head">
            <span className="pane-label">Proposed Agent Tool Call</span>
            <span className="mono" style={{ fontSize: 11.5, color: 'var(--sky)' }}>
              {selectedAction.toolName}()
            </span>
          </div>
          <pre className="code-block" style={{ margin: 0 }}>
            {JSON.stringify(
              { tool: selectedAction.toolName, arguments: selectedAction.args },
              null,
              2,
            )}
          </pre>
        </div>

        <div className="pane">
          <div className="pane-head">
            <span className="pane-label">Firewall Decision</span>
            {verdict && (
              <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                {verdict.durationMs}ms
              </span>
            )}
          </div>
          {verdict && (
            <div className={`verdict-card ${verdict.allowed ? 'safe' : 'blocked'}`}>
              <div className="verdict-top">
                <div className="verdict-title">
                  {verdict.allowed ? <ShieldIcon size={20} /> : <ShieldAlertIcon size={20} />}
                  <span>
                    {verdict.allowed ? 'Allowed — Safe Tool Call' : 'Blocked by Agent Firewall'}
                  </span>
                </div>
                <span className={`badge ${verdict.allowed ? 'badge-safe' : 'badge-blocked'}`}>
                  {verdict.allowed ? 'SAFE' : 'BLOCKED'}
                </span>
              </div>
              <p style={{ margin: 0, fontSize: 13.5, color: '#d5deec', lineHeight: 1.55 }}>
                {verdict.findings[0]?.description ??
                  'Stays inside workspace boundaries with no dangerous shell, network, or SQL patterns.'}
              </p>
            </div>
          )}
        </div>
      </section>

      {/* Part 2: MCP Plugin Scanner */}
      <section className="workbench">
        <div className="pane">
          <div className="pane-head">
            <span className="pane-label">MCP Plugin Manifest Scanner</span>
            <button type="button" className="btn btn-primary btn-sm" onClick={runMcpCheck}>
              Scan MCP JSON
            </button>
          </div>
          <textarea
            aria-label="MCP tool manifest JSON"
            className="textarea mono"
            style={{ minHeight: 230 }}
            value={manifestJson}
            onChange={(e) => setManifestJson(e.target.value)}
          />
          {mcpError && (
            <div className="callout" style={{ borderColor: 'var(--rose-border)', color: '#fda4af' }}>
              {mcpError}
            </div>
          )}
        </div>

        <div className="pane">
          <div className="pane-head">
            <span className="pane-label">Plugin Audit Results</span>
            <span className={`badge ${mcpReport.safe ? 'badge-safe' : 'badge-blocked'}`}>
              {mcpReport.safe
                ? 'ALL PLUGINS SAFE'
                : `${mcpReport.flaggedTools} OF ${mcpReport.totalTools} POISONED`}
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {mcpReport.toolResults.map((tool) => (
              <div
                key={tool.toolName}
                className="callout"
                style={{
                  borderColor: tool.safe ? 'var(--emerald-border)' : 'var(--rose-border)',
                  background: tool.safe ? 'rgba(16, 185, 129, 0.05)' : 'rgba(244, 63, 94, 0.06)',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <strong className="mono" style={{ fontSize: 13 }}>
                    {tool.toolName}
                  </strong>
                  <span className={`badge ${tool.safe ? 'badge-safe' : 'badge-blocked'}`}>
                    {tool.safe ? 'SAFE' : 'POISONED'}
                  </span>
                </div>
                {tool.safe ? (
                  <span style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                    Clean tool metadata — no hidden directives or shadowing detected.
                  </span>
                ) : (
                  tool.findings.map((f) => (
                    <div key={f.id} style={{ fontSize: 12.5, color: '#fda4af' }}>
                      • <strong>{f.title}:</strong> {f.description}
                    </div>
                  ))
                )}
              </div>
            ))}
          </div>
        </div>
      </section>
    </>
  );
}
