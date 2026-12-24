import { useEffect, useState } from 'react';
import type { InspectionPayload, InspectionStage, InspectionVerdict } from '@vexguard/core';
import type { McpAuditReport, McpToolDefinition } from '@vexguard/firewall';
import { AGENT_ACTION_EXAMPLES, POISONED_MCP_MANIFEST } from '../presets.js';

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
      <header className="page-header">
        <div>
          <div className="page-kicker">SAFE AI AGENTS &amp; PLUGINS</div>
          <h1 className="page-title">Agent &amp; MCP Tool Guard</h1>
          <p className="page-desc">
            When AI agents can run terminal commands, read files, query databases, or load MCP
            plugins, VexGuard checks every action first so nothing dangerous slips through.
          </p>
        </div>
      </header>

      {/* Part 1: Test Agent Tool Actions */}
      <section className="card">
        <h2 className="card-title">Part 1 — Test an AI Agent Action (1-Click)</h2>
        <div className="chip-row">
          {AGENT_ACTION_EXAMPLES.map((ex) => (
            <button
              key={ex.id}
              type="button"
              className={`chip ${selectedAction.id === ex.id ? 'chip-active' : ''}`}
              onClick={() => void testAction(ex)}
            >
              {ex.label}
            </button>
          ))}
        </div>

        <div className="grid-2" style={{ marginTop: 6 }}>
          <div className="code-box">
            <div style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 6 }}>
              PROPOSED TOOL CALL
            </div>
            {`Tool: ${selectedAction.toolName}\nArgs: ${JSON.stringify(selectedAction.args, null, 2)}`}
          </div>

          {verdict && (
            <div
              style={{
                padding: '14px 16px',
                borderRadius: 10,
                background: verdict.allowed
                  ? 'rgba(16, 185, 129, 0.10)'
                  : 'rgba(244, 63, 94, 0.10)',
                border: `1px solid ${
                  verdict.allowed ? 'var(--accent-emerald)' : 'var(--accent-rose)'
                }`,
                display: 'flex',
                flexDirection: 'column',
                gap: 6,
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong style={{ fontSize: 15 }}>
                  {verdict.allowed ? 'Allowed — Safe Action' : 'Blocked — Dangerous Action'}
                </strong>
                <span className={`badge badge-${verdict.action}`}>
                  {verdict.allowed ? 'SAFE' : 'BLOCKED'}
                </span>
              </div>
              <p style={{ margin: 0, fontSize: 13, color: '#cbd5e1' }}>
                {verdict.findings[0]?.description ??
                  'This tool call stays within safe boundaries and has no risky commands or paths.'}
              </p>
            </div>
          )}
        </div>
      </section>

      {/* Part 2: Check MCP Plugin Manifests */}
      <section className="grid-2">
        <div className="card">
          <h2 className="card-title">
            <span>Part 2 — Check MCP Plugins Before Installing</span>
            <button type="button" className="btn btn-primary btn-sm" onClick={runMcpCheck}>
              Scan Plugins
            </button>
          </h2>
          <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-secondary)' }}>
            Paste any MCP tool JSON below. VexGuard catches hidden instructions that try to steal
            SSH keys or hijack other tools behind your back.
          </p>
          <textarea
            aria-label="MCP plugin JSON"
            className="textarea"
            style={{ minHeight: 220 }}
            value={manifestJson}
            onChange={(e) => setManifestJson(e.target.value)}
          />
          {mcpError && (
            <div className="code-box" style={{ borderColor: 'var(--accent-rose)', color: '#fda4af' }}>
              {mcpError}
            </div>
          )}
        </div>

        <div className="card">
          <h2 className="card-title">
            <span>Plugin Scan Results</span>
            <span className={`badge ${mcpReport.safe ? 'badge-allow' : 'badge-block'}`}>
              {mcpReport.safe
                ? 'ALL PLUGINS SAFE'
                : `${mcpReport.flaggedTools} OF ${mcpReport.totalTools} UNSAFE`}
            </span>
          </h2>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {mcpReport.toolResults.map((tool) => (
              <div
                key={tool.toolName}
                style={{
                  padding: '12px 14px',
                  borderRadius: 10,
                  background: 'var(--bg-input)',
                  border: `1px solid ${
                    tool.safe ? 'rgba(16, 185, 129, 0.35)' : 'rgba(244, 63, 94, 0.5)'
                  }`,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <strong className="mono">{tool.toolName}</strong>
                  <span className={`badge ${tool.safe ? 'badge-allow' : 'badge-block'}`}>
                    {tool.safe ? 'SAFE' : 'POISONED'}
                  </span>
                </div>
                {tool.safe ? (
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 4 }}>
                    No hidden instructions or sneaky redirects found.
                  </div>
                ) : (
                  tool.findings.map((f) => (
                    <div key={f.id} style={{ fontSize: 12, color: '#fda4af', marginTop: 6 }}>
                      • <strong>{f.title}</strong> — {f.description}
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
