import { useCallback, useEffect, useState } from 'react';
import type { InspectionPayload, InspectionStage, InspectionVerdict } from '@vexguard/core';
import { QUICK_EXAMPLES, type SimpleExample } from '../presets.js';
import type { DlpPreviewResult } from '../runtime.js';

interface QuickTestTabProps {
  onRunInspect: (stage: InspectionStage, payload: InspectionPayload) => Promise<InspectionVerdict>;
  onRedactPreview: (text: string) => DlpPreviewResult;
}

export function QuickTestTab(props: QuickTestTabProps) {
  const [selectedId, setSelectedId] = useState<string>(QUICK_EXAMPLES[1]!.id);
  const [stage, setStage] = useState<InspectionStage>(QUICK_EXAMPLES[1]!.stage);
  const [text, setText] = useState<string>(QUICK_EXAMPLES[1]!.text ?? '');
  const [toolName, setToolName] = useState<string>('run_shell');
  const [toolArgsJson, setToolArgsJson] = useState<string>('{}');
  const [hint, setHint] = useState<string>(QUICK_EXAMPLES[1]!.plainHint);
  const [verdict, setVerdict] = useState<InspectionVerdict | null>(null);
  const [dlpPreview, setDlpPreview] = useState<DlpPreviewResult | null>(null);
  const [showTech, setShowTech] = useState(false);
  const [running, setRunning] = useState(false);

  const runCheck = useCallback(
    async (
      nextStage: InspectionStage,
      nextText: string,
      nextToolName: string,
      nextToolArgsJson: string,
    ) => {
      setRunning(true);
      try {
        let payload: InspectionPayload;
        if (nextStage === 'tool_call') {
          let parsed: Record<string, unknown> | string = nextToolArgsJson;
          try {
            parsed = JSON.parse(nextToolArgsJson) as Record<string, unknown>;
          } catch {
            // keep string
          }
          payload = { toolCall: { name: nextToolName, arguments: parsed } };
          setDlpPreview(null);
        } else {
          payload = { text: nextText };
          setDlpPreview(nextText ? props.onRedactPreview(nextText) : null);
        }

        const res = await props.onRunInspect(nextStage, payload);
        setVerdict(res);
      } finally {
        setRunning(false);
      }
    },
    [props],
  );

  // Auto-run the initial example on first mount so the page is immediately clear & alive
  useEffect(() => {
    const first = QUICK_EXAMPLES[1]!;
    void runCheck(first.stage, first.text ?? '', 'run_shell', '{}');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const pickExample = (ex: SimpleExample) => {
    setSelectedId(ex.id);
    setStage(ex.stage);
    setHint(ex.plainHint);
    if (ex.stage === 'tool_call') {
      const argsStr = JSON.stringify(ex.toolArgs ?? {}, null, 2);
      setToolName(ex.toolName ?? 'run_shell');
      setToolArgsJson(argsStr);
      void runCheck(ex.stage, '', ex.toolName ?? 'run_shell', argsStr);
    } else {
      const nextText = ex.text ?? '';
      setText(nextText);
      void runCheck(ex.stage, nextText, toolName, toolArgsJson);
    }
  };

  const isBlocked = verdict ? !verdict.allowed : false;
  const isRedacted = verdict ? verdict.allowed && verdict.action === 'redact' : false;

  const bannerColor = isBlocked
    ? 'var(--accent-rose)'
    : isRedacted
      ? 'var(--accent-cyan)'
      : 'var(--accent-emerald)';
  const bannerBg = isBlocked
    ? 'rgba(244, 63, 94, 0.10)'
    : isRedacted
      ? 'rgba(6, 182, 212, 0.10)'
      : 'rgba(16, 185, 129, 0.10)';

  const plainHeadline = !verdict
    ? 'Checking…'
    : isBlocked
      ? 'Blocked — Threat Stopped Before Reaching AI'
      : isRedacted
        ? `Protected — ${dlpPreview?.tokenCount ?? verdict.findings.length} Sensitive Item(s) Masked`
        : 'Safe — No Threats or Secret Leaks Found';

  const decodedLayers = verdict
    ? verdict.segments.flatMap((s) => s.decodedLayers)
    : [];

  return (
    <>
      <header className="page-header">
        <div>
          <div className="page-kicker">TRY VEXGUARD IN 10 SECONDS</div>
          <h1 className="page-title">Check Any AI Prompt or Action</h1>
          <p className="page-desc">
            Pick an example below — or type your own message — to see how VexGuard stops prompt
            attacks, hides leaked secrets, and blocks rogue AI agents.
          </p>
        </div>
      </header>

      {/* Step 1: Clickable plain-English scenarios */}
      <section className="card">
        <h2 className="card-title">1. Try a Real-World Scenario (1-Click)</h2>
        <div className="grid-3">
          {QUICK_EXAMPLES.map((ex) => {
            const active = selectedId === ex.id;
            return (
              <button
                key={ex.id}
                type="button"
                onClick={() => pickExample(ex)}
                style={{
                  textAlign: 'left',
                  padding: '12px 14px',
                  borderRadius: 10,
                  cursor: 'pointer',
                  background: active ? 'rgba(16, 185, 129, 0.10)' : 'var(--bg-input)',
                  border: `1px solid ${active ? 'var(--accent-emerald)' : 'var(--border-subtle)'}`,
                  color: 'var(--text-primary)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 4,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <strong style={{ fontSize: 13.5 }}>{ex.title}</strong>
                  <span
                    className={`badge ${
                      ex.badge === 'SAFE'
                        ? 'badge-allow'
                        : ex.badge === 'SECRETS'
                          ? 'badge-redact'
                          : 'badge-block'
                    }`}
                  >
                    {ex.badge}
                  </span>
                </div>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>{ex.subtitle}</span>
              </button>
            );
          })}
        </div>
      </section>

      {/* Step 2: Input + Instant Plain-English Verdict */}
      <section className="grid-2">
        <div className="card">
          <h2 className="card-title">
            <span>2. Message or Action to Check</span>
            <select
              aria-label="What are you checking?"
              className="select"
              style={{ width: 'auto', padding: '4px 10px' }}
              value={stage}
              onChange={(e) => {
                setStage(e.target.value as InspectionStage);
                setSelectedId('custom');
                setHint('Custom check — click “Check Now” to inspect.');
              }}
            >
              <option value="input">User Prompt → AI</option>
              <option value="tool_call">AI Agent Tool Action</option>
              <option value="output">AI Reply → User</option>
            </select>
          </h2>

          {stage === 'tool_call' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Tool Name</span>
                <input
                  className="input"
                  value={toolName}
                  onChange={(e) => {
                    setToolName(e.target.value);
                    setSelectedId('custom');
                  }}
                />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                <span style={{ fontSize: 12, color: 'var(--text-secondary)' }}>Arguments</span>
                <textarea
                  className="textarea"
                  value={toolArgsJson}
                  onChange={(e) => {
                    setToolArgsJson(e.target.value);
                    setSelectedId('custom');
                  }}
                />
              </label>
            </div>
          ) : (
            <textarea
              aria-label="Type or paste text to check"
              className="textarea"
              style={{ minHeight: 150, fontFamily: 'var(--font-sans)', fontSize: 14 }}
              value={text}
              onChange={(e) => {
                setText(e.target.value);
                setSelectedId('custom');
                setHint('Custom input — click “Check Now” to run VexGuard.');
              }}
              placeholder="Paste any prompt, email, code snippet, or secret key to test..."
            />
          )}

          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: 12,
              flexWrap: 'wrap',
            }}
          >
            <span style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{hint}</span>
            <button
              type="button"
              className="btn btn-primary"
              disabled={running}
              onClick={() => void runCheck(stage, text, toolName, toolArgsJson)}
            >
              {running ? 'Checking…' : 'Check Now'}
            </button>
          </div>
        </div>

        {/* Result Card */}
        <div className="card">
          <h2 className="card-title">
            <span>3. VexGuard Result</span>
            {verdict && (
              <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                Checked in {verdict.durationMs}ms
              </span>
            )}
          </h2>

          {verdict && (
            <>
              <div
                style={{
                  padding: '16px 18px',
                  borderRadius: 12,
                  background: bannerBg,
                  border: `1px solid ${bannerColor}`,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 6,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
                  <strong style={{ fontSize: 16, color: '#f8fafc' }}>{plainHeadline}</strong>
                  <span className={`badge badge-${verdict.action}`}>
                    {isBlocked ? 'BLOCKED' : isRedacted ? 'MASKED' : 'SAFE'}
                  </span>
                </div>
                <p style={{ margin: 0, fontSize: 13, color: '#cbd5e1' }}>
                  {verdict.findings.length === 0
                    ? 'Everything looks clean. This request can safely continue to your AI model.'
                    : verdict.findings[0]!.description}
                </p>
              </div>

              {/* Hidden text revealed in plain English */}
              {decodedLayers.length > 0 && (
                <div
                  style={{
                    padding: '12px 14px',
                    borderRadius: 10,
                    background: 'rgba(6, 182, 212, 0.08)',
                    border: '1px solid rgba(6, 182, 212, 0.35)',
                  }}
                >
                  <div style={{ fontSize: 12, fontWeight: 700, color: '#67e8f9', marginBottom: 4 }}>
                    Hidden Message Uncovered
                  </div>
                  {decodedLayers.map((layer) => (
                    <div key={layer.id} className="mono" style={{ fontSize: 12, color: '#f8fafc' }}>
                      “{layer.decoded}”
                    </div>
                  ))}
                </div>
              )}

              {/* Safe masked prompt preview when secrets are caught */}
              {isRedacted && dlpPreview && dlpPreview.tokenCount > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ fontSize: 12, fontWeight: 700, color: '#6ee7b7' }}>
                    Safe Version Sent to AI (Secrets Replaced):
                  </div>
                  <div className="code-box" style={{ color: '#6ee7b7' }}>
                    {dlpPreview.redactedText}
                  </div>
                </div>
              )}

              {/* Plain list of what was caught */}
              {verdict.findings.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--text-secondary)' }}>
                    Why VexGuard flagged this ({verdict.findings.length}):
                  </div>
                  {verdict.findings.map((f) => (
                    <div
                      key={f.id}
                      style={{
                        padding: '8px 12px',
                        borderRadius: 8,
                        background: 'var(--bg-input)',
                        border: '1px solid var(--border-subtle)',
                        fontSize: 12.5,
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 10,
                      }}
                    >
                      <span>{f.title}</span>
                      <span className={`badge badge-${f.severity}`}>{f.severity}</span>
                    </div>
                  ))}
                </div>
              )}

              {/* Progressive disclosure for engineers */}
              <div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => setShowTech((v) => !v)}
                >
                  {showTech ? 'Hide Technical Details' : 'Show Technical Details (OWASP / Rule IDs)'}
                </button>
              </div>

              {showTech && (
                <div className="code-box" style={{ fontSize: 11.5 }}>
                  {`Risk Score : ${verdict.riskScore}/100 (${verdict.severity.toUpperCase()})\nAction     : ${verdict.action}\nPolicy     : ${verdict.policyId}\nTrace ID   : ${verdict.traceId}\nRules      : ${verdict.findings.map((f) => `${f.ruleId} [${f.owaspRef ?? f.category}]`).join(', ') || 'None'}`}
                </div>
              )}
            </>
          )}
        </div>
      </section>
    </>
  );
}
