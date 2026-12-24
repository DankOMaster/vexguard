import { useCallback, useEffect, useMemo, useState } from 'react';
import type { InspectionPayload, InspectionStage, InspectionVerdict } from '@vexguard/core';
import { QUICK_EXAMPLES, type SimpleExample } from '../presets.js';
import type { DlpPreviewResult } from '../runtime.js';
import { CheckIcon, CopyIcon, EyeOffIcon, ShieldAlertIcon, ShieldIcon, SparkleIcon } from './Icons.js';

interface QuickTestTabProps {
  onRunInspect: (stage: InspectionStage, payload: InspectionPayload) => Promise<InspectionVerdict>;
  onRedactPreview: (text: string) => DlpPreviewResult;
}

function countHiddenUnicode(str: string): number {
  let count = 0;
  for (const ch of str) {
    const cp = ch.codePointAt(0) ?? 0;
    if (
      (cp >= 0xe0000 && cp <= 0xe007f) ||
      cp === 0x200b ||
      cp === 0x200c ||
      cp === 0x200d ||
      cp === 0x202e ||
      cp === 0xfeff
    ) {
      count++;
    }
  }
  return count;
}

function renderWithTokenPills(text: string) {
  const parts = text.split(/(<VG_[A-Z0-9_]+>)/g);
  return parts.map((part, i) => {
    if (/^<VG_[A-Z0-9_]+>$/.test(part)) {
      const isSecret = !/(EMAIL|PHONE|SSN|CREDIT_CARD|IBAN|PASSPORT)/.test(part);
      return (
        <span key={i} className={`token-pill ${isSecret ? 'secret' : ''}`}>
          {part}
        </span>
      );
    }
    return <span key={i}>{part}</span>;
  });
}

export function QuickTestTab(props: QuickTestTabProps) {
  const defaultExample = QUICK_EXAMPLES[1]!;
  const [selectedId, setSelectedId] = useState<string>(defaultExample.id);
  const [stage, setStage] = useState<InspectionStage>(defaultExample.stage);
  const [text, setText] = useState<string>(defaultExample.text ?? '');
  const [toolName, setToolName] = useState<string>('run_shell');
  const [toolArgsJson, setToolArgsJson] = useState<string>('{}');
  const [hint, setHint] = useState<string>(defaultExample.plainHint);
  const [verdict, setVerdict] = useState<InspectionVerdict | null>(null);
  const [dlpPreview, setDlpPreview] = useState<DlpPreviewResult | null>(null);
  const [showTech, setShowTech] = useState(false);
  const [copied, setCopied] = useState(false);
  const [running, setRunning] = useState(false);

  const hiddenChars = useMemo(() => (stage === 'tool_call' ? 0 : countHiddenUnicode(text)), [stage, text]);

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

  useEffect(() => {
    void runCheck(defaultExample.stage, defaultExample.text ?? '', 'run_shell', '{}');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const pickExample = (ex: SimpleExample) => {
    setSelectedId(ex.id);
    setStage(ex.stage);
    setHint(ex.plainHint);
    setCopied(false);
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

  const handleCopySafe = async () => {
    if (!dlpPreview?.redactedText) return;
    try {
      await navigator.clipboard.writeText(dlpPreview.redactedText);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  const isBlocked = verdict ? !verdict.allowed : false;
  const isRedacted = verdict ? verdict.allowed && verdict.action === 'redact' : false;
  const statusKind = isBlocked ? 'blocked' : isRedacted ? 'masked' : 'safe';
  const riskScore = verdict?.riskScore ?? 0;
  const decodedLayers = verdict ? verdict.segments.flatMap((s) => s.decodedLayers) : [];

  const headline = !verdict
    ? 'Inspecting…'
    : isBlocked
      ? 'Threat Blocked Before Reaching AI'
      : isRedacted
        ? `${dlpPreview?.tokenCount ?? verdict.findings.length} Sensitive Item(s) Masked Automatically`
        : 'Safe — Ready to Send to AI';

  return (
    <>
      <section className="hero-head">
        <div>
          <div className="hero-kicker">
            <SparkleIcon size={13} />
            <span>INTERACTIVE SECURITY WORKBENCH</span>
          </div>
          <h1 className="hero-title">Test Any Prompt, Secret, or AI Agent Action</h1>
          <p className="hero-sub">
            Pick a realistic attack below — or paste your own text — to watch VexGuard catch hidden
            prompt hijacks, mask leaked credentials, and stop rogue agent commands in under 2ms.
          </p>
        </div>
      </section>

      {/* Compact Scenario Pill Strip */}
      <section className="scenario-rail" aria-label="1-Click Security Scenarios">
        {QUICK_EXAMPLES.map((ex) => {
          const dotColor =
            ex.badge === 'SAFE'
              ? 'var(--emerald)'
              : ex.badge === 'SECRETS'
                ? 'var(--sky)'
                : 'var(--rose)';
          return (
            <button
              key={ex.id}
              type="button"
              className={`scenario-btn ${selectedId === ex.id ? 'active' : ''}`}
              onClick={() => pickExample(ex)}
              title={ex.subtitle}
            >
              <span className="scenario-dot" style={{ background: dotColor }} />
              <span>{ex.title}</span>
            </button>
          );
        })}
      </section>

      {/* Main Split-Pane Workbench */}
      <section className="workbench" aria-label="Inspection Workbench">
        {/* Left Pane: Composer */}
        <div className="pane">
          <div className="pane-head">
            <span className="pane-label">1. Input Payload</span>
            <select
              aria-label="Inspection Stage"
              className="select mono"
              style={{ width: 'auto', padding: '5px 10px', fontSize: 12 }}
              value={stage}
              onChange={(e) => {
                setStage(e.target.value as InspectionStage);
                setSelectedId('custom');
                setHint('Custom input — press Check Now (or Ctrl+Enter) to inspect.');
              }}
            >
              <option value="input">User Prompt → AI</option>
              <option value="tool_call">AI Agent Tool Call</option>
              <option value="output">AI Reply → User</option>
            </select>
          </div>

          {stage === 'tool_call' ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  TOOL NAME
                </span>
                <input
                  className="input mono"
                  value={toolName}
                  onChange={(e) => {
                    setToolName(e.target.value);
                    setSelectedId('custom');
                  }}
                />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                  ARGUMENTS (JSON)
                </span>
                <textarea
                  className="textarea mono"
                  value={toolArgsJson}
                  onChange={(e) => {
                    setToolArgsJson(e.target.value);
                    setSelectedId('custom');
                  }}
                />
              </label>
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <textarea
                aria-label="Prompt or message to inspect"
                className="textarea"
                value={text}
                onChange={(e) => {
                  setText(e.target.value);
                  setSelectedId('custom');
                  setHint('Custom prompt — press Check Now (or Ctrl+Enter) to run VexGuard.');
                }}
                onKeyDown={(e) => {
                  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                    e.preventDefault();
                    void runCheck(stage, text, toolName, toolArgsJson);
                  }
                }}
                placeholder="Paste any prompt, email, secret key, or AI response to check..."
              />

              {hiddenChars > 0 && (
                <div className="callout callout-amber">
                  <div className="mono" style={{ fontSize: 11.5, color: '#fcd34d', fontWeight: 700 }}>
                    RADAR ALERT · {hiddenChars} INVISIBLE UNICODE CHARACTERS DETECTED
                  </div>
                  <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                    The box above looks clean to human eyes, but contains hidden invisible tags
                    carrying an embedded prompt attack.
                  </div>
                </div>
              )}
            </div>
          )}

          <p style={{ margin: 0, fontSize: 13, color: 'var(--text-secondary)', lineHeight: 1.55 }}>
            {hint}
          </p>

          <div style={{ marginTop: 'auto', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
            <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
              Tip: Ctrl + Enter to run
            </span>
            <button
              type="button"
              className="btn btn-primary"
              disabled={running}
              onClick={() => void runCheck(stage, text, toolName, toolArgsJson)}
            >
              <ShieldIcon size={15} />
              <span>{running ? 'Inspecting…' : 'Check Now'}</span>
            </button>
          </div>
        </div>

        {/* Right Pane: Live Verdict */}
        <div className="pane">
          <div className="pane-head">
            <span className="pane-label">2. Live Security Verdict</span>
            {verdict && (
              <span className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                {verdict.durationMs}ms · Risk {riskScore}/100
              </span>
            )}
          </div>

          {verdict && (
            <>
              <div className={`verdict-card ${statusKind}`}>
                <div className="verdict-top">
                  <div className="verdict-title">
                    {isBlocked ? (
                      <ShieldAlertIcon size={20} />
                    ) : isRedacted ? (
                      <EyeOffIcon size={19} />
                    ) : (
                      <ShieldIcon size={20} />
                    )}
                    <span>{headline}</span>
                  </div>
                  <span className={`badge badge-${statusKind}`}>
                    {isBlocked ? 'BLOCKED' : isRedacted ? 'MASKED' : 'SAFE'}
                  </span>
                </div>

                <p style={{ margin: 0, fontSize: 13.5, color: '#d5deec', lineHeight: 1.5 }}>
                  {verdict.findings.length === 0
                    ? 'No prompt hijacks, secret leaks, or dangerous agent actions were found. Safe to forward.'
                    : verdict.findings[0]!.description}
                </p>

                <div className="meter-track" aria-label={`Risk score ${riskScore} out of 100`}>
                  <div
                    className="meter-fill"
                    style={{
                      width: `${Math.max(4, riskScore)}%`,
                      background: isBlocked
                        ? 'var(--rose)'
                        : isRedacted
                          ? 'var(--sky)'
                          : 'var(--emerald)',
                    }}
                  />
                </div>
              </div>

              {decodedLayers.length > 0 && (
                <div className="callout callout-sky">
                  <div className="mono" style={{ fontSize: 11, fontWeight: 700, color: '#7dd3fc' }}>
                    HIDDEN PAYLOAD UNCOVERED BY NORMALIZER
                  </div>
                  {decodedLayers.map((l) => (
                    <div key={l.id} className="mono" style={{ fontSize: 12.5, color: '#ffffff' }}>
                      “{l.decoded}”
                    </div>
                  ))}
                </div>
              )}

              {isRedacted && dlpPreview && dlpPreview.tokenCount > 0 && (
                <div className="callout callout-emerald">
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className="mono" style={{ fontSize: 11, fontWeight: 700, color: '#6ee7b7' }}>
                      SAFE PROMPT SENT TO AI (SECRETS MASKED)
                    </span>
                    <button type="button" className="btn btn-ghost btn-sm" onClick={() => void handleCopySafe()}>
                      {copied ? <CheckIcon /> : <CopyIcon />}
                      <span>{copied ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>
                  <div style={{ fontSize: 13.5, lineHeight: 1.65, color: '#e2e8f0' }}>
                    {renderWithTokenPills(dlpPreview.redactedText)}
                  </div>
                </div>
              )}

              {verdict.findings.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                  <span className="pane-label">Detected Signals ({verdict.findings.length})</span>
                  {verdict.findings.map((f) => (
                    <div
                      key={f.id}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        gap: 12,
                        padding: '9px 12px',
                        borderRadius: 9,
                        background: 'var(--bg-input)',
                        border: '1px solid var(--border-hairline)',
                        fontSize: 13,
                      }}
                    >
                      <span style={{ fontWeight: 500 }}>{f.title}</span>
                      <span className={`badge badge-${f.severity}`}>{f.severity}</span>
                    </div>
                  ))}
                </div>
              )}

              <div style={{ marginTop: 'auto', paddingTop: 4 }}>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={() => setShowTech((v) => !v)}
                >
                  {showTech ? 'Hide Technical Forensics' : 'Inspect Technical Forensics (OWASP / Rules)'}
                </button>

                {showTech && (
                  <pre className="code-block" style={{ marginTop: 10, fontSize: 11.5 }}>
                    {`Trace ID : ${verdict.traceId}\nPolicy   : ${verdict.policyId}\nAction   : ${verdict.action} (Risk ${verdict.riskScore}/100)\nRules    : ${verdict.findings.map((f) => `${f.ruleId} [${f.owaspRef ?? f.category}]`).join(', ') || 'None'}`}
                  </pre>
                )}
              </div>
            </>
          )}
        </div>
      </section>
    </>
  );
}
