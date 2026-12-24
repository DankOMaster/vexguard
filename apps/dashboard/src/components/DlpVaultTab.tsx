import { useMemo, useState } from 'react';
import { SAMPLE_DLP_TEXT } from '../presets.js';
import type { DlpPreviewResult } from '../runtime.js';

interface DlpVaultTabProps {
  onRedactPreview: (text: string) => DlpPreviewResult;
}

export function DlpVaultTab(props: DlpVaultTabProps) {
  const [input, setInput] = useState(SAMPLE_DLP_TEXT);
  const preview = useMemo(() => props.onRedactPreview(input), [input, props]);

  return (
    <>
      <header className="page-header">
        <div>
          <div className="page-kicker">AUTOMATIC SECRET &amp; PRIVACY MASKING</div>
          <h1 className="page-title">Hide Secrets Before Sending to AI</h1>
          <p className="page-desc">
            Type or paste anything containing API keys, passwords, emails, or credit cards. VexGuard
            swaps them for safe placeholders before the AI sees them—and restores your email in the
            reply while keeping secret keys hidden.
          </p>
        </div>
        <button type="button" className="btn" onClick={() => setInput(SAMPLE_DLP_TEXT)}>
          Load Demo Example
        </button>
      </header>

      <section className="grid-3">
        <div className="card">
          <h2 className="card-title">
            <span>1. What You Type</span>
            <span className="badge badge-block">HAS SECRETS</span>
          </h2>
          <textarea
            aria-label="Text with secrets or personal info"
            className="textarea"
            style={{ minHeight: 160, fontFamily: 'var(--font-sans)', fontSize: 13.5 }}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Paste text with an email, API key, or card number..."
          />
        </div>

        <div className="card">
          <h2 className="card-title">
            <span>2. What the AI Sees</span>
            <span className="badge badge-allow">{preview.tokenCount} HIDDEN</span>
          </h2>
          <div className="code-box" style={{ minHeight: 160, color: '#6ee7b7' }}>
            {preview.redactedText || 'Type on the left to see safe output…'}
          </div>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Third-party AI providers never see your real API keys, cards, or email.
          </span>
        </div>

        <div className="card">
          <h2 className="card-title">
            <span>3. What You Get Back</span>
            <span className="badge badge-redact">SMART RESTORE</span>
          </h2>
          <div className="code-box" style={{ minHeight: 160, color: '#67e8f9' }}>
            {preview.rehydratedPiiOnly || 'Type on the left to preview…'}
          </div>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Useful info (like your email) is restored automatically; secret keys stay masked.
          </span>
        </div>
      </section>

      <section className="card">
        <h2 className="card-title">
          <span>Detected Sensitive Items ({preview.auditSummary.length})</span>
          <span style={{ fontSize: 11.5, color: 'var(--text-muted)', textTransform: 'none' }}>
            Raw secrets are never stored in logs
          </span>
        </h2>

        {preview.auditSummary.length === 0 ? (
          <div className="code-box" style={{ color: 'var(--text-muted)' }}>
            No secrets or personal data found in the box above.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Placeholder</th>
                  <th scope="col">What Was Found</th>
                  <th scope="col">Type</th>
                  <th scope="col">Masked Preview</th>
                  <th scope="col">Times Used</th>
                </tr>
              </thead>
              <tbody>
                {preview.auditSummary.map((entry) => (
                  <tr key={entry.token}>
                    <td className="mono" style={{ color: '#6ee7b7', fontWeight: 700 }}>
                      {entry.token}
                    </td>
                    <td>{entry.title}</td>
                    <td>
                      <span
                        className={`badge ${
                          entry.category === 'dlp.secret' ? 'badge-critical' : 'badge-warn'
                        }`}
                      >
                        {entry.category === 'dlp.secret' ? 'Secret Key' : 'Personal Info'}
                      </span>
                    </td>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {entry.maskedPreview}
                    </td>
                    <td className="mono">{entry.occurrences}×</td>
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
