import { useMemo, useState } from 'react';
import { DlpVault } from '@vexguard/analyzers';
import { SAMPLE_DLP_TEXT } from '../presets.js';
import { EyeOffIcon } from './Icons.js';

function renderTokenPills(text: string) {
  const parts = text.split(/(<VG_[A-Z0-9_]+>)/g);
  return parts.map((part, idx) => {
    if (/^<VG_[A-Z0-9_]+>$/.test(part)) {
      const isSecret = !/(EMAIL|PHONE|SSN|CREDIT_CARD|IBAN|PASSPORT)/.test(part);
      return (
        <span key={idx} className={`token-pill ${isSecret ? 'secret' : ''}`}>
          {part}
        </span>
      );
    }
    return <span key={idx}>{part}</span>;
  });
}

const DEMO_SAMPLES: ReadonlyArray<{ label: string; text: string }> = [
  { label: 'API Keys + Email + Card', text: SAMPLE_DLP_TEXT },
  {
    label: 'Database URI + GitHub Token',
    text: `Deploy to ${['postgres://', 'admin:Sup3rS3cret!@prod.db:5432/app'].join('')} using ${['ghp_', '9876543210abcdefghijklmnopqrstuvwxyz'].join('')} and notify ops@acme-corp.io.`,
  },
  {
    label: 'Personal SSN + IBAN + Phone',
    text: 'Customer SSN 245-67-8910, IBAN DE89 3704 0044 0532 0130 00, callback +1-415-555-0194.',
  },
];

export function DlpVaultTab() {
  const [input, setInput] = useState(SAMPLE_DLP_TEXT);
  const [restorePii, setRestorePii] = useState(true);
  const [restoreSecrets, setRestoreSecrets] = useState(false);

  const preview = useMemo(() => {
    const vault = new DlpVault();
    const res = vault.redact(input);
    const allowedCategories: Array<'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'> = [];
    if (restorePii) allowedCategories.push('dlp.pii');
    if (restoreSecrets) allowedCategories.push('dlp.secret');

    const restored =
      allowedCategories.length > 0
        ? vault.rehydrate(res.redactedText, { allowedCategories })
        : res.redactedText;

    return {
      redactedText: res.redactedText,
      restored,
      tokenCount: res.tokenCount,
      auditSummary: vault.getAuditSummary(),
    };
  }, [input, restorePii, restoreSecrets]);

  return (
    <>
      <section className="hero-head">
        <div>
          <div className="hero-kicker">
            <EyeOffIcon size={13} />
            <span>REVERSIBLE DLP TOKENIZATION VAULT</span>
          </div>
          <h1 className="hero-title">Mask Secrets Before They Ever Reach an AI</h1>
          <p className="hero-sub">
            VexGuard replaces 40+ credential and PII formats with consistent placeholders upstream,
            then selectively restores what you allow in the AI response—even across live streams.
          </p>
        </div>
      </section>

      <section className="scenario-rail" aria-label="DLP Sample Inputs">
        {DEMO_SAMPLES.map((s) => (
          <button
            key={s.label}
            type="button"
            className={`scenario-btn ${input === s.text ? 'active' : ''}`}
            onClick={() => setInput(s.text)}
          >
            {s.label}
          </button>
        ))}
      </section>

      <section className="grid-3">
        <div className="surface">
          <div className="pane-head">
            <span className="pane-label">1. What You Type</span>
            <span className="badge badge-blocked">RAW DATA</span>
          </div>
          <textarea
            aria-label="Raw sensitive input"
            className="textarea"
            style={{ minHeight: 165 }}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Paste text containing API keys, passwords, emails, or payment cards..."
          />
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Try repeating the same email twice — VexGuard reuses the exact same placeholder so the
            AI stays coherent.
          </span>
        </div>

        <div className="surface">
          <div className="pane-head">
            <span className="pane-label">2. Sent to Upstream LLM</span>
            <span className="badge badge-safe">{preview.tokenCount} MASKED</span>
          </div>
          <div
            className="code-block"
            style={{ minHeight: 165, fontFamily: 'var(--font-sans)', fontSize: 13.5, lineHeight: 1.7 }}
          >
            {preview.redactedText ? renderTokenPills(preview.redactedText) : 'Type on the left…'}
          </div>
          <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            OpenAI, Anthropic, or third-party models never see raw keys, cards, or addresses.
          </span>
        </div>

        <div className="surface">
          <div className="pane-head">
            <span className="pane-label">3. Returned to Your App</span>
            <span className="badge badge-masked">SMART RESTORE</span>
          </div>
          <div
            className="code-block"
            style={{ minHeight: 165, fontFamily: 'var(--font-sans)', fontSize: 13.5, lineHeight: 1.7 }}
          >
            {preview.restored ? renderTokenPills(preview.restored) : 'Type on the left…'}
          </div>
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap' }}>
            <label className="toggle-row">
              <input
                type="checkbox"
                checked={restorePii}
                onChange={(e) => setRestorePii(e.target.checked)}
              />
              <span>Restore emails / PII</span>
            </label>
            <label className="toggle-row">
              <input
                type="checkbox"
                checked={restoreSecrets}
                onChange={(e) => setRestoreSecrets(e.target.checked)}
              />
              <span>Restore API keys</span>
            </label>
          </div>
        </div>
      </section>

      <section className="surface">
        <div className="pane-head">
          <span className="pane-label">Vault Audit Ledger ({preview.auditSummary.length} Unique Tokens)</span>
          <span className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
            Zero raw secrets ever stored in audit logs
          </span>
        </div>

        {preview.auditSummary.length === 0 ? (
          <div className="code-block" style={{ color: 'var(--text-muted)' }}>
            No secrets or personal data detected in the current message.
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Token</th>
                  <th scope="col">Detected Type</th>
                  <th scope="col">Class</th>
                  <th scope="col">Masked Audit Preview</th>
                  <th scope="col">Occurrences</th>
                </tr>
              </thead>
              <tbody>
                {preview.auditSummary.map((entry) => (
                  <tr key={entry.token}>
                    <td>
                      <span
                        className={`token-pill ${entry.category === 'dlp.secret' ? 'secret' : ''}`}
                      >
                        {entry.token}
                      </span>
                    </td>
                    <td style={{ fontWeight: 500 }}>{entry.title}</td>
                    <td>
                      <span
                        className={`badge ${
                          entry.category === 'dlp.secret' ? 'badge-critical' : 'badge-warn'
                        }`}
                      >
                        {entry.category === 'dlp.secret' ? 'Secret' : 'PII'}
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
