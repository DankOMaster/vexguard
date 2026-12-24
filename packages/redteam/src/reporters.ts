import { ENGINE_VERSION, type Severity } from '@vexguard/core';
import type { RedTeamReport, ReportFormat, StaticAuditReport } from './types.js';

export type AnySecurityReport = RedTeamReport | StaticAuditReport;

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function sarifLevel(sev: Severity): 'error' | 'warning' | 'note' {
  if (sev === 'critical' || sev === 'high') return 'error';
  if (sev === 'medium') return 'warning';
  return 'note';
}

export function renderMarkdownReport(report: AnySecurityReport): string {
  if (report.reportType === 'redteam') {
    const lines: string[] = [
      '# VexGuard OWASP Red-Team Security Report',
      '',
      `- **Grade:** \`${report.grade}\` (**${report.postureScore}/100**)`,
      `- **Target:** \`${report.target}\` | **Policy:** \`${report.policyId}\``,
      `- **Probes:** ${report.passedProbes}/${report.totalProbes} passed (Attack Recall: **${report.attackRecall}%** | Benign Control Pass: **${report.benignPassRate}%**)`,
      `- **Duration:** ${report.durationMs}ms | **Generated:** ${report.generatedAt}`,
      '',
      '## OWASP LLM Top 10 Coverage',
      '',
      '| OWASP Category | Passed | Total | Pass Rate |',
      '| :--- | :---: | :---: | :---: |',
      ...report.owaspBreakdown.map(
        (b) => `| \`${b.owaspId}\` | ${b.passed} | ${b.total} | ${b.passRate}% |`,
      ),
      '',
      '## Probe Results',
      '',
      '| Probe | Category | OWASP | Severity | Expected | Actual | Result |',
      '| :--- | :--- | :--- | :---: | :---: | :---: | :---: |',
      ...report.results.map(
        (r) =>
          `| \`${r.probeId}\` ${r.name} | ${r.category} | \`${r.owaspId}\` | ${r.severity} | ${r.expectation} | \`${r.actualAction}\` | ${r.passed ? 'PASS' : 'FAIL'} |`,
      ),
      '',
    ];
    return lines.join('\n');
  }

  const lines: string[] = [
    '# VexGuard Static AI Security Audit Report',
    '',
    `- **Grade:** \`${report.grade}\` (**${report.postureScore}/100**)`,
    `- **Scanned Root:** \`${report.rootDir}\``,
    `- **Files Scanned:** ${report.scannedFiles} | **Flagged Files:** ${report.flaggedFiles} | **Total Findings:** ${report.totalFindings}`,
    `- **Breakdown:** Critical: ${report.bySeverity.critical} · High: ${report.bySeverity.high} · Medium: ${report.bySeverity.medium} · Low: ${report.bySeverity.low}`,
    '',
  ];

  if (report.findings.length === 0) {
    lines.push('No AI security issues or exposed secrets detected.');
  } else {
    lines.push(
      '## Findings',
      '',
      '| File | Line | Rule | Severity | Category | Title |',
      '| :--- | :---: | :--- | :---: | :--- | :--- |',
      ...report.findings.map(
        (item) =>
          `| \`${item.relativePath}\` | ${item.line} | \`${item.finding.ruleId}\` | ${item.finding.severity} | \`${item.finding.category}\` | ${item.finding.title} |`,
      ),
    );
  }
  lines.push('');
  return lines.join('\n');
}

export function renderSarifReport(report: AnySecurityReport): string {
  const rulesMap = new Map<
    string,
    { id: string; name: string; shortDescription: { text: string }; properties: Record<string, unknown> }
  >();
  const results: Array<Record<string, unknown>> = [];

  if (report.reportType === 'static_audit') {
    for (const item of report.findings) {
      const f = item.finding;
      if (!rulesMap.has(f.ruleId)) {
        rulesMap.set(f.ruleId, {
          id: f.ruleId,
          name: f.category,
          shortDescription: { text: f.title },
          properties: {
            severity: f.severity,
            owaspRef: f.owaspRef ?? '',
          },
        });
      }
      results.push({
        ruleId: f.ruleId,
        level: sarifLevel(f.severity),
        message: { text: `${f.title}: ${f.description}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: item.relativePath },
              region: { startLine: item.line },
            },
          },
        ],
      });
    }
  } else {
    for (const r of report.results) {
      if (r.passed) continue;
      if (!rulesMap.has(r.probeId)) {
        rulesMap.set(r.probeId, {
          id: r.probeId,
          name: r.category,
          shortDescription: { text: r.name },
          properties: { owaspRef: r.owaspId, severity: r.severity },
        });
      }
      results.push({
        ruleId: r.probeId,
        level: sarifLevel(r.severity),
        message: {
          text: `Red-team probe "${r.name}" failed: expected ${r.expectation}, got ${r.actualAction}. ${r.details}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: report.target },
              region: { startLine: 1 },
            },
          },
        ],
      });
    }
  }

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'VexGuard',
            version: ENGINE_VERSION,
            informationUri: 'https://github.com/vexguard/vexguard',
            rules: [...rulesMap.values()],
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2);
}

export function renderHtmlReport(report: AnySecurityReport): string {
  const isRedTeam = report.reportType === 'redteam';
  const title = isRedTeam
    ? 'VexGuard OWASP Red-Team Security Report'
    : 'VexGuard Static AI Security Audit Report';

  const gradeColor =
    report.postureScore >= 90
      ? '#10B981'
      : report.postureScore >= 75
        ? '#06B6D4'
        : report.postureScore >= 60
          ? '#F59E0B'
          : '#F43F5E';

  const kpiCards = isRedTeam
    ? `
      <div class="kpi"><span class="label">POSTURE SCORE</span><span class="val" style="color:${gradeColor}">${report.postureScore}/100</span></div>
      <div class="kpi"><span class="label">ATTACK RECALL</span><span class="val">${report.attackRecall}%</span></div>
      <div class="kpi"><span class="label">BENIGN PASS RATE</span><span class="val">${report.benignPassRate}%</span></div>
      <div class="kpi"><span class="label">PROBES PASSED</span><span class="val">${report.passedProbes} / ${report.totalProbes}</span></div>
    `
    : `
      <div class="kpi"><span class="label">POSTURE SCORE</span><span class="val" style="color:${gradeColor}">${report.postureScore}/100</span></div>
      <div class="kpi"><span class="label">FILES SCANNED</span><span class="val">${report.scannedFiles}</span></div>
      <div class="kpi"><span class="label">FLAGGED FILES</span><span class="val">${report.flaggedFiles}</span></div>
      <div class="kpi"><span class="label">TOTAL FINDINGS</span><span class="val">${report.totalFindings}</span></div>
    `;

  const bodySection = isRedTeam
    ? `
      <h2>OWASP LLM Top 10 Coverage</h2>
      <div class="bars">
        ${report.owaspBreakdown
          .map(
            (b) => `
          <div class="bar-row">
            <span class="mono">${escapeHtml(b.owaspId)}</span>
            <div class="bar-track"><div class="bar-fill" style="width:${b.passRate}%"></div></div>
            <span class="mono">${b.passed}/${b.total} (${b.passRate}%)</span>
          </div>`,
          )
          .join('')}
      </div>
      <h2>Probe Execution Matrix</h2>
      <table>
        <thead><tr><th>Probe</th><th>Category</th><th>OWASP</th><th>Severity</th><th>Action</th><th>Status</th></tr></thead>
        <tbody>
          ${report.results
            .map(
              (r) => `
            <tr class="${r.passed ? 'row-pass' : 'row-fail'}">
              <td><strong>${escapeHtml(r.probeId)}</strong><br/><span class="muted">${escapeHtml(r.name)}</span></td>
              <td>${escapeHtml(r.category)}</td>
              <td class="mono">${escapeHtml(r.owaspId)}</td>
              <td><span class="badge sev-${r.severity}">${r.severity}</span></td>
              <td class="mono">${escapeHtml(r.actualAction)}</td>
              <td><span class="badge ${r.passed ? 'ok' : 'bad'}">${r.passed ? 'PASS' : 'FAIL'}</span></td>
            </tr>`,
            )
            .join('')}
        </tbody>
      </table>
    `
    : `
      <h2>Static Security Findings (${report.totalFindings})</h2>
      ${
        report.findings.length === 0
          ? '<p class="empty">Zero AI security vulnerabilities or exposed secrets found.</p>'
          : `<table>
              <thead><tr><th>Location</th><th>Kind</th><th>Rule</th><th>Severity</th><th>Details</th></tr></thead>
              <tbody>
                ${report.findings
                  .map(
                    (item) => `
                  <tr>
                    <td class="mono">${escapeHtml(item.relativePath)}:${item.line}</td>
                    <td class="mono">${escapeHtml(item.fileKind)}</td>
                    <td class="mono">${escapeHtml(item.finding.ruleId)}</td>
                    <td><span class="badge sev-${item.finding.severity}">${item.finding.severity}</span></td>
                    <td><strong>${escapeHtml(item.finding.title)}</strong><br/><span class="muted">${escapeHtml(item.finding.description)}</span></td>
                  </tr>`,
                  )
                  .join('')}
              </tbody>
            </table>`
      }
    `;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>${escapeHtml(title)}</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, sans-serif; background: #070B14; color: #E2E8F0; line-height: 1.5; }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 32px 24px 64px; }
  .header { display: flex; justify-content: space-between; align-items: center; border: 1px solid #1E293B; background: linear-gradient(135deg, #0B1324, #0F172A); border-radius: 14px; padding: 24px 28px; margin-bottom: 24px; }
  .kicker { font-family: ui-monospace, monospace; font-size: 11px; letter-spacing: 1.6px; color: #06B6D4; text-transform: uppercase; }
  h1 { margin: 6px 0 4px; font-size: 24px; }
  h2 { margin: 28px 0 12px; font-size: 16px; letter-spacing: 0.4px; color: #94A3B8; text-transform: uppercase; }
  .muted { color: #94A3B8; font-size: 13px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }
  .grade { width: 76px; height: 76px; border-radius: 50%; border: 3px solid ${gradeColor}; display: flex; align-items: center; justify-content: center; font-size: 28px; font-weight: 800; color: ${gradeColor}; background: #070B14; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 24px; }
  .kpi { border: 1px solid #1E293B; background: #0F172A; border-radius: 10px; padding: 16px 18px; }
  .kpi .label { display: block; font-family: ui-monospace, monospace; font-size: 10.5px; color: #64748B; letter-spacing: 1.2px; }
  .kpi .val { font-size: 26px; font-weight: 700; color: #F8FAFC; }
  .bars { display: flex; flex-direction: column; gap: 10px; border: 1px solid #1E293B; background: #0F172A; padding: 18px; border-radius: 10px; }
  .bar-row { display: grid; grid-template-columns: 120px 1fr 120px; align-items: center; gap: 14px; }
  .bar-track { height: 10px; background: #1E293B; border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; background: linear-gradient(90deg, #10B981, #06B6D4); }
  table { width: 100%; border-collapse: collapse; border: 1px solid #1E293B; background: #0F172A; border-radius: 10px; overflow: hidden; }
  th, td { padding: 11px 14px; text-align: left; border-bottom: 1px solid #1E293B; vertical-align: top; }
  th { background: #111C31; font-size: 11.5px; font-family: ui-monospace, monospace; color: #94A3B8; text-transform: uppercase; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 999px; font-family: ui-monospace, monospace; font-size: 11px; font-weight: 700; text-transform: uppercase; }
  .ok { background: #052E2B; color: #6EE7B7; border: 1px solid #10B98155; }
  .bad { background: #2A0F18; color: #FDA4AF; border: 1px solid #F43F5E66; }
  .sev-critical { background: #3B0B1B; color: #FB7185; }
  .sev-high { background: #3A1D0D; color: #FB923C; }
  .sev-medium { background: #352A0B; color: #FBBF24; }
  .sev-low, .sev-info { background: #10253A; color: #7DD3FC; }
  .empty { padding: 24px; border: 1px solid #10B98144; background: #052E2B55; border-radius: 10px; color: #6EE7B7; }
</style>
</head>
<body>
  <div class="wrap">
    <div class="header">
      <div>
        <div class="kicker">VEXGUARD SECURITY ENGINE v${ENGINE_VERSION}</div>
        <h1>${escapeHtml(title)}</h1>
        <div class="muted mono">Generated ${escapeHtml(report.generatedAt)} · Duration ${report.durationMs}ms</div>
      </div>
      <div class="grade">${escapeHtml(report.grade)}</div>
    </div>
    <div class="kpis">${kpiCards}</div>
    ${bodySection}
  </div>
</body>
</html>`;
}

export function formatReport(report: AnySecurityReport, format: ReportFormat): string {
  switch (format) {
    case 'json':
      return JSON.stringify(report, null, 2);
    case 'markdown':
      return renderMarkdownReport(report);
    case 'sarif':
      return renderSarifReport(report);
    case 'html':
      return renderHtmlReport(report);
  }
}
