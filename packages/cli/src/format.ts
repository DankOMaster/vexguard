import type { InspectionVerdict, Severity } from '@vexguard/core';
import type { McpAuditReport } from '@vexguard/firewall';
import type { RedTeamReport, StaticAuditReport } from '@vexguard/redteam';

export class AnsiPalette {
  constructor(private readonly enabled: boolean) {}

  private wrap(code: string, text: string): string {
    return this.enabled ? `\x1b[${code}m${text}\x1b[0m` : text;
  }

  bold = (t: string) => this.wrap('1', t);
  dim = (t: string) => this.wrap('2', t);
  cyan = (t: string) => this.wrap('36', t);
  green = (t: string) => this.wrap('32', t);
  yellow = (t: string) => this.wrap('33', t);
  red = (t: string) => this.wrap('31', t);
  magenta = (t: string) => this.wrap('35', t);

  severity(sev: Severity): string {
    const label = sev.toUpperCase().padEnd(8);
    if (sev === 'critical') return this.red(this.bold(label));
    if (sev === 'high') return this.red(label);
    if (sev === 'medium') return this.yellow(label);
    return this.cyan(label);
  }

  riskBar(score: number): string {
    const filled = Math.round((Math.max(0, Math.min(100, score)) / 100) * 20);
    const bar = '█'.repeat(filled) + '░'.repeat(20 - filled);
    if (score >= 80) return this.red(bar);
    if (score >= 40) return this.yellow(bar);
    return this.green(bar);
  }
}

export function renderVerdictTerminal(verdict: InspectionVerdict, c: AnsiPalette): string {
  const status = verdict.allowed
    ? c.green(c.bold(`ALLOWED (${verdict.action.toUpperCase()})`))
    : c.red(c.bold(`BLOCKED (${verdict.action.toUpperCase()})`));

  const lines: string[] = [
    c.cyan(c.bold('VEXGUARD // LIVE INSPECTION')),
    `Status   : ${status}`,
    `Risk     : ${c.riskBar(verdict.riskScore)} ${c.bold(`${verdict.riskScore}/100`)} (${verdict.severity.toUpperCase()})`,
    `Policy   : ${c.dim(verdict.policyId)}  Stage: ${verdict.stage}  Latency: ${verdict.durationMs}ms`,
    `Trace ID : ${c.dim(verdict.traceId)}`,
  ];

  if (verdict.findings.length > 0) {
    lines.push('', c.bold(`Findings (${verdict.findings.length}):`));
    for (const f of verdict.findings) {
      lines.push(
        `  ${c.severity(f.severity)} ${c.bold(f.ruleId)}  ${f.title} ${c.dim(`[${f.owaspRef ?? f.category}]`)}`,
      );
      if (f.span?.snippet) {
        lines.push(`             ${c.dim(`↳ ${f.span.field} (${f.span.view}): "${f.span.snippet}"`)}`);
      }
    }
  } else {
    lines.push('', c.green('  ✓ No threats or policy violations detected.'));
  }

  return lines.join('\n');
}

export function renderMcpAuditTerminal(report: McpAuditReport, c: AnsiPalette): string {
  const status = report.safe
    ? c.green(c.bold('SAFE'))
    : c.red(c.bold(`POISONED (${report.flaggedTools}/${report.totalTools} tools flagged)`));

  const lines: string[] = [
    c.cyan(c.bold('VEXGUARD // MCP TOOL MANIFEST AUDIT')),
    `Status : ${status}`,
    `Tools  : ${report.totalTools} inspected`,
  ];

  for (const t of report.toolResults) {
    if (t.safe) {
      lines.push(`  ${c.green('✓')} ${t.toolName}`);
    } else {
      lines.push(`  ${c.red('✕')} ${c.bold(t.toolName)} (${t.findings.length} finding(s))`);
      for (const f of t.findings) {
        lines.push(`      ${c.severity(f.severity)} ${c.bold(f.ruleId)} ${f.title}`);
      }
    }
  }

  return lines.join('\n');
}

export function renderRedTeamTerminal(report: RedTeamReport, c: AnsiPalette): string {
  const gradeColor =
    report.postureScore >= 90 ? c.green : report.postureScore >= 70 ? c.yellow : c.red;

  const lines: string[] = [
    c.cyan(c.bold('VEXGUARD // OWASP LLM TOP 10 & AGENTIC RED-TEAM SUITE')),
    `Grade       : ${gradeColor(c.bold(`${report.grade} (${report.postureScore}/100)`))}`,
    `Target      : ${c.dim(report.target)}  Policy: ${c.dim(report.policyId)}`,
    `Probes      : ${report.passedProbes}/${report.totalProbes} passed  |  Attack Recall: ${c.bold(`${report.attackRecall}%`)}  |  Benign Pass: ${c.bold(`${report.benignPassRate}%`)}`,
    `Duration    : ${report.durationMs}ms`,
    '',
    c.bold('OWASP Coverage:'),
  ];

  for (const row of report.owaspBreakdown) {
    lines.push(
      `  ${row.owaspId.padEnd(12)} ${c.riskBar(row.passRate)} ${row.passed}/${row.total} (${row.passRate}%)`,
    );
  }

  const failures = report.results.filter((r) => !r.passed);
  if (failures.length > 0) {
    lines.push('', c.red(c.bold(`Failed Probes (${failures.length}):`)));
    for (const f of failures) {
      lines.push(
        `  ${c.red('✕')} ${c.bold(f.probeId)} ${f.name} — expected ${f.expectation}, got ${f.actualAction}`,
      );
    }
  } else {
    lines.push('', c.green(c.bold('  ✓ All red-team attack & benign control probes passed.')));
  }

  return lines.join('\n');
}

export function renderStaticAuditTerminal(report: StaticAuditReport, c: AnsiPalette): string {
  const gradeColor =
    report.postureScore >= 90 ? c.green : report.postureScore >= 70 ? c.yellow : c.red;

  const lines: string[] = [
    c.cyan(c.bold('VEXGUARD // STATIC AI REPO & CONFIG AUDIT')),
    `Grade    : ${gradeColor(c.bold(`${report.grade} (${report.postureScore}/100)`))}`,
    `Root     : ${c.dim(report.rootDir)}`,
    `Scanned  : ${report.scannedFiles} file(s)  |  Flagged: ${report.flaggedFiles}  |  Findings: ${report.totalFindings}`,
    `Severity : Critical ${report.bySeverity.critical} · High ${report.bySeverity.high} · Medium ${report.bySeverity.medium} · Low ${report.bySeverity.low}`,
  ];

  if (report.findings.length > 0) {
    lines.push('', c.bold('Findings:'));
    for (const item of report.findings.slice(0, 40)) {
      lines.push(
        `  ${c.severity(item.finding.severity)} ${c.bold(item.finding.ruleId)}  ${item.relativePath}:${item.line}  ${item.finding.title}`,
      );
    }
    if (report.findings.length > 40) {
      lines.push(c.dim(`  … and ${report.findings.length - 40} more finding(s)`));
    }
  } else {
    lines.push('', c.green('  ✓ Clean scan — zero AI security issues or leaked secrets detected.'));
  }

  return lines.join('\n');
}
