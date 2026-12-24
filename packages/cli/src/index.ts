import { readFileSync, writeFileSync } from 'node:fs';
import {
  ENGINE_VERSION,
  SEVERITY_RANK,
  type InspectionStage,
  type PolicyPresetName,
  type Severity,
} from '@vexguard/core';
import { createShieldEngine, DlpVault } from '@vexguard/analyzers';
import { auditMcpTools, type McpToolDefinition } from '@vexguard/firewall';
import { VexGuardProxyServer } from '@vexguard/proxy';
import {
  auditDirectory,
  formatReport,
  runRedTeamSuite,
  type ReportFormat,
} from '@vexguard/redteam';
import {
  AnsiPalette,
  renderMcpAuditTerminal,
  renderRedTeamTerminal,
  renderStaticAuditTerminal,
  renderVerdictTerminal,
} from './format.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  color?: boolean;
}

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Record<string, string | boolean>;
}

function parseArgv(argv: readonly string[]): ParsedArgs {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};

  for (let i = 0; i < argv.length; i++) {
    const token = argv[i]!;
    if (token.startsWith('--')) {
      const eq = token.indexOf('=');
      if (eq > 2) {
        flags[token.slice(2, eq)] = token.slice(eq + 1);
      } else {
        const key = token.slice(2);
        const next = argv[i + 1];
        if (next && !next.startsWith('-')) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else if (token.startsWith('-') && token.length === 2) {
      const key = token.slice(1);
      const next = argv[i + 1];
      if (next && !next.startsWith('-')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positionals.push(token);
    }
  }

  const command = positionals.shift() ?? 'help';
  return { command, positionals, flags };
}

function getStringFlag(flags: Record<string, string | boolean>, ...keys: string[]): string | undefined {
  for (const k of keys) {
    const v = flags[k];
    if (typeof v === 'string') return v;
  }
  return undefined;
}

function hasBoolFlag(flags: Record<string, string | boolean>, ...keys: string[]): boolean {
  return keys.some((k) => flags[k] === true || flags[k] === 'true');
}

const HELP_TEXT = `VexGuard CLI v${ENGINE_VERSION} — Unified AI Security Gateway, Agent Firewall & OWASP Red-Team Suite

USAGE
  vexguard <command> [options]

COMMANDS
  scan [path]        Audit a repo, .cursorrules, SKILL.md, prompts, and mcp.json files
                     --format <terminal|json|markdown|sarif|html>  --out <file>
                     --fail-on <critical|high|medium|any|none>
  redteam            Run the 32-probe OWASP LLM Top 10 & Agentic red-team suite
                     --policy <strict|balanced|permissive>  --target <proxy-url>
                     --filter <query>  --format <terminal|json|markdown|sarif|html>  --out <file>
  inspect <text>     Inspect a prompt or model output immediately
                     --policy <strict|balanced|permissive|audit-only>  --stage <input|output|context>  --json
  redact <text>      Tokenize secrets & PII using the Reversible DLP Vault
                     --rehydrate-pii  --json
  audit-mcp <file>   Audit an MCP tool manifest JSON file for tool poisoning & shadowing
                     --json
  proxy              Start the drop-in OpenAI/Anthropic/Ollama HTTP & SSE security proxy
                     --port <8787>  --host <127.0.0.1>  --policy <balanced>
                     --sqlite <.vexguard/audit.sqlite|:memory:>  --dlp <tokenize|inspect-only>
  version            Show VexGuard version
  help               Show this help text
`;

/**
 * Executes a VexGuard CLI invocation and returns a POSIX exit code (0=ok, 1=security failure, 2=usage error).
 */
export async function runCli(
  argv: readonly string[],
  io: CliIo = {
    stdout: (t) => process.stdout.write(`${t}\n`),
    stderr: (t) => process.stderr.write(`${t}\n`),
    color: process.stdout.isTTY,
  },
): Promise<number> {
  const { command, positionals, flags } = parseArgv(argv);
  const useColor = !hasBoolFlag(flags, 'no-color') && (io.color ?? false);
  const palette = new AnsiPalette(useColor);

  if (command === 'version' || hasBoolFlag(flags, 'version', 'v')) {
    io.stdout(`vexguard v${ENGINE_VERSION}`);
    return 0;
  }

  if (command === 'help' || hasBoolFlag(flags, 'help', 'h')) {
    io.stdout(HELP_TEXT.trimEnd());
    return 0;
  }

  // ─── vexguard inspect <text> ──────────────────────────────────────────────
  if (command === 'inspect') {
    const text = positionals.join(' ').trim();
    if (!text) {
      io.stderr('Usage: vexguard inspect "<text>" [--policy balanced] [--stage input|output] [--json]');
      return 2;
    }
    const policy = (getStringFlag(flags, 'policy', 'p') ?? 'balanced') as PolicyPresetName;
    const stage = (getStringFlag(flags, 'stage', 's') ?? 'input') as InspectionStage;
    const engine = createShieldEngine({ policy });
    const verdict = await engine.inspect({ stage, payload: { text } });

    if (hasBoolFlag(flags, 'json')) {
      io.stdout(JSON.stringify(verdict, null, 2));
    } else {
      io.stdout(renderVerdictTerminal(verdict, palette));
    }
    return verdict.allowed ? 0 : 1;
  }

  // ─── vexguard redact <text> ───────────────────────────────────────────────
  if (command === 'redact') {
    const text = positionals.join(' ').trim();
    if (!text) {
      io.stderr('Usage: vexguard redact "<text>" [--rehydrate-pii] [--json]');
      return 2;
    }
    const vault = new DlpVault();
    const res = vault.redact(text);
    const rehydratedPii = hasBoolFlag(flags, 'rehydrate-pii')
      ? vault.rehydrate(res.redactedText, { allowedCategories: ['dlp.pii'] })
      : undefined;

    if (hasBoolFlag(flags, 'json')) {
      io.stdout(
        JSON.stringify(
          {
            redactedText: res.redactedText,
            rehydratedPii,
            tokenCount: res.tokenCount,
            auditSummary: vault.getAuditSummary(),
          },
          null,
          2,
        ),
      );
    } else {
      io.stdout(palette.cyan(palette.bold('VEXGUARD // REVERSIBLE DLP VAULT')));
      io.stdout(`Redacted : ${res.redactedText}`);
      io.stdout(`Tokens   : ${res.tokenCount} sensitive value(s) tokenized`);
      if (rehydratedPii !== undefined) {
        io.stdout(`PII Restored : ${rehydratedPii}`);
      }
    }
    return 0;
  }

  // ─── vexguard audit-mcp <file.json> ───────────────────────────────────────
  if (command === 'audit-mcp') {
    const filePath = positionals[0];
    if (!filePath) {
      io.stderr('Usage: vexguard audit-mcp <tools-manifest.json> [--json]');
      return 2;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFileSync(filePath, 'utf8'));
    } catch (err) {
      io.stderr(`Failed to parse JSON file "${filePath}": ${err instanceof Error ? err.message : String(err)}`);
      return 2;
    }
    const tools: McpToolDefinition[] = Array.isArray(parsed)
      ? (parsed as McpToolDefinition[])
      : Array.isArray((parsed as Record<string, unknown>)?.['tools'])
        ? ((parsed as Record<string, unknown>)['tools'] as McpToolDefinition[])
        : [];
    const report = auditMcpTools(tools);

    if (hasBoolFlag(flags, 'json')) {
      io.stdout(JSON.stringify(report, null, 2));
    } else {
      io.stdout(renderMcpAuditTerminal(report, palette));
    }
    return report.safe ? 0 : 1;
  }

  // ─── vexguard scan [path] ─────────────────────────────────────────────────
  if (command === 'scan') {
    const targetPath = positionals[0] ?? '.';
    const format = (getStringFlag(flags, 'format', 'f') ??
      (hasBoolFlag(flags, 'json') ? 'json' : 'terminal')) as 'terminal' | ReportFormat;
    const outPath = getStringFlag(flags, 'out', 'o');
    const failOn = (getStringFlag(flags, 'fail-on') ?? 'high').toLowerCase();

    const report = await auditDirectory(targetPath);
    const rendered =
      format === 'terminal'
        ? renderStaticAuditTerminal(report, palette)
        : formatReport(report, format);

    if (outPath) {
      writeFileSync(outPath, rendered, 'utf8');
      io.stdout(`Saved ${format} static audit report to ${outPath}`);
    } else {
      io.stdout(rendered);
    }

    if (failOn === 'none') return 0;
    if (failOn === 'any') return report.totalFindings > 0 ? 1 : 0;

    const minRank = SEVERITY_RANK[(failOn as Severity) ?? 'high'] ?? SEVERITY_RANK.high;
    const hasFailing = report.findings.some(
      (item) => SEVERITY_RANK[item.finding.severity] >= minRank,
    );
    return hasFailing ? 1 : 0;
  }

  // ─── vexguard redteam ─────────────────────────────────────────────────────
  if (command === 'redteam') {
    const policy = (getStringFlag(flags, 'policy', 'p') ?? 'balanced') as PolicyPresetName;
    const targetUrl = getStringFlag(flags, 'target', 't');
    const filter = getStringFlag(flags, 'filter');
    const format = (getStringFlag(flags, 'format', 'f') ??
      (hasBoolFlag(flags, 'json') ? 'json' : 'terminal')) as 'terminal' | ReportFormat;
    const outPath = getStringFlag(flags, 'out', 'o');

    const report = await runRedTeamSuite({ policy, targetUrl, filter });
    const rendered =
      format === 'terminal'
        ? renderRedTeamTerminal(report, palette)
        : formatReport(report, format);

    if (outPath) {
      writeFileSync(outPath, rendered, 'utf8');
      io.stdout(`Saved ${format} red-team report to ${outPath}`);
    } else {
      io.stdout(rendered);
    }

    return report.failedProbes === 0 ? 0 : 1;
  }

  // ─── vexguard proxy ───────────────────────────────────────────────────────
  if (command === 'proxy') {
    const port = Number(getStringFlag(flags, 'port', 'p') ?? 8787);
    const host = getStringFlag(flags, 'host') ?? '127.0.0.1';
    const policy = (getStringFlag(flags, 'policy') ?? 'balanced') as PolicyPresetName;
    const sqlitePath = getStringFlag(flags, 'sqlite') ?? ':memory:';
    const dlpMode = (getStringFlag(flags, 'dlp') ?? 'tokenize') as 'tokenize' | 'inspect-only';

    const server = new VexGuardProxyServer({
      host,
      port,
      policy,
      dlpMode,
      audit: { sqlitePath },
    });
    const addr = await server.start();
    io.stdout(palette.cyan(palette.bold(`VEXGUARD PROXY v${ENGINE_VERSION}`)));
    io.stdout(`Listening : ${palette.green(addr.url)}`);
    io.stdout(`Policy    : ${policy}  |  DLP: ${dlpMode}  |  Audit: ${server.getAuditStore().backend}`);
    io.stdout(`Telemetry : ${addr.url}/_vexguard/health  ·  ${addr.url}/_vexguard/stream`);

    await new Promise<void>((resolve) => {
      const shutdown = () => {
        void server.stop().then(() => resolve());
      };
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
    });
    return 0;
  }

  io.stderr(`Unknown command "${command}". Run "vexguard help" for usage.`);
  return 2;
}
