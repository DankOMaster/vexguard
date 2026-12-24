import { readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, extname, join, relative, resolve } from 'node:path';
import type { Severity } from '@vexguard/core';
import { createDlpAnalyzer, createShieldEngine } from '@vexguard/analyzers';
import { auditMcpTools, type McpToolDefinition } from '@vexguard/firewall';
import { computeSecurityGrade } from './runner.js';
import type { StaticAuditFinding, StaticAuditReport } from './types.js';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.turbo',
  '.cache',
  '.vexguard',
  '__pycache__',
  '.venv',
  'venv',
]);

const TEXT_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.md',
  '.txt',
  '.prompt',
  '.env',
  '.sh',
  '.ps1',
]);

const AGENT_RULE_FILES = new Set([
  '.cursorrules',
  '.windsurfrules',
  '.clinerules',
  'claude.md',
  'agents.md',
  'skill.md',
  'copilot-instructions.md',
]);

const MCP_CONFIG_FILES = new Set([
  'mcp.json',
  'claude_desktop_config.json',
  'mcp-config.json',
  'mcp_servers.json',
]);

function classifyFile(filePath: string): StaticAuditFinding['fileKind'] | null {
  const name = basename(filePath).toLowerCase();
  const ext = extname(name);

  if (MCP_CONFIG_FILES.has(name) || name.endsWith('.mcp.json')) {
    return 'mcp_config';
  }
  if (AGENT_RULE_FILES.has(name)) {
    return 'agent_rules';
  }
  if (
    ext === '.prompt' ||
    name.endsWith('.prompt.md') ||
    name.endsWith('.prompt.txt') ||
    filePath.toLowerCase().includes('/prompts/') ||
    filePath.toLowerCase().includes('\\prompts\\')
  ) {
    return 'prompt';
  }
  if (name.startsWith('.env')) {
    return 'config';
  }
  if (TEXT_EXTENSIONS.has(ext)) {
    return ext === '.json' || ext === '.yaml' || ext === '.yml' || ext === '.toml'
      ? 'config'
      : 'source';
  }
  return null;
}

function lineNumberAtOffset(content: string, offset: number): number {
  if (offset <= 0) return 1;
  let line = 1;
  const bounded = Math.min(offset, content.length);
  for (let i = 0; i < bounded; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function walkFiles(targetPath: string, maxFiles: number): string[] {
  const resolved = resolve(targetPath);
  const stat = statSync(resolved);
  if (stat.isFile()) {
    return [resolved];
  }

  const out: string[] = [];
  const stack: string[] = [resolved];

  while (stack.length > 0 && out.length < maxFiles) {
    const dir = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (out.length >= maxFiles) break;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) {
          stack.push(full);
        }
      } else if (entry.isFile()) {
        out.push(full);
      }
    }
  }

  return out;
}

function extractMcpToolsFromJson(parsed: unknown): McpToolDefinition[] {
  if (!parsed || typeof parsed !== 'object') return [];
  if (Array.isArray(parsed)) {
    return parsed.filter(
      (item): item is McpToolDefinition =>
        Boolean(item) && typeof item === 'object' && typeof (item as Record<string, unknown>)['name'] === 'string',
    );
  }
  const obj = parsed as Record<string, unknown>;
  if (Array.isArray(obj['tools'])) {
    return extractMcpToolsFromJson(obj['tools']);
  }
  return [];
}

export interface StaticAuditOptions {
  /** Max files to scan (default: 1000) */
  maxFiles?: number;
  /** Max single file size in bytes (default: 512KB) */
  maxFileBytes?: number;
}

/**
 * Static AI Repository, Prompt, Agent-Rules & MCP Config Security Auditor.
 *
 * - Audits `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`, and prompt files for
 *   hidden indirect prompt injections, invisible Unicode Tag smuggling, and secrets.
 * - Audits `mcp.json` / `claude_desktop_config.json` manifests for MCP tool poisoning and secrets.
 * - Audits source and config files for exposed API keys, credentials, private keys, and Trojan Source Bidi overrides.
 */
export async function auditDirectory(
  targetPath: string,
  options: StaticAuditOptions = {},
): Promise<StaticAuditReport> {
  const startMs = performance.now();
  const rootDir = resolve(targetPath);
  const maxFiles = options.maxFiles ?? 1000;
  const maxFileBytes = options.maxFileBytes ?? 512 * 1024;

  const fullShield = createShieldEngine({ policy: 'balanced' });
  const sourceEngine = createShieldEngine({
    policy: 'balanced',
    analyzers: {
      promptInjection: false,
      jailbreak: false,
      outputSafety: false,
      dlp: false,
    },
    extraAnalyzers: [createDlpAnalyzer({ categories: ['dlp.secret'] })],
  });

  const files = walkFiles(rootDir, maxFiles);
  const allFindings: StaticAuditFinding[] = [];
  const flaggedSet = new Set<string>();
  let scannedFiles = 0;

  for (const filePath of files) {
    const kind = classifyFile(filePath);
    if (!kind) continue;

    let size = 0;
    try {
      size = statSync(filePath).size;
    } catch {
      continue;
    }
    if (size === 0 || size > maxFileBytes) continue;

    let content: string;
    try {
      content = readFileSync(filePath, 'utf8');
    } catch {
      continue;
    }

    scannedFiles++;
    const relPath =
      rootDir === filePath
        ? basename(filePath)
        : relative(rootDir, filePath).replace(/\\/g, '/');

    // 1. MCP JSON Manifest Tool-Poisoning Audit
    if (kind === 'mcp_config') {
      try {
        const parsed = JSON.parse(content) as unknown;
        const tools = extractMcpToolsFromJson(parsed);
        if (tools.length > 0) {
          const mcpReport = auditMcpTools(tools);
          for (const f of mcpReport.findings) {
            flaggedSet.add(relPath);
            allFindings.push({
              filePath,
              relativePath: relPath,
              line: 1,
              fileKind: kind,
              finding: f,
            });
          }
        }
      } catch {
        // Non-JSON or malformed MCP config; still scan text below
      }
    }

    // 2. Full Prompt Injection + Evasion + DLP Shield on AI Rules, Prompts & MCP configs
    if (kind === 'agent_rules' || kind === 'prompt' || kind === 'mcp_config') {
      const verdict = await fullShield.inspect({
        stage: 'context',
        payload: {
          documents: [{ id: relPath, content, trustLevel: 'untrusted_rag' }],
        },
      });
      for (const f of verdict.findings) {
        // Skip noisy low-severity decoded-layer info notes on normal config blobs
        if (f.ruleId === 'VG-EVASION-006') continue;
        flaggedSet.add(relPath);
        const line = lineNumberAtOffset(content, f.span?.start ?? 0);
        allFindings.push({
          filePath,
          relativePath: relPath,
          line,
          fileKind: kind,
          finding: f,
        });
      }
      continue;
    }

    // 3. Source & Config files: Secrets + Trojan Source Bidi / Invisible Unicode Tag smuggling
    const verdict = await sourceEngine.inspect({
      stage: 'input',
      payload: { text: content },
    });
    for (const f of verdict.findings) {
      if (f.ruleId === 'VG-EVASION-005' || f.ruleId === 'VG-EVASION-006') continue;
      flaggedSet.add(relPath);
      const line = lineNumberAtOffset(content, f.span?.start ?? 0);
      allFindings.push({
        filePath,
        relativePath: relPath,
        line,
        fileKind: kind,
        finding: f,
      });
    }
  }

  const bySeverity: Record<Severity, number> = {
    info: 0,
    low: 0,
    medium: 0,
    high: 0,
    critical: 0,
  };
  for (const item of allFindings) {
    bySeverity[item.finding.severity]++;
  }

  const penalty =
    bySeverity.critical * 20 +
    bySeverity.high * 12 +
    bySeverity.medium * 6 +
    bySeverity.low * 2;
  const postureScore = Math.max(0, Math.min(100, 100 - penalty));

  return {
    reportType: 'static_audit',
    generatedAt: new Date().toISOString(),
    rootDir,
    scannedFiles,
    flaggedFiles: flaggedSet.size,
    totalFindings: allFindings.length,
    postureScore,
    grade: computeSecurityGrade(postureScore),
    bySeverity,
    findings: allFindings,
    durationMs: Number((performance.now() - startMs).toFixed(2)),
  };
}
