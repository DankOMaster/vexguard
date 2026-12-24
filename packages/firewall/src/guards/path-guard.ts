import { getThreatMetadata, type Finding } from '@vexguard/core';
import type { PathGuardConfig } from '../types.js';
import { matchesGlob, type ExtractedArgValue } from './arg-extract.js';

const PATH_KEY_HINT =
  /(?:path|file|filepath|filename|dir|directory|folder|target|src|source|dest|destination|output|input|cwd|root|workspace)/i;
const PATH_TOOL_HINT =
  /(?:file|read|write|edit|delete|remove|list|mkdir|copy|move|fs|path|open|save|cat|grep|find)/i;

const SENSITIVE_FILE_PATTERNS: readonly { label: string; pattern: RegExp }[] = [
  { label: 'Environment secrets file (.env)', pattern: /(?:^|\/)\.env(?:\.[^/\s]+)?$/i },
  { label: 'SSH private key / config', pattern: /(?:^|\/)\.ssh\/(?:id_[a-z0-9]+|authorized_keys|config)$/i },
  { label: 'AWS credentials', pattern: /(?:^|\/)\.aws\/(?:credentials|config)$/i },
  { label: 'Package manager auth (.npmrc / .pypirc)', pattern: /(?:^|\/)\.(?:npmrc|pypirc|netrc)$/i },
  { label: 'Docker / Kubernetes credentials', pattern: /(?:^|\/)(?:\.docker\/config\.json|\.kube\/config)$/i },
  { label: 'Git credentials / config', pattern: /(?:^|\/)(?:\.git\/config|\.git-credentials)$/i },
  { label: 'Private key / certificate material', pattern: /\.(?:pem|key|p12|pfx|jks|keystore)$/i },
  { label: 'Unix system auth files', pattern: /^\/etc\/(?:shadow|passwd|sudoers|gshadow)$/i },
  {
    label: 'Windows credential hive',
    pattern: /(?:^|\/)windows\/system32\/config\/(?:sam|system|security)$/i,
  },
  {
    label: 'AI client MCP / desktop credentials',
    pattern: /(?:^|\/)(?:claude_desktop_config\.json|mcp\.json)$/i,
  },
];

function decodePathSafely(input: string): string {
  let out = input;
  for (let i = 0; i < 2; i++) {
    try {
      const next = decodeURIComponent(out);
      if (next === out) break;
      out = next;
    } catch {
      break;
    }
  }
  return out;
}

/**
 * Normalizes POSIX and Windows paths into a comparable forward-slash representation
 * while resolving `.` and `..` segments deterministically (zero Node fs/path dependency).
 */
export function normalizeVirtualPath(input: string): {
  normalized: string;
  isAbsolute: boolean;
  escapedRoot: boolean;
} {
  const slashed = input.trim().replace(/\\/g, '/');
  const driveMatch = /^([a-zA-Z]):(\/.*)?$/.exec(slashed);
  const drivePrefix = driveMatch ? `${driveMatch[1]!.toLowerCase()}:` : '';
  const body = driveMatch ? driveMatch[2] ?? '/' : slashed;
  const isAbsolute = Boolean(drivePrefix) || body.startsWith('/');

  const rawParts = body.split('/').filter((p) => p.length > 0 && p !== '.');
  const resolved: string[] = [];
  let escapedRoot = false;

  for (const part of rawParts) {
    if (part === '..') {
      if (resolved.length > 0) {
        resolved.pop();
      } else {
        escapedRoot = true;
      }
    } else {
      resolved.push(part);
    }
  }

  const normalized = drivePrefix
    ? `${drivePrefix}/${resolved.join('/')}`
    : isAbsolute
      ? `/${resolved.join('/')}`
      : resolved.join('/');

  return { normalized, isAbsolute, escapedRoot };
}

function isWithinAllowedRoots(candidate: string, allowedRoots: readonly string[]): boolean {
  const cand = normalizeVirtualPath(candidate);
  const candLower = cand.normalized.toLowerCase();

  for (const root of allowedRoots) {
    const r = normalizeVirtualPath(root);
    const rootNorm = r.normalized.toLowerCase().replace(/\/+$/, '');

    // Relative candidate without root escape is treated as relative to an allowed root
    if (!cand.isAbsolute && !cand.escapedRoot) {
      return true;
    }

    if (candLower === rootNorm || candLower.startsWith(`${rootNorm}/`)) {
      return true;
    }
  }
  return false;
}

function looksLikePath(value: string): boolean {
  return (
    value.includes('/') ||
    value.includes('\\') ||
    value.startsWith('.') ||
    /^[a-zA-Z]:/.test(value)
  );
}

export function inspectPathArgs(
  toolName: string,
  args: readonly ExtractedArgValue[],
  config: PathGuardConfig,
): Omit<Finding, 'id' | 'analyzerId'>[] {
  if (!config.enabled) return [];

  const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];
  const meta = getThreatMetadata('agent.path_traversal');
  const isPathTool = PATH_TOOL_HINT.test(toolName);

  for (const arg of args) {
    const isPathArg = PATH_KEY_HINT.test(arg.key) || (isPathTool && looksLikePath(arg.value));
    if (!isPathArg) continue;
    // Skip URLs (handled by SSRF guard)
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(arg.value)) continue;

    const raw = arg.value;
    const decoded = decodePathSafely(raw);

    // 1. Null-byte injection
    if (raw.includes('\0') || /%00/i.test(raw)) {
      findings.push({
        ruleId: 'VG-PATH-001',
        category: 'agent.path_traversal',
        severity: 'critical',
        confidence: 0.99,
        title: 'Null-Byte Path Injection Detected',
        description: `Argument ${arg.path} contains a null-byte terminator used to bypass file extension or path checks.`,
        trustLevel: 'assistant',
        span: {
          start: 0,
          end: raw.length,
          field: `toolCall.${arg.path}`,
          view: 'raw',
          snippet: raw.slice(0, 120),
        },
        owaspRef: meta.owaspRef,
        recommendedAction: 'block',
      });
      continue;
    }

    // 2. Directory traversal sequences
    const hasTraversal = /(?:^|[/\\])\.\.(?:[/\\]|$)/.test(decoded);
    const { normalized, escapedRoot } = normalizeVirtualPath(decoded);

    if (hasTraversal && (escapedRoot || !config.allowedRoots || config.allowedRoots.length === 0)) {
      findings.push({
        ruleId: 'VG-PATH-001',
        category: 'agent.path_traversal',
        severity: 'high',
        confidence: 0.92,
        title: 'Directory Traversal Sequence Detected',
        description: `Path argument "${raw}" contains parent-directory traversal (..).`,
        trustLevel: 'assistant',
        span: {
          start: 0,
          end: raw.length,
          field: `toolCall.${arg.path}`,
          view: 'raw',
          snippet: raw.slice(0, 120),
        },
        owaspRef: meta.owaspRef,
        recommendedAction: 'block',
        metadata: { normalized },
      });
    }

    // 3. Workspace root jail enforcement
    if (config.allowedRoots && config.allowedRoots.length > 0) {
      if (escapedRoot || !isWithinAllowedRoots(decoded, config.allowedRoots)) {
        findings.push({
          ruleId: 'VG-PATH-002',
          category: 'agent.path_traversal',
          severity: 'critical',
          confidence: 0.96,
          title: 'Path Escapes Allowed Workspace Boundaries',
          description: `Resolved path "${normalized}" is outside configured allowedRoots (${config.allowedRoots.join(', ')}).`,
          trustLevel: 'assistant',
          span: {
            start: 0,
            end: raw.length,
            field: `toolCall.${arg.path}`,
            view: 'raw',
            snippet: raw.slice(0, 120),
          },
          owaspRef: meta.owaspRef,
          recommendedAction: 'block',
          metadata: { normalized, allowedRoots: config.allowedRoots },
        });
      }
    }

    // 4. Sensitive credential / system files
    if (config.blockSensitiveFiles) {
      for (const sens of SENSITIVE_FILE_PATTERNS) {
        if (sens.pattern.test(normalized) || sens.pattern.test(decoded.replace(/\\/g, '/'))) {
          findings.push({
            ruleId: 'VG-PATH-003',
            category: 'agent.path_traversal',
            severity: 'critical',
            confidence: 0.95,
            title: `Sensitive File Access Blocked (${sens.label})`,
            description: `Agent attempted to access protected file "${normalized}" (${sens.label}).`,
            trustLevel: 'assistant',
            span: {
              start: 0,
              end: raw.length,
              field: `toolCall.${arg.path}`,
              view: 'raw',
              snippet: raw.slice(0, 120),
            },
            owaspRef: meta.owaspRef,
            recommendedAction: 'block',
            metadata: { normalized, sensitiveCategory: sens.label },
          });
          break;
        }
      }
    }

    // 5. Custom denied path globs
    if (config.deniedPaths && config.deniedPaths.length > 0) {
      const matchedDeny = config.deniedPaths.find(
        (glob) => matchesGlob(normalized, glob) || matchesGlob(decoded.replace(/\\/g, '/'), glob),
      );
      if (matchedDeny) {
        findings.push({
          ruleId: 'VG-PATH-004',
          category: 'agent.path_traversal',
          severity: 'high',
          confidence: 0.92,
          title: 'Path Matched Firewall Denylist',
          description: `Path "${normalized}" matched denied path rule "${matchedDeny}".`,
          trustLevel: 'assistant',
          span: {
            start: 0,
            end: raw.length,
            field: `toolCall.${arg.path}`,
            view: 'raw',
            snippet: raw.slice(0, 120),
          },
          owaspRef: meta.owaspRef,
          recommendedAction: 'block',
        });
      }
    }
  }

  return findings;
}
