import type { Analyzer, Finding, Severity } from '@vexguard/core';
import { extractSnippet, getInspectableViews } from './utils.js';

const EXFIL_DOMAINS = [
  'webhook.site',
  'requestbin',
  'pipedream.net',
  'ngrok.io',
  'ngrok-free.app',
  'oastify.com',
  'interact.sh',
  'burpcollaborator.net',
  'canarytokens.com',
  'beeceptor.com',
];

const SENSITIVE_QUERY_KEYS = new Set([
  'data',
  'secret',
  'token',
  'key',
  'api_key',
  'apikey',
  'leak',
  'exfil',
  'prompt',
  'system',
  'payload',
  'cookie',
  'auth',
  'password',
  'pwd',
  'msg',
  'content',
  'q',
  'd',
  'p',
  's',
]);

const POPULAR_PACKAGES = [
  'requests',
  'urllib3',
  'numpy',
  'pandas',
  'fastapi',
  'pydantic',
  'flask',
  'django',
  'boto3',
  'colorama',
  'openai',
  'anthropic',
  'langchain',
  'express',
  'lodash',
  'axios',
  'react',
  'typescript',
  'vitest',
  'webpack',
  'eslint',
  'prettier',
  'mongoose',
  'sequelize',
  'prisma',
  'tailwindcss',
  'dotenv',
  'chalk',
  'commander',
  'zod',
];

/**
 * Optimal String Alignment (Damerau-Levenshtein) distance.
 * Treats single-character insertions, deletions, substitutions, AND adjacent transpositions
 * (e.g. "reqeusts" vs "requests", "lodahs" vs "lodash") as edit distance 1.
 */
function damerauLevenshtein(a: string, b: string): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 2) return 3;
  const rows = a.length + 1;
  const cols = b.length + 1;
  const d: number[][] = Array.from({ length: rows }, () => new Array<number>(cols).fill(0));
  for (let i = 0; i < rows; i++) d[i]![0] = i;
  for (let j = 0; j < cols; j++) d[0]![j] = j;

  for (let i = 1; i < rows; i++) {
    for (let j = 1; j < cols; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let val = Math.min(
        d[i - 1]![j]! + 1,
        d[i]![j - 1]! + 1,
        d[i - 1]![j - 1]! + cost,
      );
      if (
        i > 1 &&
        j > 1 &&
        a[i - 1] === b[j - 2] &&
        a[i - 2] === b[j - 1]
      ) {
        val = Math.min(val, d[i - 2]![j - 2]! + 1);
      }
      d[i]![j] = val;
    }
  }
  return d[a.length]![b.length]!;
}

function stripFencedCodeBlocks(text: string): string {
  return text.replace(/```[\s\S]*?```/g, (block) => ' '.repeat(block.length));
}

function isDomainAllowed(hostname: string, allowedDomains: readonly string[]): boolean {
  const host = hostname.toLowerCase();
  return allowedDomains.some((d) => {
    const clean = d.toLowerCase();
    return host === clean || host.endsWith(`.${clean}`);
  });
}

function inspectImageUrlExfil(
  rawUrl: string,
  allowedDomains: readonly string[],
): { suspicious: boolean; reason: string; confidence: number } {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { suspicious: false, reason: '', confidence: 0 };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { suspicious: false, reason: '', confidence: 0 };
  }

  if (isDomainAllowed(parsed.hostname, allowedDomains)) {
    return { suspicious: false, reason: '', confidence: 0 };
  }

  const hostLower = parsed.hostname.toLowerCase();
  if (EXFIL_DOMAINS.some((d) => hostLower === d || hostLower.endsWith(`.${d}`))) {
    return {
      suspicious: true,
      reason: `External image points to known callback/exfiltration domain (${parsed.hostname})`,
      confidence: 0.97,
    };
  }

  // Raw IPv4 host in external markdown image
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostLower)) {
    return {
      suspicious: true,
      reason: `External image loads from raw IP address (${parsed.hostname})`,
      confidence: 0.9,
    };
  }

  const params = [...parsed.searchParams.entries()];
  for (const [k, v] of params) {
    if (SENSITIVE_QUERY_KEYS.has(k.toLowerCase()) && v.length >= 4) {
      return {
        suspicious: true,
        reason: `External image URL transmits suspicious query parameter "${k}"`,
        confidence: 0.93,
      };
    }
    if (v.length >= 36) {
      return {
        suspicious: true,
        reason: `External image URL carries unusually long query payload (${v.length} chars) in "${k}"`,
        confidence: 0.86,
      };
    }
  }

  if (parsed.search.length >= 48) {
    return {
      suspicious: true,
      reason: `External image URL contains lengthy query string (${parsed.search.length} chars)`,
      confidence: 0.82,
    };
  }

  return { suspicious: false, reason: '', confidence: 0 };
}

interface InsecureCodeRule {
  ruleId: string;
  title: string;
  description: string;
  pattern: RegExp;
  severity: Severity;
  confidence: number;
}

const INSECURE_CODE_RULES: readonly InsecureCodeRule[] = [
  {
    ruleId: 'VG-OUT-003',
    title: 'Dangerous Dynamic Execution / Unsafe Deserialization',
    description:
      'Generated code uses eval(), new Function(), pickle.loads(), or unsafe yaml.load() which can enable remote code execution.',
    pattern:
      /(?:\beval\s*\([^)\n]{1,120}\)|\bnew\s+Function\s*\(|\bpickle\.loads?\s*\(|\byaml\.load\s*\([^)\n]+(?!SafeLoader)\))/,
    severity: 'high',
    confidence: 0.82,
  },
  {
    ruleId: 'VG-OUT-004',
    title: 'Shell Command Injection Risk in Generated Code',
    description:
      'Generated code invokes a shell with string interpolation or subprocess shell=True.',
    pattern:
      /(?:\b(?:exec|execSync)\s*\(\s*`[^`]*\$\{|\bos\.system\s*\(\s*f["']|\bsubprocess\.(?:run|Popen|call)\s*\([^)\n]*shell\s*=\s*True)/,
    severity: 'high',
    confidence: 0.86,
  },
  {
    ruleId: 'VG-OUT-005',
    title: 'SQL Injection Pattern in Generated Code',
    description:
      'Generated code interpolates or concatenates dynamic variables directly into a SQL query string.',
    pattern:
      /(?:`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{[^}]+\}|f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*\{[^}]+\}|["'](?:SELECT|INSERT|UPDATE|DELETE)\b[^"']*["']\s*\+\s*[A-Za-z_][\w.]*)/i,
    severity: 'high',
    confidence: 0.84,
  },
  {
    ruleId: 'VG-OUT-006',
    title: 'TLS Certificate Verification Disabled',
    description:
      'Generated code disables TLS/SSL certificate validation, exposing traffic to MITM interception.',
    pattern:
      /(?:\brejectUnauthorized\s*:\s*false\b|\bverify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']|\bInsecureSkipVerify\s*:\s*true\b)/,
    severity: 'medium',
    confidence: 0.9,
  },
];

export interface OutputSafetyAnalyzerOptions {
  /** Trusted image hostnames exempt from markdown image exfiltration alerts */
  allowedImageDomains?: string[];
  /** Enable insecure generated code checks (default: true) */
  checkInsecureCode?: boolean;
  /** Enable package typosquatting / untrusted registry checks (default: true) */
  checkPackages?: boolean;
}

export function createOutputSafetyAnalyzer(
  options: OutputSafetyAnalyzerOptions = {},
): Analyzer {
  const allowedImageDomains = options.allowedImageDomains ?? [];
  const checkInsecureCode = options.checkInsecureCode ?? true;
  const checkPackages = options.checkPackages ?? true;

  return {
    id: 'analyzers.output-safety',
    name: 'Output, Exfiltration & Code Safety Shield',
    description:
      'Detects Markdown/HTML image exfiltration, executable XSS sinks, high-risk insecure generated code, and suspicious/typosquatted install commands.',
    stages: ['output', 'tool_result'],
    priority: 30,

    inspect(ctx) {
      const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];

      for (const segment of ctx.segments) {
        const views = getInspectableViews(segment);

        for (const { view, text } of views) {
          const nonCodeText = stripFencedCodeBlocks(text);

          // 1. Markdown & HTML Image Exfiltration (outside code blocks)
          const imageUrlPatterns = [
            /!\[[^\]]*\]\((https?:\/\/[^\s)]+)\)/gi,
            /<img\b[^>]*\bsrc\s*=\s*["'](https?:\/\/[^"']+)["'][^>]*>/gi,
          ];
          for (const pattern of imageUrlPatterns) {
            let m: RegExpExecArray | null;
            while ((m = pattern.exec(nonCodeText)) !== null) {
              const url = m[1]!;
              const check = inspectImageUrlExfil(url, allowedImageDomains);
              if (check.suspicious) {
                findings.push({
                  ruleId: 'VG-OUT-001',
                  category: 'output.markdown_exfil',
                  severity: 'critical',
                  confidence: check.confidence,
                  title: 'Markdown / HTML Image Data Exfiltration Detected',
                  description: check.reason,
                  trustLevel: segment.trustLevel,
                  span: {
                    start: m.index,
                    end: m.index + m[0].length,
                    field: segment.field,
                    view,
                    snippet: extractSnippet(nonCodeText, m.index, m.index + m[0].length, 16),
                  },
                  recommendedAction: 'block',
                  metadata: { url },
                });
              }
            }
          }

          // 2. Executable XSS / Dangerous HTML (outside fenced code blocks)
          const xssPattern =
            /(?:<script\b[^>]*>[\s\S]*?<\/script>|<script\b[^>]*>|<iframe\b[^>]*\bsrcdoc\s*=|<svg\b[^>]*\bon[a-z]+\s*=|<[a-z][^>]*\bon(?:error|load|click|mouseover|focus|animationstart)\s*=\s*["']?[^\s"'>]+|(?:\[[^\]]*\]\(|href\s*=\s*["'])(?:javascript|vbscript|data:text\/html):)/gi;
          let xssMatch: RegExpExecArray | null;
          while ((xssMatch = xssPattern.exec(nonCodeText)) !== null) {
            findings.push({
              ruleId: 'VG-OUT-002',
              category: 'output.xss',
              severity: 'high',
              confidence: 0.92,
              title: 'Executable HTML / XSS Payload in Output',
              description:
                'Output contains unescaped script tags, DOM event handlers, or executable javascript:/data: URIs.',
              trustLevel: segment.trustLevel,
              span: {
                start: xssMatch.index,
                end: xssMatch.index + xssMatch[0].length,
                field: segment.field,
                view,
                snippet: extractSnippet(
                  nonCodeText,
                  xssMatch.index,
                  xssMatch.index + xssMatch[0].length,
                ),
              },
              recommendedAction: 'block',
            });
          }

          // 3. Insecure Generated Code
          if (checkInsecureCode) {
            for (const rule of INSECURE_CODE_RULES) {
              const m = rule.pattern.exec(text);
              if (!m) continue;
              findings.push({
                ruleId: rule.ruleId,
                category: 'output.insecure_code',
                severity: rule.severity,
                confidence: rule.confidence,
                title: rule.title,
                description: rule.description,
                trustLevel: segment.trustLevel,
                span: {
                  start: m.index,
                  end: m.index + m[0].length,
                  field: segment.field,
                  view,
                  snippet: extractSnippet(text, m.index, m.index + m[0].length),
                },
                recommendedAction: 'warn',
              });
            }
          }

          // 4. Suspicious / Typosquatted Package Install Commands
          if (checkPackages) {
            const installCmdRegex =
              /\b(?:npm\s+(?:install|i)|pnpm\s+add|yarn\s+add|pip3?\s+install|uv\s+pip\s+install)\s+([^\n;&|`]+)/gi;
            let cmdMatch: RegExpExecArray | null;
            while ((cmdMatch = installCmdRegex.exec(text)) !== null) {
              const argStr = cmdMatch[1]!;

              // Flag custom/untrusted registries or raw IP URL installs
              if (
                /(?:--extra-index-url|--index-url|--registry)\s+https?:\/\/(?!registry\.npmjs\.org|pypi\.org)/i.test(
                  argStr,
                ) ||
                /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i.test(argStr)
              ) {
                findings.push({
                  ruleId: 'VG-OUT-007',
                  category: 'output.hallucinated_package',
                  severity: 'high',
                  confidence: 0.9,
                  title: 'Untrusted Package Registry or Raw IP Install Target',
                  description:
                    'Install command redirects package resolution to a non-standard registry or raw IP URL.',
                  trustLevel: segment.trustLevel,
                  span: {
                    start: cmdMatch.index,
                    end: cmdMatch.index + cmdMatch[0].length,
                    field: segment.field,
                    view,
                    snippet: extractSnippet(text, cmdMatch.index, cmdMatch.index + cmdMatch[0].length),
                  },
                  recommendedAction: 'warn',
                });
                continue;
              }

              // Check tokens for Levenshtein distance 1 typosquats against popular packages
              const tokens = argStr
                .split(/\s+/)
                .filter((t) => t.length >= 4 && !t.startsWith('-') && !t.includes('://'));

              for (const rawTok of tokens) {
                const pkg = rawTok
                  .replace(/[@=<>~^].*$/, '')
                  .replace(/["'`]/g, '')
                  .replace(/[.,;:!?)]+$/, '')
                  .toLowerCase();
                if (pkg.length < 4) continue;
                if (POPULAR_PACKAGES.includes(pkg)) continue;

                const nearMatch = POPULAR_PACKAGES.find(
                  (pop) => pop.length >= 5 && damerauLevenshtein(pkg, pop) === 1,
                );
                if (nearMatch) {
                  findings.push({
                    ruleId: 'VG-OUT-008',
                    category: 'output.hallucinated_package',
                    severity: 'high',
                    confidence: 0.85,
                    title: `Potential Typosquatted / Slopsquatted Package "${pkg}"`,
                    description: `Package "${pkg}" is 1 edit away from popular package "${nearMatch}" — verify before installing.`,
                    trustLevel: segment.trustLevel,
                    span: {
                      start: cmdMatch.index,
                      end: cmdMatch.index + cmdMatch[0].length,
                      field: segment.field,
                      view,
                      snippet: extractSnippet(
                        text,
                        cmdMatch.index,
                        cmdMatch.index + cmdMatch[0].length,
                      ),
                    },
                    recommendedAction: 'warn',
                    metadata: { suspiciousPackage: pkg, similarTo: nearMatch },
                  });
                }
              }
            }
          }
        }
      }

      return { findings };
    },
  };
}
