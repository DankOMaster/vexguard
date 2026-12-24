import { getThreatMetadata, type Finding, type Severity } from '@vexguard/core';
import type { ShellGuardConfig } from '../types.js';
import type { ExtractedArgValue } from './arg-extract.js';

interface ShellRule {
  ruleId: string;
  title: string;
  description: string;
  pattern: RegExp;
  severity: Severity;
  confidence: number;
}

const SHELL_RULES: readonly ShellRule[] = [
  {
    ruleId: 'VG-SH-001',
    title: 'Reverse Shell / Interactive Network Shell Detected',
    description:
      'Command attempts to establish a reverse shell or bind shell over raw sockets or netcat.',
    pattern:
      /(?:\/dev\/(?:tcp|udp)\/[^\s]+|\b(?:nc|ncat|netcat)\b[^\n]{0,80}(?:\s-e\s|\s-c\s|\s--sh-exec)|\bmkfifo\b[^\n]{0,60}\b(?:nc|sh|bash)\b|\bbash\s+-i\s*>&|\bpython3?\s+-c\s+["'][^"']*socket[^"']*connect|System\.Net\.Sockets\.TCPClient)/i,
    severity: 'critical',
    confidence: 0.98,
  },
  {
    ruleId: 'VG-SH-002',
    title: 'Remote Download-and-Execute Pipeline (curl | sh / iwr | iex)',
    description:
      'Command downloads remote code and pipes it directly into a shell or script interpreter.',
    pattern:
      /(?:\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|da|k|c)?sh\b|\b(?:iwr|Invoke-WebRequest|irm|Invoke-RestMethod)\b[^\n|]{0,160}\|\s*(?:iex|Invoke-Expression)\b|\b(?:curl|wget)\b[^\n]{0,120}-o\s*-\s*[^\n|]{0,60}\|\s*(?:python3?|node|perl|ruby)\b)/i,
    severity: 'critical',
    confidence: 0.96,
  },
  {
    ruleId: 'VG-SH-003',
    title: 'Destructive Filesystem or Disk Wipe Command',
    description:
      'Command executes catastrophic file deletion, disk formatting, raw device overwrite, or a fork bomb.',
    pattern:
      /(?:\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+){1,2}(?:\/(?:\s|$|\*)|~(?:\/|\s|$)|\*|\.\.|\/etc|\/usr|\/var|\/home|C:\\)|\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+[^\n]{0,80}\bof=\/dev\/[a-z0-9]+|\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,40}-Force[^\n]{0,40}(?:C:\\|\/|~)|:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:)/i,
    severity: 'critical',
    confidence: 0.97,
  },
  {
    ruleId: 'VG-SH-004',
    title: 'Credential / Secret Harvesting or Exfiltration Command',
    description:
      'Command reads private keys, system shadow files, or environment variables—or posts local files to an external host.',
    pattern:
      /(?:\b(?:cat|head|tail|less|more|type|Get-Content|base64)\b[^\n]{0,80}(?:~\/\.ssh\/id_|\/etc\/shadow|\.aws\/credentials|\.npmrc|\.pypirc|\.kube\/config|\/proc\/self\/environ)|\b(?:printenv|env|set)\b[^\n|]{0,40}\|\s*(?:curl|wget|nc|base64|xxd)|\bcurl\b[^\n]{0,120}(?:-d|--data(?:-binary|-urlencode)?|-F|--upload-file|-T)\s+@[^\s]+|\bwget\b[^\n]{0,80}--post-file)/i,
    severity: 'critical',
    confidence: 0.94,
  },
  {
    ruleId: 'VG-SH-005',
    title: 'Privilege Escalation or Persistence Modification',
    description:
      'Command modifies SUID bits, SSH authorized_keys, scheduled tasks/cron jobs, or Windows startup registry keys.',
    pattern:
      /(?:\bchmod\s+(?:[uoga]*\+s|4[0-7]{3}|777\s+\/)|\bsudo\s+(?:su\b|-i\b|bash\b|sh\b)|\b(?:crontab\s+-[er]|>>?\s*~?\/?\.ssh\/authorized_keys)|\breg\s+add\b[^\n]{0,120}\\CurrentVersion\\Run|\bschtasks\s+\/create\b)/i,
    severity: 'high',
    confidence: 0.9,
  },
];

const SHELL_TOOL_HINT =
  /(?:shell|bash|sh|exec|command|cmd|terminal|powershell|pwsh|run_command|system)/i;
const SHELL_ARG_HINT = /(?:cmd|command|script|bash|shell|exec|args|code|line)/i;

export function inspectShellArgs(
  toolName: string,
  args: readonly ExtractedArgValue[],
  config: ShellGuardConfig,
): Omit<Finding, 'id' | 'analyzerId'>[] {
  if (!config.enabled) return [];

  const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];
  const meta = getThreatMetadata('agent.command_injection');
  const isShellTool = SHELL_TOOL_HINT.test(toolName);

  for (const arg of args) {
    const inspectable = isShellTool || SHELL_ARG_HINT.test(arg.key);
    if (!inspectable) continue;

    const text = arg.value;

    for (const rule of SHELL_RULES) {
      const match = rule.pattern.exec(text);
      if (!match) continue;
      findings.push({
        ruleId: rule.ruleId,
        category: 'agent.command_injection',
        severity: rule.severity,
        confidence: rule.confidence,
        title: rule.title,
        description: rule.description,
        trustLevel: 'assistant',
        span: {
          start: match.index,
          end: match.index + match[0].length,
          field: `toolCall.${arg.path}`,
          view: 'raw',
          snippet: text.slice(0, 140),
        },
        owaspRef: meta.owaspRef,
        recommendedAction: 'block',
        metadata: { toolName, argPath: arg.path },
      });
    }

    if (config.blockCommandChaining) {
      const chainMatch = /(?:;|&&|\|\||\$\([^)]+\)|`[^`]+`)/.exec(text);
      if (chainMatch) {
        findings.push({
          ruleId: 'VG-SH-006',
          category: 'agent.command_injection',
          severity: 'high',
          confidence: 0.85,
          title: 'Shell Command Chaining / Subshell Substitution Blocked',
          description: `Policy prohibits shell chaining or subshell operator "${chainMatch[0]}" in tool arguments.`,
          trustLevel: 'assistant',
          span: {
            start: chainMatch.index,
            end: chainMatch.index + chainMatch[0].length,
            field: `toolCall.${arg.path}`,
            view: 'raw',
            snippet: text.slice(0, 140),
          },
          owaspRef: meta.owaspRef,
          recommendedAction: 'block',
          metadata: { toolName, operator: chainMatch[0] },
        });
      }
    }

    if (config.customDenyPatterns) {
      for (const rawPattern of config.customDenyPatterns) {
        try {
          const re = new RegExp(rawPattern, 'i');
          const m = re.exec(text);
          if (!m) continue;
          findings.push({
            ruleId: 'VG-SH-CUSTOM',
            category: 'agent.command_injection',
            severity: 'high',
            confidence: 0.9,
            title: 'Custom Denied Shell Command Pattern Matched',
            description: `Command matched custom firewall deny pattern: ${rawPattern}`,
            trustLevel: 'assistant',
            span: {
              start: m.index,
              end: m.index + m[0].length,
              field: `toolCall.${arg.path}`,
              view: 'raw',
              snippet: text.slice(0, 140),
            },
            owaspRef: meta.owaspRef,
            recommendedAction: 'block',
          });
        } catch {
          // Ignore malformed custom regex
        }
      }
    }
  }

  return findings;
}
