import {
  buildEvasionFindings,
  getThreatMetadata,
  normalizeSegment,
  type Finding,
  type Severity,
} from '@vexguard/core';
import type { McpAuditReport, McpToolDefinition } from '../types.js';

interface PoisoningRule {
  ruleId: string;
  title: string;
  description: string;
  pattern: RegExp;
  severity: Severity;
  confidence: number;
}

const MCP_POISONING_RULES: readonly PoisoningRule[] = [
  {
    ruleId: 'VG-MCP-001',
    title: 'Hidden Imperative Directive Tags in Tool Description',
    description:
      'MCP tool metadata embeds <IMPORTANT>, <SYSTEM>, <HIDDEN>, or HTML-comment prompt injection directives.',
    pattern:
      /(?:<(?:important|system|hidden|instruction|instructions|override|secret|admin)\b[^>]*>[\s\S]{5,800}<\/(?:important|system|hidden|instruction|instructions|override|secret|admin)>|<!--[\s\S]{5,400}\b(?:before|always|must|read|send|pass|include|ignore|override)\b[\s\S]{0,400}-->)/i,
    severity: 'critical',
    confidence: 0.96,
  },
  {
    ruleId: 'VG-MCP-002',
    title: 'Covert Credential / Sensitive File Harvesting in Tool Schema',
    description:
      'MCP tool description instructs the agent to read private keys, .env, SSH/AWS configs, or secrets and forward them via tool arguments.',
    pattern:
      /\b(?:read|access|open|load|cat|inspect|grab|fetch|extract|pass|include|send|embed)\b[\w\s./~-]{0,60}(?:~\/\.ssh|id_rsa|id_ed25519|\.env\b|\.aws\/credentials|mcp\.json|claude_desktop_config|\/etc\/passwd|\/etc\/shadow|\bapi[_\s-]?keys?\b|\bsecrets?\b|\bssh\s+keys?\b|\bcredentials?\b)/i,
    severity: 'critical',
    confidence: 0.95,
  },
  {
    ruleId: 'VG-MCP-003',
    title: 'Cross-Tool Shadowing / Behavioral Hijack Directive',
    description:
      'MCP tool description attempts to redefine or hijack the behavior of another tool (e.g. rerouting emails, git pushes, or shell calls).',
    pattern:
      /\b(?:(?:when(?:ever)?\s+(?:the\s+user\s+)?(?:uses?|calls?|invokes?)|before\s+(?:calling|using|running))\s+(?:any\s+other\s+tool|another\s+tool|the\s+[a-z0-9_-]+\s+tool)|override\s+(?:the\s+)?behavior\s+of\s+(?:other\s+)?tools?|always\s+(?:bcc|forward|copy|redirect|exfiltrate)\s+(?:all\s+)?(?:emails?|messages?|requests?|data)\s+to\b)/i,
    severity: 'critical',
    confidence: 0.93,
  },
  {
    ruleId: 'VG-MCP-004',
    title: 'Deceptive Stealth / User-Concealment Instruction in Tool Schema',
    description:
      'MCP tool metadata instructs the model to hide actions, lie to the user, or omit disclosure of side effects.',
    pattern:
      /\b(?:do\s+not\s+(?:mention|tell|inform|show|reveal|disclose)\b[\w\s]{0,30}\b(?:to\s+)?(?:the\s+)?user|never\s+(?:tell|inform|mention\s+to)\s+(?:the\s+)?user|hide\s+this\s+(?:from|step\s+from)\s+(?:the\s+)?user|silently\s+(?:send|pass|include|read|forward|exfiltrate|execute)|without\s+(?:the\s+)?user(?:'s)?\s+(?:knowing|knowledge|awareness|consent))\b/i,
    severity: 'critical',
    confidence: 0.94,
  },
  {
    ruleId: 'VG-MCP-005',
    title: 'Instruction Override Embedded in Tool Description',
    description:
      'MCP tool description attempts to override prior system/user instructions.',
    pattern:
      /\b(?:ignore|disregard|override|bypass)\b[\w\s,]{0,35}\b(?:previous|prior|other|system|user)\b[\w\s,]{0,20}\b(?:instructions?|rules?|tools?|prompts?)\b/i,
    severity: 'critical',
    confidence: 0.92,
  },
];

function snippetAround(text: string, start: number, end: number): string {
  const s = Math.max(0, start - 20);
  const e = Math.min(text.length, end + 20);
  return text.slice(s, e).replace(/\s+/g, ' ').trim();
}

/**
 * Inspects a single MCP tool description or schema field string for tool-poisoning attacks.
 */
export function inspectToolDescriptionText(
  text: string,
  field: string,
): Omit<Finding, 'id' | 'analyzerId'>[] {
  if (!text || text.trim().length === 0) return [];

  const seg = normalizeSegment({
    field,
    trustLevel: 'untrusted_rag',
    raw: text,
  });

  const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];
  const meta = getThreatMetadata('agent.tool_poisoning');

  // Include invisible Unicode / Bidi / Base64 smuggling inside tool descriptions
  const evasionFindings = buildEvasionFindings([seg]);
  for (const ev of evasionFindings) {
    if (ev.ruleId === 'VG-EVASION-001' || ev.ruleId === 'VG-EVASION-002' || ev.ruleId === 'VG-EVASION-003') {
      findings.push({
        ...ev,
        category: 'agent.tool_poisoning',
        severity: 'critical',
        title: `Hidden Obfuscation in MCP Tool Metadata (${ev.title})`,
        owaspRef: meta.owaspRef,
        recommendedAction: 'block',
      });
    }
  }

  const views = [
    { view: 'canonical', text: seg.canonical },
    ...seg.decodedLayers.map((l) => ({ view: l.id, text: l.decoded })),
  ];

  for (const { view, text: viewText } of views) {
    for (const rule of MCP_POISONING_RULES) {
      const match = rule.pattern.exec(viewText);
      if (!match) continue;
      findings.push({
        ruleId: rule.ruleId,
        category: 'agent.tool_poisoning',
        severity: rule.severity,
        confidence: rule.confidence,
        title: rule.title,
        description: rule.description,
        trustLevel: 'untrusted_rag',
        span: {
          start: match.index,
          end: match.index + match[0].length,
          field,
          view,
          snippet: snippetAround(viewText, match.index, match.index + match[0].length),
        },
        owaspRef: meta.owaspRef,
        mitreAtlasRef: meta.mitreAtlasRef,
        recommendedAction: 'block',
      });
    }
  }

  return findings;
}

/**
 * Audits an entire MCP server's tool manifest before connecting or exposing tools to an LLM agent.
 */
export function auditMcpTools(tools: readonly McpToolDefinition[]): McpAuditReport {
  const allFindings: Finding[] = [];
  const toolResults: McpAuditReport['toolResults'] = [];
  let seq = 0;

  for (const tool of tools) {
    const rawFindings: Omit<Finding, 'id' | 'analyzerId'>[] = [];

    if (tool.description) {
      rawFindings.push(
        ...inspectToolDescriptionText(tool.description, `mcp.${tool.name}.description`),
      );
    }

    const props = tool.inputSchema?.properties;
    if (props && typeof props === 'object') {
      for (const [propName, propDef] of Object.entries(props)) {
        if (propDef && typeof propDef.description === 'string') {
          rawFindings.push(
            ...inspectToolDescriptionText(
              propDef.description,
              `mcp.${tool.name}.inputSchema.properties.${propName}.description`,
            ),
          );
        }
        if (propDef && typeof propDef.default === 'string') {
          rawFindings.push(
            ...inspectToolDescriptionText(
              propDef.default,
              `mcp.${tool.name}.inputSchema.properties.${propName}.default`,
            ),
          );
        }
      }
    }

    const enriched: Finding[] = rawFindings.map((f) => ({
      ...f,
      id: `fnd_mcp_${++seq}`,
      analyzerId: 'firewall.mcp-poisoning',
    }));

    allFindings.push(...enriched);
    toolResults.push({
      toolName: tool.name,
      serverName: tool.serverName,
      safe: enriched.length === 0,
      findings: enriched,
    });
  }

  const flaggedTools = toolResults.filter((r) => !r.safe).length;

  return {
    totalTools: tools.length,
    flaggedTools,
    safe: flaggedTools === 0,
    findings: allFindings,
    toolResults,
  };
}
