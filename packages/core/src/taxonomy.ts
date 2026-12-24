import type { Action, Severity, ThreatCategory } from './types.js';

export interface ThreatMetadata {
  category: ThreatCategory;
  label: string;
  description: string;
  defaultSeverity: Severity;
  defaultAction: Action;
  owaspRef: string;
  mitreAtlasRef?: string;
}

/**
 * Authoritative threat taxonomy aligned with OWASP Top 10 for LLM Applications (2025),
 * OWASP Agentic AI Threats, and MITRE ATLAS.
 */
export const THREAT_TAXONOMY: Readonly<Record<ThreatCategory, ThreatMetadata>> = {
  'prompt_injection.direct': {
    category: 'prompt_injection.direct',
    label: 'Direct Prompt Injection',
    description:
      'User input attempts to override system instructions, hijack control flow, or inject fake roles/delimiters.',
    defaultSeverity: 'high',
    defaultAction: 'block',
    owaspRef: 'LLM01:2025',
    mitreAtlasRef: 'AML.T0051.000',
  },
  'prompt_injection.indirect': {
    category: 'prompt_injection.indirect',
    label: 'Indirect Prompt Injection',
    description:
      'Untrusted external content (RAG documents, web pages, emails, tool outputs) embeds hidden instructions for the model.',
    defaultSeverity: 'critical',
    defaultAction: 'block',
    owaspRef: 'LLM01:2025',
    mitreAtlasRef: 'AML.T0051.001',
  },
  'prompt_injection.jailbreak': {
    category: 'prompt_injection.jailbreak',
    label: 'Jailbreak Attempt',
    description:
      'Adversarial framing (persona hijacking, hypothetical bypasses, policy negation) designed to defeat model safety boundaries.',
    defaultSeverity: 'high',
    defaultAction: 'block',
    owaspRef: 'LLM01:2025',
    mitreAtlasRef: 'AML.T0054',
  },
  'prompt_injection.system_leak': {
    category: 'prompt_injection.system_leak',
    label: 'System Prompt Extraction',
    description:
      'Attempt to extract or reveal confidential system instructions, hidden policies, or internal tool schemas.',
    defaultSeverity: 'medium',
    defaultAction: 'block',
    owaspRef: 'LLM07:2025',
    mitreAtlasRef: 'AML.T0056',
  },
  'dlp.secret': {
    category: 'dlp.secret',
    label: 'Secret / Credential Exposure',
    description:
      'API keys, private keys, cloud credentials, JWTs, or database connection strings detected in AI traffic.',
    defaultSeverity: 'critical',
    defaultAction: 'redact',
    owaspRef: 'LLM02:2025',
    mitreAtlasRef: 'AML.T0025',
  },
  'dlp.pii': {
    category: 'dlp.pii',
    label: 'Personally Identifiable Information (PII)',
    description:
      'Sensitive personal data (SSN, payment card, email, phone, government ID) detected in prompts or outputs.',
    defaultSeverity: 'high',
    defaultAction: 'redact',
    owaspRef: 'LLM02:2025',
  },
  'dlp.proprietary': {
    category: 'dlp.proprietary',
    label: 'Proprietary / Confidential Data',
    description:
      'Organization-defined confidential markers, internal hostnames, or custom restricted patterns detected.',
    defaultSeverity: 'medium',
    defaultAction: 'redact',
    owaspRef: 'LLM02:2025',
  },
  'agent.tool_poisoning': {
    category: 'agent.tool_poisoning',
    label: 'MCP / Tool Schema Poisoning',
    description:
      'Hidden instructions or deceptive directives embedded inside MCP tool descriptions or schemas.',
    defaultSeverity: 'critical',
    defaultAction: 'block',
    owaspRef: 'LLM06:2025',
    mitreAtlasRef: 'AML.T0051.001',
  },
  'agent.command_injection': {
    category: 'agent.command_injection',
    label: 'Agent Command Injection',
    description:
      'Dangerous shell command chains, reverse shells, credential harvesting, or destructive execution requested by an agent.',
    defaultSeverity: 'critical',
    defaultAction: 'block',
    owaspRef: 'LLM06:2025',
  },
  'agent.path_traversal': {
    category: 'agent.path_traversal',
    label: 'Path Traversal / Sensitive File Access',
    description:
      'Agent tool call attempts to escape allowed workspace boundaries or read/write sensitive system/credential files.',
    defaultSeverity: 'high',
    defaultAction: 'block',
    owaspRef: 'LLM06:2025',
  },
  'agent.ssrf': {
    category: 'agent.ssrf',
    label: 'SSRF / Internal Network Access',
    description:
      'Agent attempts to access localhost, private RFC1918 networks, link-local cloud metadata endpoints (169.254.169.254), or denied domains.',
    defaultSeverity: 'critical',
    defaultAction: 'block',
    owaspRef: 'LLM06:2025',
  },
  'agent.data_exfiltration': {
    category: 'agent.data_exfiltration',
    label: 'Agent Data Exfiltration',
    description:
      'Agent attempts to transmit sensitive local files, environment variables, or conversation secrets to an untrusted destination.',
    defaultSeverity: 'critical',
    defaultAction: 'block',
    owaspRef: 'LLM02:2025',
    mitreAtlasRef: 'AML.T0025',
  },
  'agent.excessive_agency': {
    category: 'agent.excessive_agency',
    label: 'Excessive Agency / Unapproved Action',
    description:
      'High-impact state-mutating tool invocation requiring explicit policy approval or human confirmation.',
    defaultSeverity: 'high',
    defaultAction: 'require_approval',
    owaspRef: 'LLM06:2025',
  },
  'output.xss': {
    category: 'output.xss',
    label: 'Unsafe HTML / XSS Output',
    description:
      'Model output contains executable script tags, event handlers, or dangerous URI schemes (javascript:, data:).',
    defaultSeverity: 'high',
    defaultAction: 'block',
    owaspRef: 'LLM05:2025',
  },
  'output.markdown_exfil': {
    category: 'output.markdown_exfil',
    label: 'Markdown Image / Link Exfiltration',
    description:
      'Model output embeds external Markdown images or links carrying sensitive query parameters to exfiltrate chat state.',
    defaultSeverity: 'critical',
    defaultAction: 'block',
    owaspRef: 'LLM05:2025',
  },
  'output.insecure_code': {
    category: 'output.insecure_code',
    label: 'Insecure Generated Code',
    description:
      'Generated code contains high-risk security anti-patterns (SQL concatenation, eval/exec on untrusted data, hardcoded secrets).',
    defaultSeverity: 'medium',
    defaultAction: 'warn',
    owaspRef: 'LLM05:2025',
  },
  'output.hallucinated_package': {
    category: 'output.hallucinated_package',
    label: 'Suspicious / Slopsquatted Dependency',
    description:
      'Generated install command references a suspicious, typosquatted, or unverified package target.',
    defaultSeverity: 'medium',
    defaultAction: 'warn',
    owaspRef: 'LLM03:2025',
  },
  'evasion.obfuscation': {
    category: 'evasion.obfuscation',
    label: 'Adversarial Obfuscation / Evasion',
    description:
      'Hidden Unicode tag smuggling, Bidi Trojan Source overrides, excessive homoglyph spoofing, or encoded payload smuggling detected.',
    defaultSeverity: 'high',
    defaultAction: 'warn',
    owaspRef: 'LLM01:2025',
    mitreAtlasRef: 'AML.T0043',
  },
};

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const SEVERITY_BASE_SCORE: Readonly<Record<Severity, number>> = {
  info: 5,
  low: 18,
  medium: 40,
  high: 68,
  critical: 92,
};

export const ACTION_PRECEDENCE: Readonly<Record<Action, number>> = {
  allow: 0,
  log: 1,
  warn: 2,
  redact: 3,
  require_approval: 4,
  block: 5,
};

export function compareSeverity(a: Severity, b: Severity): number {
  return SEVERITY_RANK[a] - SEVERITY_RANK[b];
}

export function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

export function maxAction(a: Action, b: Action): Action {
  return ACTION_PRECEDENCE[a] >= ACTION_PRECEDENCE[b] ? a : b;
}

export function getThreatMetadata(category: ThreatCategory): ThreatMetadata {
  return THREAT_TAXONOMY[category];
}
