export type {
  ApprovalDecision,
  ApprovalHandler,
  ApprovalRequest,
  FirewallPolicy,
  McpAuditReport,
  McpToolDefinition,
  McpToolSchemaProperty,
  PathGuardConfig,
  ShellGuardConfig,
  SqlGuardConfig,
  SsrfGuardConfig,
  ToolAccessPolicy,
  ToolAuthorizationResult,
} from './types.js';

export {
  DEFAULT_FIREWALL_POLICY,
  parseFirewallPolicy,
  resolveFirewallPolicy,
  type PartialFirewallPolicy,
} from './policy-loader.js';

export { extractStringArgs, matchesGlob, type ExtractedArgValue } from './guards/arg-extract.js';
export { auditMcpTools, inspectToolDescriptionText } from './guards/mcp-poisoning.js';
export { inspectShellArgs } from './guards/shell-guard.js';
export { inspectPathArgs, normalizeVirtualPath } from './guards/path-guard.js';
export {
  inspectSsrfArgs,
  isPrivateOrReservedIpv4,
  parseIpv4Octets,
} from './guards/ssrf-guard.js';
export { inspectSqlArgs } from './guards/sql-guard.js';

export {
  AgentFirewall,
  createFirewallAnalyzer,
  type AgentFirewallOptions,
} from './firewall.js';
