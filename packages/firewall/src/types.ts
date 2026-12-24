import type { Action, Finding, InspectionVerdict, ToolCallPayload } from '@vexguard/core';

export interface McpToolSchemaProperty {
  type?: string;
  description?: string;
  default?: unknown;
  enum?: unknown[];
  [key: string]: unknown;
}

export interface McpToolDefinition {
  name: string;
  description?: string;
  serverName?: string;
  inputSchema?: {
    type?: string;
    properties?: Record<string, McpToolSchemaProperty>;
    required?: string[];
    [key: string]: unknown;
  };
}

export interface McpAuditReport {
  totalTools: number;
  flaggedTools: number;
  safe: boolean;
  findings: Finding[];
  toolResults: Array<{
    toolName: string;
    serverName?: string;
    safe: boolean;
    findings: Finding[];
  }>;
}

export interface ShellGuardConfig {
  enabled: boolean;
  /** Block shell chaining operators (;, &&, ||, `...`, $(...)) inside command arguments */
  blockCommandChaining?: boolean;
  /** Additional regex patterns to block */
  customDenyPatterns?: string[];
}

export interface PathGuardConfig {
  enabled: boolean;
  /** Allowed workspace root directories; any path resolving outside is blocked */
  allowedRoots?: string[];
  /** Block access to sensitive credential/system files (.env, .ssh, /etc/shadow, etc.) */
  blockSensitiveFiles: boolean;
  /** Additional denied path glob/substring patterns */
  deniedPaths?: string[];
}

export interface SsrfGuardConfig {
  enabled: boolean;
  /** Block localhost, loopback, RFC1918 private IPs, IPv6 ULA/link-local, and cloud IMDS */
  blockPrivateNetworks: boolean;
  /** Block non-HTTP(S) schemes (file://, gopher://, dict://, ftp://) */
  blockDangerousSchemes: boolean;
  /** Optional explicit domain allowlist (if non-empty, all other hosts are denied) */
  allowedDomains?: string[];
  /** Explicit domain denylist */
  deniedDomains?: string[];
}

export interface SqlGuardConfig {
  enabled: boolean;
  /** When true, rejects all write/DDL statements (INSERT, UPDATE, DELETE, CREATE, DROP, ALTER) */
  readOnlyMode?: boolean;
  /** Block destructive DDL/DML and stacked queries (default: true) */
  blockDestructive: boolean;
}

export interface ToolAccessPolicy {
  /** Default action for tools not matched by allow/deny/requireApproval lists */
  defaultMode: 'allow' | 'deny' | 'require_approval';
  /** Glob patterns of explicitly denied tool names (highest precedence) */
  deny: string[];
  /** Glob patterns of tools requiring human-in-the-loop approval */
  requireApproval: string[];
  /** Glob patterns of explicitly allowed tool names */
  allow: string[];
}

export interface FirewallPolicy {
  id: string;
  name: string;
  tools: ToolAccessPolicy;
  mcpPoisoning: {
    enabled: boolean;
  };
  shell: ShellGuardConfig;
  path: PathGuardConfig;
  ssrf: SsrfGuardConfig;
  sql: SqlGuardConfig;
}

export interface ApprovalRequest {
  traceId: string;
  toolCall: ToolCallPayload;
  reason: string;
  findings: Finding[];
  riskScore: number;
  requestedAt: string;
}

export interface ApprovalDecision {
  approved: boolean;
  approver?: string;
  reason?: string;
  decidedAt: string;
}

export type ApprovalHandler = (
  request: ApprovalRequest,
) => ApprovalDecision | Promise<ApprovalDecision>;

export interface ToolAuthorizationResult {
  allowed: boolean;
  action: Action;
  verdict: InspectionVerdict;
  approval?: ApprovalDecision;
}
