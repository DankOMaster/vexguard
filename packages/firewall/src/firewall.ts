import {
  getThreatMetadata,
  VexGuardEngine,
  type Analyzer,
  type EngineHooks,
  type Finding,
  type InspectionMetadata,
  type PartialPolicy,
  type PolicyPresetName,
  type ToolCallPayload,
} from '@vexguard/core';
import { extractStringArgs, matchesGlob } from './guards/arg-extract.js';
import { auditMcpTools, inspectToolDescriptionText } from './guards/mcp-poisoning.js';
import { inspectPathArgs } from './guards/path-guard.js';
import { inspectShellArgs } from './guards/shell-guard.js';
import { inspectSqlArgs } from './guards/sql-guard.js';
import { inspectSsrfArgs } from './guards/ssrf-guard.js';
import {
  parseFirewallPolicy,
  resolveFirewallPolicy,
  type PartialFirewallPolicy,
} from './policy-loader.js';
import type {
  ApprovalDecision,
  ApprovalHandler,
  ApprovalRequest,
  FirewallPolicy,
  McpAuditReport,
  McpToolDefinition,
  ToolAuthorizationResult,
} from './types.js';

function evaluateToolAccess(
  toolName: string,
  policy: FirewallPolicy,
): Omit<Finding, 'id' | 'analyzerId'> | null {
  const { deny, requireApproval, allow, defaultMode } = policy.tools;
  const meta = getThreatMetadata('agent.excessive_agency');

  if (deny.some((pat) => matchesGlob(toolName, pat))) {
    return {
      ruleId: 'VG-FW-DENY',
      category: 'agent.excessive_agency',
      severity: 'high',
      confidence: 1.0,
      title: `Tool "${toolName}" Explicitly Denied by Firewall Policy`,
      description: `Tool "${toolName}" matched an explicit deny rule in policy "${policy.id}".`,
      trustLevel: 'assistant',
      owaspRef: meta.owaspRef,
      recommendedAction: 'block',
      metadata: { toolName, policyId: policy.id },
    };
  }

  if (requireApproval.some((pat) => matchesGlob(toolName, pat))) {
    return {
      ruleId: 'VG-FW-APPROVAL',
      category: 'agent.excessive_agency',
      severity: 'medium',
      confidence: 0.9,
      title: `Tool "${toolName}" Requires Human Approval`,
      description: `Tool "${toolName}" matched a requireApproval rule in policy "${policy.id}".`,
      trustLevel: 'assistant',
      owaspRef: meta.owaspRef,
      recommendedAction: 'require_approval',
      metadata: { toolName, policyId: policy.id },
    };
  }

  if (allow.some((pat) => matchesGlob(toolName, pat))) {
    return null;
  }

  if (defaultMode === 'deny') {
    return {
      ruleId: 'VG-FW-DEFAULT-DENY',
      category: 'agent.excessive_agency',
      severity: 'high',
      confidence: 1.0,
      title: `Unlisted Tool "${toolName}" Blocked by Default-Deny Policy`,
      description: `Tool "${toolName}" is not on the allowlist and defaultMode is "deny".`,
      trustLevel: 'assistant',
      owaspRef: meta.owaspRef,
      recommendedAction: 'block',
      metadata: { toolName, policyId: policy.id },
    };
  }

  if (defaultMode === 'require_approval') {
    return {
      ruleId: 'VG-FW-DEFAULT-APPROVAL',
      category: 'agent.excessive_agency',
      severity: 'medium',
      confidence: 0.85,
      title: `Unlisted Tool "${toolName}" Requires Approval`,
      description: `Tool "${toolName}" is not explicitly allowed and defaultMode is "require_approval".`,
      trustLevel: 'assistant',
      owaspRef: meta.owaspRef,
      recommendedAction: 'require_approval',
      metadata: { toolName, policyId: policy.id },
    };
  }

  return null;
}

/**
 * Creates a VexGuardEngine Analyzer that enforces all agent & MCP tool-call firewall guards.
 */
export function createFirewallAnalyzer(policyInput?: PartialFirewallPolicy): Analyzer {
  const policy = resolveFirewallPolicy(policyInput);

  return {
    id: 'firewall.agent-tool-guard',
    name: 'AI Agent & MCP Tool-Call Firewall',
    description:
      'Enforces tool access lists, MCP description poisoning checks, shell/path/SSRF/SQL guards on agent tool calls.',
    stages: ['tool_call'],
    priority: 10,

    inspect(ctx) {
      const toolCall = ctx.request.payload.toolCall;
      if (!toolCall) {
        return { findings: [] };
      }

      const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];

      // 1. Tool allow / deny / approval policy
      const accessFinding = evaluateToolAccess(toolCall.name, policy);
      if (accessFinding) {
        findings.push(accessFinding);
      }

      // 2. MCP tool description poisoning
      if (policy.mcpPoisoning.enabled && toolCall.description) {
        findings.push(
          ...inspectToolDescriptionText(
            toolCall.description,
            `toolCall(${toolCall.name}).description`,
          ),
        );
      }

      // 3. Deep argument guards
      const args = extractStringArgs(toolCall.arguments);
      findings.push(...inspectShellArgs(toolCall.name, args, policy.shell));
      findings.push(...inspectPathArgs(toolCall.name, args, policy.path));
      findings.push(...inspectSsrfArgs(toolCall.name, args, policy.ssrf));
      findings.push(...inspectSqlArgs(toolCall.name, args, policy.sql));

      return { findings };
    },
  };
}

export interface AgentFirewallOptions {
  firewallPolicy?: PartialFirewallPolicy;
  enginePolicy?: PolicyPresetName | PartialPolicy;
  extraAnalyzers?: Analyzer[];
  hooks?: EngineHooks;
  /** Optional human-in-the-loop approval callback invoked when action === 'require_approval' */
  onApprovalRequired?: ApprovalHandler;
  /** Timeout for approval callbacks before failing closed (default: 30000ms) */
  approvalTimeoutMs?: number;
}

/**
 * High-level AI Agent & MCP Firewall runtime with policy-as-code and human-in-the-loop approvals.
 */
export class AgentFirewall {
  private readonly firewallPolicy: FirewallPolicy;
  private readonly engine: VexGuardEngine;
  private readonly onApprovalRequired?: ApprovalHandler;
  private readonly approvalTimeoutMs: number;

  constructor(options: AgentFirewallOptions = {}) {
    this.firewallPolicy = resolveFirewallPolicy(options.firewallPolicy);
    this.onApprovalRequired = options.onApprovalRequired;
    this.approvalTimeoutMs = options.approvalTimeoutMs ?? 30_000;

    // Ensure firewall approval findings (VG-FW-APPROVAL) resolve cleanly to require_approval
    // while critical/block findings still hard-block.
    this.engine = new VexGuardEngine({
      policy: options.enginePolicy ?? {
        categoryRules: {
          'agent.excessive_agency': {
            enabled: true,
            minConfidence: 0.6,
          },
        },
      },
      basePreset: 'balanced',
      analyzers: [
        createFirewallAnalyzer(this.firewallPolicy),
        ...(options.extraAnalyzers ?? []),
      ],
      hooks: options.hooks,
    });
  }

  static fromPolicyText(
    source: string,
    options: Omit<AgentFirewallOptions, 'firewallPolicy'> = {},
  ): AgentFirewall {
    const parsed = parseFirewallPolicy(source);
    return new AgentFirewall({ ...options, firewallPolicy: parsed });
  }

  getPolicy(): FirewallPolicy {
    return this.firewallPolicy;
  }

  getEngine(): VexGuardEngine {
    return this.engine;
  }

  auditMcpTools(tools: readonly McpToolDefinition[]): McpAuditReport {
    return auditMcpTools(tools);
  }

  async authorizeToolCall(
    toolCall: ToolCallPayload,
    metadata?: InspectionMetadata,
  ): Promise<ToolAuthorizationResult> {
    const verdict = await this.engine.inspectToolCall(toolCall, { metadata });

    if (verdict.action !== 'require_approval') {
      return {
        allowed: verdict.allowed,
        action: verdict.action,
        verdict,
      };
    }

    if (!this.onApprovalRequired) {
      return {
        allowed: false,
        action: 'require_approval',
        verdict,
      };
    }

    const req: ApprovalRequest = {
      traceId: verdict.traceId,
      toolCall,
      reason:
        verdict.findings[0]?.title ??
        `Tool "${toolCall.name}" requires explicit approval before execution.`,
      findings: verdict.findings,
      riskScore: verdict.riskScore,
      requestedAt: new Date().toISOString(),
    };

    let decision: ApprovalDecision;
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      decision = await Promise.race([
        Promise.resolve(this.onApprovalRequired(req)),
        new Promise<ApprovalDecision>((resolve) => {
          timer = setTimeout(
            () =>
              resolve({
                approved: false,
                reason: `Approval timed out after ${this.approvalTimeoutMs}ms`,
                decidedAt: new Date().toISOString(),
              }),
            this.approvalTimeoutMs,
          );
        }),
      ]);
    } catch (err) {
      decision = {
        approved: false,
        reason: `Approval handler error: ${err instanceof Error ? err.message : String(err)}`,
        decidedAt: new Date().toISOString(),
      };
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }

    if (decision.approved) {
      return {
        allowed: true,
        action: 'allow',
        verdict,
        approval: decision,
      };
    }

    return {
      allowed: false,
      action: 'require_approval',
      verdict,
      approval: decision,
    };
  }
}
