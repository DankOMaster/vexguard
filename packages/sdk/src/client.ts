import type {
  ChatMessage,
  EngineHooks,
  InspectionMetadata,
  InspectionVerdict,
  PartialPolicy,
  PolicyPresetName,
  ToolCallPayload,
  TrustLevel,
  VexGuardEngine,
} from '@vexguard/core';
import {
  createShieldEngine,
  DlpVault,
  type DefaultAnalyzersOptions,
  type DlpVaultOptions,
  type RedactionResult,
} from '@vexguard/analyzers';
import {
  AgentFirewall,
  auditMcpTools,
  type ApprovalHandler,
  type McpAuditReport,
  type McpToolDefinition,
  type PartialFirewallPolicy,
  type ToolAuthorizationResult,
} from '@vexguard/firewall';
import { VexGuardBlockedError } from './errors.js';

export interface VexGuardOptions {
  policy?: PolicyPresetName | PartialPolicy;
  basePreset?: PolicyPresetName;
  analyzers?: DefaultAnalyzersOptions;
  firewallPolicy?: PartialFirewallPolicy;
  onApprovalRequired?: ApprovalHandler;
  hooks?: EngineHooks;
  /** When true, guard* helpers throw VexGuardBlockedError on blocked verdicts (default: false) */
  throwOnBlock?: boolean;
}

/**
 * Unified, zero-dependency VexGuard SDK client for Node.js, Edge/Cloudflare Workers,
 * Deno, Bun, and browsers.
 */
export class VexGuard {
  readonly engine: VexGuardEngine;
  readonly firewall: AgentFirewall;
  private readonly throwOnBlock: boolean;

  constructor(options: VexGuardOptions = {}) {
    this.engine = createShieldEngine({
      policy: options.policy ?? 'balanced',
      basePreset: options.basePreset,
      analyzers: options.analyzers,
      hooks: options.hooks,
    });
    this.firewall = new AgentFirewall({
      firewallPolicy: options.firewallPolicy,
      onApprovalRequired: options.onApprovalRequired,
      hooks: options.hooks,
    });
    this.throwOnBlock = options.throwOnBlock ?? false;
  }

  async guardPrompt(
    text: string,
    options?: { trustLevel?: TrustLevel; metadata?: InspectionMetadata; throwOnBlock?: boolean },
  ): Promise<InspectionVerdict> {
    const verdict = await this.engine.inspectText(text, options);
    if (!verdict.allowed && (options?.throwOnBlock ?? this.throwOnBlock)) {
      throw new VexGuardBlockedError(verdict);
    }
    return verdict;
  }

  async guardMessages(
    messages: ChatMessage[],
    options?: { metadata?: InspectionMetadata; throwOnBlock?: boolean },
  ): Promise<InspectionVerdict> {
    const verdict = await this.engine.inspectMessages(messages, options);
    if (!verdict.allowed && (options?.throwOnBlock ?? this.throwOnBlock)) {
      throw new VexGuardBlockedError(verdict);
    }
    return verdict;
  }

  async guardOutput(
    text: string,
    options?: { metadata?: InspectionMetadata; throwOnBlock?: boolean },
  ): Promise<InspectionVerdict> {
    const verdict = await this.engine.inspectOutput(text, options);
    if (!verdict.allowed && (options?.throwOnBlock ?? this.throwOnBlock)) {
      throw new VexGuardBlockedError(verdict);
    }
    return verdict;
  }

  async guardToolCall(
    toolCall: ToolCallPayload,
    options?: { metadata?: InspectionMetadata; throwOnBlock?: boolean },
  ): Promise<ToolAuthorizationResult> {
    const auth = await this.firewall.authorizeToolCall(toolCall, options?.metadata);
    if (!auth.allowed && (options?.throwOnBlock ?? this.throwOnBlock)) {
      throw new VexGuardBlockedError(auth.verdict, { toolName: toolCall.name });
    }
    return auth;
  }

  guardMcpTools(tools: readonly McpToolDefinition[]): McpAuditReport {
    return auditMcpTools(tools);
  }

  createVault(options?: DlpVaultOptions): DlpVault {
    return new DlpVault(options);
  }

  redact(text: string, options?: DlpVaultOptions): { result: RedactionResult; vault: DlpVault } {
    const vault = new DlpVault(options);
    return { result: vault.redact(text), vault };
  }
}
