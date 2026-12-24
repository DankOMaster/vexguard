import type {
  Action,
  Finding,
  InspectionStage,
  PartialPolicy,
  PolicyPresetName,
  Severity,
} from '@vexguard/core';
import type { DefaultAnalyzersOptions } from '@vexguard/analyzers';
import type { PartialFirewallPolicy } from '@vexguard/firewall';

export type ProviderName = 'openai' | 'anthropic' | 'ollama' | 'custom';

export interface ProviderUpstreamConfig {
  /** Upstream base URL, e.g. "https://api.openai.com" */
  baseUrl: string;
  /** Optional default API key injected if client omits Authorization/x-api-key */
  apiKey?: string;
  /** Extra upstream headers */
  headers?: Record<string, string>;
}

export interface CircuitBreakerConfig {
  enabled: boolean;
  /** Max requests per client/IP per sliding window (default: 120) */
  maxRequestsPerMinute: number;
  /** Max estimated tokens per client per hour (default: 500_000) */
  maxTokensPerHour: number;
  /** Max identical consecutive/recent prompts or tool calls within loopWindowMs before tripping (default: 5) */
  maxIdenticalInWindow: number;
  /** Loop detection window in ms (default: 60_000) */
  loopWindowMs: number;
}

export interface AuditStoreConfig {
  /** SQLite file path, ":memory:" for ephemeral SQLite, or "none" to disable SQLite and use memory buffer */
  sqlitePath?: string;
  /** Max in-memory fallback events */
  maxMemoryEvents?: number;
}

export interface ProxyServerOptions {
  host?: string;
  port?: number;
  policy?: PolicyPresetName | PartialPolicy;
  basePreset?: PolicyPresetName;
  analyzers?: DefaultAnalyzersOptions;
  firewallPolicy?: PartialFirewallPolicy;
  /**
   * Outbound secret/PII handling:
   * - 'tokenize' (default): replaces secrets/PII with `<VG_*>` tokens before forwarding upstream,
   *   and selectively rehydrates allowed categories on responses.
   * - 'inspect-only': inspects & blocks/warns according to policy without mutating body.
   */
  dlpMode?: 'tokenize' | 'inspect-only';
  /** Categories allowed to be rehydrated on responses when dlpMode === 'tokenize' (default: ['dlp.pii']) */
  rehydrateCategories?: Array<'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'>;
  /** Inspect upstream LLM outputs (including streaming SSE chunks) for XSS, exfil, leaks (default: true) */
  inspectOutputs?: boolean;
  /** Inspect LLM-generated tool_calls / tool_use via @vexguard/firewall before returning to client (default: true) */
  firewallToolCalls?: boolean;
  upstreams?: Partial<Record<ProviderName, ProviderUpstreamConfig>>;
  circuitBreaker?: Partial<CircuitBreakerConfig>;
  audit?: AuditStoreConfig;
  /** Custom fetch implementation (handy for testing or Cloudflare/edge adaptation) */
  fetchImpl?: typeof globalThis.fetch;
  /** Enable permissive CORS headers for dashboard & browser playground (default: true) */
  enableCors?: boolean;
}

export interface AuditEventRecord {
  id: number;
  traceId: string;
  timestamp: string;
  provider: string;
  model: string;
  stage: InspectionStage;
  endpoint: string;
  clientId: string;
  allowed: boolean;
  action: Action;
  riskScore: number;
  severity: Severity;
  findingCount: number;
  redactedCount: number;
  durationMs: number;
  findings: Finding[];
  metadata?: Record<string, unknown>;
}

export interface AuditQueryFilter {
  limit?: number;
  offset?: number;
  action?: Action;
  severity?: Severity;
  stage?: InspectionStage;
  provider?: string;
  onlyBlocked?: boolean;
  search?: string;
}

export interface AuditStatsSummary {
  totalRequests: number;
  blockedRequests: number;
  redactedRequests: number;
  warnedRequests: number;
  allowedRequests: number;
  avgRiskScore: number;
  avgLatencyMs: number;
  bySeverity: Record<Severity, number>;
  byAction: Record<Action, number>;
  topRules: Array<{ ruleId: string; title: string; count: number; severity: Severity }>;
  recentTimeline: Array<{ bucket: string; total: number; blocked: number; redacted: number }>;
}
