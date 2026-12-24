/**
 * Canonical types for the VexGuard AI Security Runtime.
 * Zero runtime dependencies — portable across Node.js, Edge/Workers, Deno, Bun, and browsers.
 */

export const ENGINE_VERSION = '0.1.0';

export type ThreatCategory =
  | 'prompt_injection.direct'
  | 'prompt_injection.indirect'
  | 'prompt_injection.jailbreak'
  | 'prompt_injection.system_leak'
  | 'dlp.secret'
  | 'dlp.pii'
  | 'dlp.proprietary'
  | 'agent.tool_poisoning'
  | 'agent.command_injection'
  | 'agent.path_traversal'
  | 'agent.ssrf'
  | 'agent.data_exfiltration'
  | 'agent.excessive_agency'
  | 'output.xss'
  | 'output.markdown_exfil'
  | 'output.insecure_code'
  | 'output.hallucinated_package'
  | 'evasion.obfuscation';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

/**
 * Enforcement actions ordered from least to most restrictive:
 * allow < log < warn < redact < require_approval < block
 */
export type Action =
  | 'allow'
  | 'log'
  | 'warn'
  | 'redact'
  | 'require_approval'
  | 'block';

export type InspectionStage =
  | 'input'
  | 'context'
  | 'tool_call'
  | 'tool_result'
  | 'output';

/**
 * Provenance / trust level of a text segment or message.
 * Lower-trust boundaries (untrusted_rag, tool_output) receive stricter scrutiny.
 */
export type TrustLevel =
  | 'system'
  | 'user'
  | 'assistant'
  | 'tool_output'
  | 'untrusted_rag';

export interface TextSpan {
  /** Inclusive start offset in the inspected view (or -1 if non-positional) */
  start: number;
  /** Exclusive end offset in the inspected view (or -1 if non-positional) */
  end: number;
  /** Logical field name, e.g. "messages[1].content" or "toolCall.arguments.cmd" */
  field: string;
  /** Which view matched: "raw", "canonical", or a decoded layer id */
  view: string;
  /** Redacted or truncated snippet for audit display */
  snippet: string;
}

export interface Finding {
  /** Unique deterministic or random finding ID */
  id: string;
  /** Stable rule identifier, e.g. "VG-EVASION-001" */
  ruleId: string;
  /** Analyzer that emitted this finding */
  analyzerId: string;
  category: ThreatCategory;
  severity: Severity;
  /** Confidence score in [0, 1] */
  confidence: number;
  title: string;
  description: string;
  trustLevel: TrustLevel;
  span?: TextSpan;
  owaspRef?: string;
  mitreAtlasRef?: string;
  recommendedAction?: Action;
  /** Optional replacement string when action is 'redact' */
  redactionReplacement?: string;
  metadata?: Record<string, unknown>;
}

export interface ChatMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string;
  name?: string;
  trustLevel?: TrustLevel;
}

export interface ToolCallPayload {
  id?: string;
  name: string;
  description?: string;
  arguments: Record<string, unknown> | string;
}

export interface ContextDocument {
  id?: string;
  source?: string;
  content: string;
  trustLevel?: TrustLevel;
}

export interface InspectionPayload {
  /** Simple single-text input or output */
  text?: string;
  /** Multi-turn chat messages */
  messages?: ChatMessage[];
  /** RAG documents / external context chunks */
  documents?: ContextDocument[];
  /** Proposed AI agent / MCP tool invocation */
  toolCall?: ToolCallPayload;
  /** Raw tool output returned back to the model */
  toolResult?: {
    toolName: string;
    content: string;
  };
}

export interface InspectionMetadata {
  traceId?: string;
  sessionId?: string;
  userId?: string;
  model?: string;
  provider?: string;
  sourceIp?: string;
  tags?: string[];
  extra?: Record<string, unknown>;
}

export interface InspectionRequest {
  stage: InspectionStage;
  payload: InspectionPayload;
  /** Override default trust level for plain `payload.text` */
  trustLevel?: TrustLevel;
  metadata?: InspectionMetadata;
}

export interface ExtractedSegment {
  /** Logical path such as "text", "messages[2].content", "documents[0].content" */
  field: string;
  trustLevel: TrustLevel;
  raw: string;
}

export interface DecodedLayer {
  /** Unique label, e.g. "base64#0", "hex#0", "url#0", "html#0", "unicode-tags#0" */
  id: string;
  encoding:
    | 'unicode-tags'
    | 'base64'
    | 'hex'
    | 'url'
    | 'html-entities'
    | 'leetspeak';
  decoded: string;
  sourceStart: number;
  sourceEnd: number;
}

export interface ObfuscationTelemetry {
  unicodeTagChars: number;
  bidiControlChars: number;
  zeroWidthChars: number;
  homoglyphChars: number;
  fullwidthChars: number;
  mathAlphanumericChars: number;
  decodedLayers: DecodedLayer[];
  /** True if any active adversarial obfuscation signal was detected */
  suspicious: boolean;
}

export interface NormalizedSegment {
  field: string;
  trustLevel: TrustLevel;
  raw: string;
  /**
   * Canonical text with invisible chars removed, homoglyphs/fullwidth/math-alphanum folded,
   * whitespace collapsed, and NFKC normalized.
   */
  canonical: string;
  /** Canonical lowercased text for fast case-insensitive matching */
  canonicalLower: string;
  /** Additional views extracted from hidden/encoded layers */
  decodedLayers: DecodedLayer[];
  telemetry: ObfuscationTelemetry;
}

export interface AnalyzerFault {
  analyzerId: string;
  reason: 'timeout' | 'error';
  message: string;
}

export interface AnalyzerContext {
  traceId: string;
  stage: InspectionStage;
  request: InspectionRequest;
  segments: NormalizedSegment[];
  policy: VexGuardPolicy;
  signal?: AbortSignal;
}

export interface AnalyzerResult {
  findings: Omit<Finding, 'id' | 'analyzerId'>[];
  /** Optional metadata to attach to the verdict */
  metadata?: Record<string, unknown>;
}

export interface Analyzer {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  /** Stages where this analyzer should execute */
  readonly stages: readonly InspectionStage[];
  /** Execution priority (lower runs earlier; default 100) */
  readonly priority?: number;
  inspect(ctx: AnalyzerContext): AnalyzerResult | Promise<AnalyzerResult>;
}

export interface NormalizationOptions {
  /** Maximum characters to normalize per segment (guards against DoS) */
  maxInputLength: number;
  detectUnicodeTags: boolean;
  detectBidiControls: boolean;
  stripZeroWidth: boolean;
  foldHomoglyphs: boolean;
  decodeBase64: boolean;
  decodeHex: boolean;
  decodeUrl: boolean;
  decodeHtmlEntities: boolean;
  /** Max decoded payload segments to keep per input segment */
  maxDecodedLayers: number;
  /** Emit evasion.obfuscation findings automatically when suspicious obfuscation is found */
  emitEvasionFindings: boolean;
}

export interface CategoryPolicyRule {
  enabled: boolean;
  action?: Action;
  /** Minimum finding confidence [0..1] required to take effect */
  minConfidence?: number;
  severityOverride?: Severity;
  /** Multiplier applied to this category's risk contribution */
  weightMultiplier?: number;
}

export interface SuppressionRule {
  id: string;
  reason: string;
  ruleIds?: string[];
  categories?: ThreatCategory[];
  /** Optional substring or RegExp source matched against finding snippet */
  snippetPattern?: string;
  /** Optional ISO-8601 expiration timestamp */
  expiresAt?: string;
}

export interface RiskThresholds {
  log: number;
  warn: number;
  requireApproval: number;
  block: number;
}

export type PolicyPresetName = 'strict' | 'balanced' | 'permissive' | 'audit-only';

export interface VexGuardPolicy {
  id: string;
  name: string;
  description: string;
  version: string;
  /** When true, never blocks or mutates — downgrades enforcement actions to 'log' */
  auditOnly: boolean;
  /** Behavior when an analyzer errors or times out */
  failMode: 'closed' | 'open';
  analyzerTimeoutMs: number;
  defaultAction: Action;
  riskThresholds: RiskThresholds;
  trustMultipliers: Record<TrustLevel, number>;
  categoryRules: Partial<Record<ThreatCategory, CategoryPolicyRule>>;
  suppressions: SuppressionRule[];
  normalization: NormalizationOptions;
}

export interface SuppressedFinding {
  finding: Finding;
  suppressionId: string;
  reason: string;
}

export interface InspectionVerdict {
  traceId: string;
  timestamp: string;
  engineVersion: string;
  policyId: string;
  stage: InspectionStage;
  /** False when action is 'block' or 'require_approval' */
  allowed: boolean;
  action: Action;
  /** Aggregate risk score in [0, 100] */
  riskScore: number;
  severity: Severity;
  findings: Finding[];
  suppressedFindings: SuppressedFinding[];
  faults: AnalyzerFault[];
  segments: NormalizedSegment[];
  /** Analyzers that executed in this inspection */
  executedAnalyzers: string[];
  durationMs: number;
  metadata?: Record<string, unknown>;
}

export interface EngineHooks {
  onBeforeInspect?: (request: InspectionRequest, traceId: string) => void | Promise<void>;
  onAfterInspect?: (verdict: InspectionVerdict) => void | Promise<void>;
  onFinding?: (finding: Finding, traceId: string) => void | Promise<void>;
  onFault?: (fault: AnalyzerFault, traceId: string) => void | Promise<void>;
}
