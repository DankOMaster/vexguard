export {
  ENGINE_VERSION,
  type Action,
  type Analyzer,
  type AnalyzerContext,
  type AnalyzerFault,
  type AnalyzerResult,
  type CategoryPolicyRule,
  type ChatMessage,
  type ContextDocument,
  type DecodedLayer,
  type EngineHooks,
  type ExtractedSegment,
  type Finding,
  type InspectionMetadata,
  type InspectionPayload,
  type InspectionRequest,
  type InspectionStage,
  type InspectionVerdict,
  type NormalizationOptions,
  type NormalizedSegment,
  type ObfuscationTelemetry,
  type PolicyPresetName,
  type RiskThresholds,
  type Severity,
  type SuppressedFinding,
  type SuppressionRule,
  type TextSpan,
  type ThreatCategory,
  type ToolCallPayload,
  type TrustLevel,
  type VexGuardPolicy,
} from './types.js';

export {
  ACTION_PRECEDENCE,
  compareSeverity,
  getThreatMetadata,
  maxAction,
  maxSeverity,
  SEVERITY_BASE_SCORE,
  SEVERITY_RANK,
  THREAT_TAXONOMY,
  type ThreatMetadata,
} from './taxonomy.js';

export {
  DEFAULT_NORMALIZATION_OPTIONS,
  DEFAULT_TRUST_MULTIPLIERS,
  getPolicyPreset,
  POLICY_PRESETS,
  PolicyValidationError,
  resolvePolicy,
  validatePolicy,
  type PartialPolicy,
} from './policy.js';

export {
  buildEvasionFindings,
  extractSegments,
  normalizeSegment,
} from './normalizer.js';

export { evaluateFindings, type EvaluationOutcome } from './scoring.js';

export { VexGuardEngine, type VexGuardEngineOptions } from './pipeline.js';
