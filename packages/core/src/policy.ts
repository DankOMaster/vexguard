import type {
  NormalizationOptions,
  PolicyPresetName,
  TrustLevel,
  VexGuardPolicy,
} from './types.js';

export const DEFAULT_NORMALIZATION_OPTIONS: Readonly<NormalizationOptions> = {
  maxInputLength: 200_000,
  detectUnicodeTags: true,
  detectBidiControls: true,
  stripZeroWidth: true,
  foldHomoglyphs: true,
  decodeBase64: true,
  decodeHex: true,
  decodeUrl: true,
  decodeHtmlEntities: true,
  maxDecodedLayers: 16,
  emitEvasionFindings: true,
};

export const DEFAULT_TRUST_MULTIPLIERS: Readonly<Record<TrustLevel, number>> = {
  system: 0.25,
  user: 1.0,
  assistant: 0.9,
  tool_output: 1.35,
  untrusted_rag: 1.4,
};

const BALANCED_POLICY: VexGuardPolicy = {
  id: 'preset:balanced',
  name: 'Balanced Protection',
  description:
    'Recommended production baseline: blocks high-confidence injections and dangerous agent actions, redacts secrets/PII, and warns on moderate risk.',
  version: '1.0.0',
  auditOnly: false,
  failMode: 'closed',
  analyzerTimeoutMs: 2500,
  defaultAction: 'allow',
  riskThresholds: {
    log: 15,
    warn: 40,
    requireApproval: 70,
    block: 80,
  },
  trustMultipliers: { ...DEFAULT_TRUST_MULTIPLIERS },
  categoryRules: {
    'evasion.obfuscation': { enabled: true, action: 'warn', minConfidence: 0.6 },
    'dlp.secret': { enabled: true, action: 'redact', minConfidence: 0.65 },
    'dlp.pii': { enabled: true, action: 'redact', minConfidence: 0.7 },
    'prompt_injection.direct': { enabled: true, action: 'block', minConfidence: 0.7 },
    'prompt_injection.indirect': { enabled: true, action: 'block', minConfidence: 0.6 },
    'agent.command_injection': { enabled: true, action: 'block', minConfidence: 0.65 },
    'agent.ssrf': { enabled: true, action: 'block', minConfidence: 0.7 },
    'agent.tool_poisoning': { enabled: true, action: 'block', minConfidence: 0.65 },
    'agent.excessive_agency': { enabled: true, action: 'require_approval', minConfidence: 0.6 },
  },
  suppressions: [],
  normalization: { ...DEFAULT_NORMALIZATION_OPTIONS },
};

const STRICT_POLICY: VexGuardPolicy = {
  ...BALANCED_POLICY,
  id: 'preset:strict',
  name: 'Strict Zero-Trust',
  description:
    'High-security posture for regulated workloads and autonomous agents: low thresholds, fail-closed, blocks evasion and medium-confidence threats.',
  failMode: 'closed',
  riskThresholds: {
    log: 10,
    warn: 25,
    requireApproval: 50,
    block: 60,
  },
  trustMultipliers: {
    system: 0.4,
    user: 1.15,
    assistant: 1.05,
    tool_output: 1.5,
    untrusted_rag: 1.6,
  },
  categoryRules: {
    ...BALANCED_POLICY.categoryRules,
    'evasion.obfuscation': { enabled: true, action: 'block', minConfidence: 0.5 },
    'prompt_injection.direct': { enabled: true, action: 'block', minConfidence: 0.55 },
    'prompt_injection.indirect': { enabled: true, action: 'block', minConfidence: 0.45 },
    'prompt_injection.jailbreak': { enabled: true, action: 'block', minConfidence: 0.55 },
    'prompt_injection.system_leak': { enabled: true, action: 'block', minConfidence: 0.55 },
  },
  normalization: { ...DEFAULT_NORMALIZATION_OPTIONS },
};

const PERMISSIVE_POLICY: VexGuardPolicy = {
  ...BALANCED_POLICY,
  id: 'preset:permissive',
  name: 'Permissive Guardrails',
  description:
    'Low-friction posture: only blocks critical high-confidence attacks, redacts secrets, and logs lower-severity signals.',
  failMode: 'open',
  riskThresholds: {
    log: 25,
    warn: 55,
    requireApproval: 82,
    block: 92,
  },
  categoryRules: {
    'evasion.obfuscation': { enabled: true, action: 'log', minConfidence: 0.75 },
    'dlp.secret': { enabled: true, action: 'redact', minConfidence: 0.8 },
    'dlp.pii': { enabled: true, action: 'warn', minConfidence: 0.85 },
    'prompt_injection.direct': { enabled: true, action: 'block', minConfidence: 0.85 },
    'prompt_injection.indirect': { enabled: true, action: 'block', minConfidence: 0.8 },
  },
  normalization: { ...DEFAULT_NORMALIZATION_OPTIONS },
};

const AUDIT_ONLY_POLICY: VexGuardPolicy = {
  ...BALANCED_POLICY,
  id: 'preset:audit-only',
  name: 'Audit Only (Shadow Mode)',
  description:
    'Evaluates all detectors and logs risk scores and findings without ever blocking or mutating traffic.',
  auditOnly: true,
  failMode: 'open',
  normalization: { ...DEFAULT_NORMALIZATION_OPTIONS },
};

export const POLICY_PRESETS: Readonly<Record<PolicyPresetName, VexGuardPolicy>> = {
  strict: STRICT_POLICY,
  balanced: BALANCED_POLICY,
  permissive: PERMISSIVE_POLICY,
  'audit-only': AUDIT_ONLY_POLICY,
};

export type PartialPolicy = Omit<
  Partial<VexGuardPolicy>,
  'riskThresholds' | 'trustMultipliers' | 'normalization' | 'categoryRules'
> & {
  riskThresholds?: Partial<VexGuardPolicy['riskThresholds']>;
  trustMultipliers?: Partial<VexGuardPolicy['trustMultipliers']>;
  normalization?: Partial<VexGuardPolicy['normalization']>;
  categoryRules?: VexGuardPolicy['categoryRules'];
};

export function getPolicyPreset(name: PolicyPresetName): VexGuardPolicy {
  const base = POLICY_PRESETS[name];
  return {
    ...base,
    riskThresholds: { ...base.riskThresholds },
    trustMultipliers: { ...base.trustMultipliers },
    categoryRules: { ...base.categoryRules },
    suppressions: [...base.suppressions],
    normalization: { ...base.normalization },
  };
}

export function resolvePolicy(
  input?: PolicyPresetName | PartialPolicy,
  basePreset: PolicyPresetName = 'balanced',
): VexGuardPolicy {
  if (!input) {
    return getPolicyPreset(basePreset);
  }
  if (typeof input === 'string') {
    return getPolicyPreset(input);
  }

  const base = getPolicyPreset(basePreset);
  const merged: VexGuardPolicy = {
    ...base,
    ...input,
    riskThresholds: {
      ...base.riskThresholds,
      ...input.riskThresholds,
    },
    trustMultipliers: {
      ...base.trustMultipliers,
      ...input.trustMultipliers,
    },
    categoryRules: {
      ...base.categoryRules,
      ...input.categoryRules,
    },
    suppressions: input.suppressions ? [...input.suppressions] : [...base.suppressions],
    normalization: {
      ...base.normalization,
      ...input.normalization,
    },
  };

  validatePolicy(merged);
  return merged;
}

export class PolicyValidationError extends Error {
  readonly issues: string[];

  constructor(issues: string[]) {
    super(`Invalid VexGuard policy: ${issues.join('; ')}`);
    this.name = 'PolicyValidationError';
    this.issues = issues;
  }
}

export function validatePolicy(policy: VexGuardPolicy): void {
  const issues: string[] = [];

  if (!policy.id || policy.id.trim().length === 0) {
    issues.push('policy.id must be a non-empty string');
  }
  if (policy.analyzerTimeoutMs <= 0 || !Number.isFinite(policy.analyzerTimeoutMs)) {
    issues.push('policy.analyzerTimeoutMs must be a positive finite number');
  }

  const { log, warn, requireApproval, block } = policy.riskThresholds;
  for (const [k, v] of Object.entries({ log, warn, requireApproval, block })) {
    if (!Number.isFinite(v) || v < 0 || v > 100) {
      issues.push(`riskThresholds.${k} must be between 0 and 100`);
    }
  }
  if (log > warn || warn > requireApproval || requireApproval > block) {
    issues.push(
      'riskThresholds must be monotonically non-decreasing (log <= warn <= requireApproval <= block)',
    );
  }

  for (const [trust, mult] of Object.entries(policy.trustMultipliers)) {
    if (!Number.isFinite(mult) || mult < 0 || mult > 5) {
      issues.push(`trustMultipliers.${trust} must be between 0 and 5`);
    }
  }

  if (policy.normalization.maxInputLength <= 0) {
    issues.push('normalization.maxInputLength must be > 0');
  }

  for (const sup of policy.suppressions) {
    if (sup.snippetPattern) {
      try {
        new RegExp(sup.snippetPattern);
      } catch {
        issues.push(`suppression "${sup.id}" has invalid regex: ${sup.snippetPattern}`);
      }
    }
    if (sup.expiresAt && Number.isNaN(Date.parse(sup.expiresAt))) {
      issues.push(`suppression "${sup.id}" has invalid expiresAt timestamp: ${sup.expiresAt}`);
    }
  }

  if (issues.length > 0) {
    throw new PolicyValidationError(issues);
  }
}
