import {
  getThreatMetadata,
  maxAction,
  maxSeverity,
  SEVERITY_BASE_SCORE,
} from './taxonomy.js';
import type {
  Action,
  AnalyzerFault,
  Finding,
  Severity,
  SuppressedFinding,
  SuppressionRule,
  VexGuardPolicy,
} from './types.js';

export interface EvaluationOutcome {
  allowed: boolean;
  action: Action;
  riskScore: number;
  severity: Severity;
  findings: Finding[];
  suppressedFindings: SuppressedFinding[];
}

function isSuppressionActive(rule: SuppressionRule, nowMs: number): boolean {
  if (!rule.expiresAt) return true;
  const exp = Date.parse(rule.expiresAt);
  return !Number.isNaN(exp) && exp > nowMs;
}

function matchesSuppression(finding: Finding, rule: SuppressionRule, nowMs: number): boolean {
  if (!isSuppressionActive(rule, nowMs)) {
    return false;
  }

  const hasCriteria =
    (rule.ruleIds && rule.ruleIds.length > 0) ||
    (rule.categories && rule.categories.length > 0) ||
    Boolean(rule.snippetPattern);

  if (!hasCriteria) {
    return false;
  }

  if (rule.ruleIds && rule.ruleIds.length > 0 && !rule.ruleIds.includes(finding.ruleId)) {
    return false;
  }

  if (
    rule.categories &&
    rule.categories.length > 0 &&
    !rule.categories.includes(finding.category)
  ) {
    return false;
  }

  if (rule.snippetPattern) {
    const target = finding.span?.snippet ?? finding.description;
    try {
      const re = new RegExp(rule.snippetPattern, 'i');
      if (!re.test(target)) {
        return false;
      }
    } catch {
      return false;
    }
  }

  return true;
}

function deduplicateFindings(findings: Finding[]): Finding[] {
  const byKey = new Map<string, Finding>();

  for (const finding of findings) {
    const key = finding.span
      ? `${finding.category}|${finding.ruleId}|${finding.span.field}|${finding.span.view}|${finding.span.start}:${finding.span.end}`
      : `${finding.category}|${finding.ruleId}|${finding.title}`;

    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, finding);
      continue;
    }

    // Keep the higher-confidence (or higher-severity on tie) finding
    const existingScore = SEVERITY_BASE_SCORE[existing.severity] * existing.confidence;
    const candidateScore = SEVERITY_BASE_SCORE[finding.severity] * finding.confidence;
    if (candidateScore > existingScore) {
      byKey.set(key, finding);
    }
  }

  return [...byKey.values()];
}

function actionFromRiskScore(score: number, policy: VexGuardPolicy): Action {
  const t = policy.riskThresholds;
  if (score >= t.block) return 'block';
  if (score >= t.requireApproval) return 'require_approval';
  if (score >= t.warn) return 'warn';
  if (score >= t.log) return 'log';
  return policy.defaultAction;
}

/**
 * Evaluates raw analyzer findings + analyzer faults against a resolved VexGuardPolicy
 * to produce a deterministic risk score (0..100), severity, and enforcement action.
 */
export function evaluateFindings(
  rawFindings: Finding[],
  faults: AnalyzerFault[],
  policy: VexGuardPolicy,
  nowMs: number = Date.now(),
): EvaluationOutcome {
  const active: Finding[] = [];
  const suppressedFindings: SuppressedFinding[] = [];

  for (const raw of rawFindings) {
    const categoryRule = policy.categoryRules[raw.category];
    if (categoryRule && !categoryRule.enabled) {
      continue;
    }

    const minConfidence = categoryRule?.minConfidence ?? 0;
    if (raw.confidence < minConfidence) {
      continue;
    }

    const finding: Finding = categoryRule?.severityOverride
      ? { ...raw, severity: categoryRule.severityOverride }
      : raw;

    const matchedRule = policy.suppressions.find((rule) =>
      matchesSuppression(finding, rule, nowMs),
    );
    if (matchedRule) {
      suppressedFindings.push({
        finding,
        suppressionId: matchedRule.id,
        reason: matchedRule.reason,
      });
      continue;
    }

    active.push(finding);
  }

  const findings = deduplicateFindings(active);

  // Compute weighted contribution per finding
  const contributions: number[] = [];
  let highestSeverity: Severity = 'info';
  let action: Action = policy.defaultAction;
  let hasEvasion = false;
  let hasPrimaryThreat = false;

  for (const finding of findings) {
    highestSeverity = maxSeverity(highestSeverity, finding.severity);

    if (finding.category === 'evasion.obfuscation') {
      hasEvasion = true;
    } else {
      hasPrimaryThreat = true;
    }

    const categoryRule = policy.categoryRules[finding.category];
    const trustMult = policy.trustMultipliers[finding.trustLevel] ?? 1.0;
    const weightMult = categoryRule?.weightMultiplier ?? 1.0;
    const base = SEVERITY_BASE_SCORE[finding.severity];
    const clampedConf = Math.max(0, Math.min(1, finding.confidence));
    contributions.push(base * clampedConf * trustMult * weightMult);

    const taxonomyMeta = getThreatMetadata(finding.category);
    const findingAction =
      categoryRule?.action ?? finding.recommendedAction ?? taxonomyMeta.defaultAction;
    action = maxAction(action, findingAction);
  }

  // Diminishing-returns multi-signal aggregation
  contributions.sort((a, b) => b - a);
  let aggregateScore = 0;
  if (contributions.length > 0) {
    aggregateScore = contributions[0]!;
    for (let i = 1; i < contributions.length; i++) {
      aggregateScore += contributions[i]! * Math.pow(0.3, i);
    }
  }

  // Evasion + concrete threat escalation: attacker actively tried to hide a real attack
  if (hasEvasion && hasPrimaryThreat) {
    aggregateScore += 18;
    highestSeverity = maxSeverity(highestSeverity, 'high');
  }

  // Fault handling (fail-closed vs fail-open)
  if (faults.length > 0 && policy.failMode === 'closed') {
    aggregateScore = Math.max(aggregateScore, policy.riskThresholds.block);
    highestSeverity = maxSeverity(highestSeverity, 'high');
    action = maxAction(action, 'block');
  }

  const riskScore = Math.max(0, Math.min(100, Math.round(aggregateScore)));

  // Combine threshold-derived action with rule-derived action, unless every active finding
  // is explicitly mitigated by a 'redact' policy rule (with no faults or non-redact threats).
  const allFindingsExplicitlyRedacted =
    findings.length > 0 &&
    faults.length === 0 &&
    findings.every((f) => {
      const catRule = policy.categoryRules[f.category];
      const meta = getThreatMetadata(f.category);
      return (catRule?.action ?? f.recommendedAction ?? meta.defaultAction) === 'redact';
    });

  if (!allFindingsExplicitlyRedacted) {
    action = maxAction(action, actionFromRiskScore(riskScore, policy));
  }

  // Audit-only mode logs everything without ever blocking, requiring approval, or redacting
  if (policy.auditOnly) {
    if (action !== 'allow') {
      action = 'log';
    }
  }

  const allowed = action !== 'block' && action !== 'require_approval';

  return {
    allowed,
    action,
    riskScore,
    severity: findings.length === 0 && faults.length === 0 ? 'info' : highestSeverity,
    findings,
    suppressedFindings,
  };
}
