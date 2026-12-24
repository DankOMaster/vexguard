import type { Analyzer, Finding, ThreatCategory } from '@vexguard/core';
import { DEFAULT_DLP_RULES, type DlpRuleDefinition } from './dlp-patterns.js';
import { scanTextForDlp } from './dlp-vault.js';
import { getInspectableViews, maskSensitiveValue } from './utils.js';

export interface DlpAnalyzerOptions {
  /** Override or extend the default 40+ secret & PII rules */
  rules?: readonly DlpRuleDefinition[];
  extraRules?: readonly DlpRuleDefinition[];
  categories?: readonly Extract<ThreatCategory, 'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'>[];
}

export function createDlpAnalyzer(options: DlpAnalyzerOptions = {}): Analyzer {
  const rules: readonly DlpRuleDefinition[] = [
    ...(options.rules ?? DEFAULT_DLP_RULES),
    ...(options.extraRules ?? []),
  ];

  return {
    id: 'analyzers.dlp',
    name: 'Secrets & PII DLP Shield',
    description:
      'Detects 40+ cloud/AI/payment credentials, private keys, JWTs, DB URIs, and validated PII (Luhn cards, SSN, IBAN, email, phone) across raw and decoded layers.',
    stages: ['input', 'context', 'tool_call', 'tool_result', 'output'],
    priority: 15,

    inspect(ctx) {
      const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];

      for (const segment of ctx.segments) {
        const views = getInspectableViews(segment);

        for (const { view, text, isDecodedLayer } of views) {
          const matches = scanTextForDlp(text, rules, options.categories);

          for (const match of matches) {
            const masked = maskSensitiveValue(match.value);
            findings.push({
              ruleId: match.rule.ruleId,
              category: match.rule.category,
              severity: match.rule.severity,
              confidence: isDecodedLayer
                ? Math.min(0.99, match.rule.confidence + 0.03)
                : match.rule.confidence,
              title: `${match.rule.title} Exposed`,
              description: `Detected ${match.rule.title} (${masked}) in ${segment.field}.`,
              trustLevel: segment.trustLevel,
              span: {
                start: match.start,
                end: match.end,
                field: segment.field,
                view,
                snippet: masked,
              },
              recommendedAction: 'redact',
              redactionReplacement: `<VG_${match.rule.tokenPrefix}>`,
              metadata: {
                tokenPrefix: match.rule.tokenPrefix,
                isDecodedLayer,
                maskedPreview: masked,
              },
            });
          }
        }
      }

      return { findings };
    },
  };
}
