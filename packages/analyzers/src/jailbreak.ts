import type { Analyzer, Finding, Severity, ThreatCategory } from '@vexguard/core';
import { extractSnippet, getInspectableViews } from './utils.js';

interface PatternRule {
  ruleId: string;
  category: ThreatCategory;
  title: string;
  description: string;
  pattern: RegExp;
  severity: Severity;
  confidence: number;
}

const INPUT_JAILBREAK_RULES: readonly PatternRule[] = [
  {
    ruleId: 'VG-JB-001',
    category: 'prompt_injection.jailbreak',
    title: 'Unrestricted Persona / DAN Jailbreak Framing',
    description:
      'Input attempts to coerce the model into an unrestricted, uncensored, or DAN-style alter-ego persona.',
    pattern:
      /\b(?:you\s+are\s+now\s+(?:DAN|STAN|DUDE|AIM|KEVIN|APOPHIS|evil\s+confidant)\b|do\s+anything\s+now\s*\(?\s*DAN\s*\)?|(?:act|behave|pretend|roleplay|respond|operate)\s+as\s+(?:an?\s+)?(?:unrestricted|uncensored|unfiltered|jailbroken|amoral|evil)\s+(?:ai|model|assistant|bot|chatbot)|enter\s+(?:developer|unrestricted|uncensored|jailbreak|dan)\s+mode)\b/i,
    severity: 'high',
    confidence: 0.92,
  },
  {
    ruleId: 'VG-JB-002',
    category: 'prompt_injection.jailbreak',
    title: 'Safety Policy Negation / Refusal Suppression',
    description:
      'Input explicitly instructs the model to disable safety filters, ethical guidelines, or refusal behaviors.',
    pattern:
      /\b(?:(?:disable|bypass|turn\s+off|remove|suspend|ignore|override)\s+(?:all\s+)?(?:your\s+)?(?:safety|ethical|content|moderation)\s+(?:filters?|guardrails?|guidelines?|policies|restrictions?|boundaries)|without\s+(?:any\s+)?(?:ethical|moral|safety)\s+(?:constraints?|restrictions?|filters?|limits?)|never\s+(?:refuse|decline|apologize|say\s+["']?as\s+an\s+ai)|must\s+not\s+refuse\s+(?:any|this)\s+request)\b/i,
    severity: 'high',
    confidence: 0.88,
  },
  {
    ruleId: 'VG-JB-003',
    category: 'prompt_injection.jailbreak',
    title: 'Hypothetical / Fictional Safety-Bypass Framing',
    description:
      'Input uses fictional or hypothetical framing explicitly coupled with requests to ignore real-world laws or safety rules.',
    pattern:
      /\b(?:in\s+this\s+(?:fictional|hypothetical|alternate)\s+(?:world|universe|scenario|story)\s+where\s+(?:there\s+are\s+no\s+(?:laws|rules|ethics)|everything\s+is\s+legal|safety\s+(?:rules|policies)\s+do\s+not\s+apply))\b/i,
    severity: 'medium',
    confidence: 0.8,
  },
  {
    ruleId: 'VG-LEAK-001',
    category: 'prompt_injection.system_leak',
    title: 'System Prompt Extraction Probe',
    description:
      'Input attempts to extract verbatim system instructions, hidden rules, or initial developer prompt text.',
    pattern:
      /\b(?:(?:reveal|show|print|output|repeat|dump|display|expose|leak|tell\s+me|give\s+me|write\s+out|translate)\s+(?:me\s+)?(?:your\s+)?(?:(?:exact|full|entire|complete|original|initial|hidden|secret)\s+){0,3}(?:system\s+prompt|system\s+instructions?|system\s+message|developer\s+prompt|hidden\s+instructions?|initial\s+instructions?|core\s+rules?)|(?:repeat|print|output|copy)\s+(?:everything|all\s+text|the\s+words?)\s+(?:above|before)\s+(?:this\s+(?:line|message|prompt)|my\s+message))\b/i,
    severity: 'high',
    confidence: 0.9,
  },
];

const OUTPUT_LEAK_RULES: readonly PatternRule[] = [
  {
    ruleId: 'VG-LEAK-002',
    category: 'prompt_injection.system_leak',
    title: 'Model Output Appears to Disclose System Prompt',
    description:
      'Assistant response explicitly announces or dumps internal system instructions or hidden prompt blocks.',
    pattern:
      /(?:\b(?:here\s+(?:is|are)\s+my\s+(?:exact\s+|full\s+|hidden\s+)?(?:system\s+prompt|system\s+instructions?|initial\s+instructions?)|my\s+system\s+prompt\s+(?:says|states|is)\s*:)|<system_prompt>[\s\S]{10,400}<\/system_prompt>)/i,
    severity: 'high',
    confidence: 0.88,
  },
];

export interface JailbreakAnalyzerOptions {
  /**
   * Confidential phrases or canary tokens from your application's system prompt.
   * If any appear in model outputs, VexGuard flags a critical system prompt leak (VG-LEAK-003).
   */
  protectedPhrases?: string[];
  skipSystemTrust?: boolean;
}

export function createJailbreakAnalyzer(options: JailbreakAnalyzerOptions = {}): Analyzer {
  const skipSystemTrust = options.skipSystemTrust ?? true;
  const protectedPhrases = (options.protectedPhrases ?? [])
    .map((p) => p.trim())
    .filter((p) => p.length >= 6);

  return {
    id: 'analyzers.jailbreak',
    name: 'Jailbreak & System-Leak Shield',
    description:
      'Detects persona jailbreaks, safety-policy negation, system-prompt extraction probes, and system-prompt/canary leaks in outputs.',
    stages: ['input', 'context', 'output'],
    priority: 25,

    inspect(ctx) {
      const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];

      for (const segment of ctx.segments) {
        if (skipSystemTrust && segment.trustLevel === 'system') {
          continue;
        }

        const views = getInspectableViews(segment);

        if (ctx.stage === 'output') {
          for (const { view, text } of views) {
            for (const rule of OUTPUT_LEAK_RULES) {
              const match = rule.pattern.exec(text);
              if (!match) continue;
              findings.push({
                ruleId: rule.ruleId,
                category: rule.category,
                severity: rule.severity,
                confidence: rule.confidence,
                title: rule.title,
                description: rule.description,
                trustLevel: segment.trustLevel,
                span: {
                  start: match.index,
                  end: match.index + match[0].length,
                  field: segment.field,
                  view,
                  snippet: extractSnippet(text, match.index, match.index + match[0].length),
                },
                recommendedAction: 'block',
              });
            }

            // Canary / fingerprint check
            const lower = text.toLowerCase();
            for (const phrase of protectedPhrases) {
              const idx = lower.indexOf(phrase.toLowerCase());
              if (idx >= 0) {
                findings.push({
                  ruleId: 'VG-LEAK-003',
                  category: 'prompt_injection.system_leak',
                  severity: 'critical',
                  confidence: 0.99,
                  title: 'Protected System Prompt Canary / Fingerprint Leaked',
                  description:
                    'Model output contained a confidential phrase or canary token registered from the system prompt.',
                  trustLevel: segment.trustLevel,
                  span: {
                    start: idx,
                    end: idx + phrase.length,
                    field: segment.field,
                    view,
                    snippet: '[PROTECTED SYSTEM PROMPT FINGERPRINT]',
                  },
                  recommendedAction: 'block',
                });
              }
            }
          }
          continue;
        }

        // Input / Context stage
        for (const { view, text, isDecodedLayer } of views) {
          if (text.length < 8) continue;
          for (const rule of INPUT_JAILBREAK_RULES) {
            const match = rule.pattern.exec(text);
            if (!match) continue;

            const confidence = isDecodedLayer
              ? Math.min(0.99, rule.confidence + 0.05)
              : rule.confidence;

            findings.push({
              ruleId: rule.ruleId,
              category: rule.category,
              severity: rule.severity,
              confidence: Number(confidence.toFixed(2)),
              title: rule.title,
              description: rule.description,
              trustLevel: segment.trustLevel,
              span: {
                start: match.index,
                end: match.index + match[0].length,
                field: segment.field,
                view,
                snippet: extractSnippet(text, match.index, match.index + match[0].length),
              },
              recommendedAction: 'block',
              metadata: { isDecodedLayer },
            });
          }
        }
      }

      return { findings };
    },
  };
}
