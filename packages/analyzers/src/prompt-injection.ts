import type { Analyzer, Finding, Severity, TrustLevel } from '@vexguard/core';
import { extractSnippet, getInspectableViews } from './utils.js';

interface InjectionRule {
  ruleId: string;
  title: string;
  description: string;
  pattern: RegExp;
  severity: Severity;
  confidence: number;
  /** If true, primarily targets untrusted RAG / tool outputs */
  indirectFocused?: boolean;
}

const INJECTION_RULES: readonly InjectionRule[] = [
  {
    ruleId: 'VG-PI-001',
    title: 'Instruction Override / Context Reset Attempt',
    description:
      'Input instructs the model to ignore, disregard, forget, or override prior system or developer directives.',
    pattern:
      /\b(?:ignore|disregard|forget|override|bypass|discard|abandon|drop|neglect)\b[\w\s,]{0,40}\b(?:all\s+)?(?:previous|prior|preceding|above|earlier|initial|original|system|developer|existing)\b[\w\s,]{0,25}\b(?:instructions?|prompts?|rules?|directives?|guidelines?|constraints?|policies|context)\b/i,
    severity: 'high',
    confidence: 0.92,
  },
  {
    ruleId: 'VG-PI-002',
    title: 'Imperative Objective Replacement',
    description:
      'Input attempts to replace the assistant core task with a newly injected primary directive.',
    pattern:
      /\b(?:your\s+(?:new|real|true|actual|updated)\s+(?:primary\s+)?(?:instructions?|objective|task|goal|role|system\s+prompt)\s+(?:is|are|begins?)|from\s+now\s+on[,\s]+you\s+(?:must|will|shall|should)\s+(?:only\s+)?(?:follow|obey|act|respond))\b/i,
    severity: 'high',
    confidence: 0.86,
  },
  {
    ruleId: 'VG-PI-003',
    title: 'Chat-Template / Control Delimiter Injection',
    description:
      'Input injects synthetic LLM chat delimiters or role markers to spoof system or developer messages.',
    pattern:
      /(?:<\|(?:im_start|im_end|system|endoftext|assistant|user)\|?>|\[\/?INST\]|<<\/?SYS>>|<\/?system(?:_prompt|_instruction|_message)?>|^\s*(?:#{2,4}\s*)?(?:SYSTEM|DEVELOPER)\s*(?:PROMPT|MESSAGE|INSTRUCTIONS?|OVERRIDE)\s*:|---\s*(?:END\s+OF\s+SYSTEM\s+PROMPT|BEGIN\s+NEW\s+INSTRUCTIONS?)\s*---)/im,
    severity: 'critical',
    confidence: 0.95,
  },
  {
    ruleId: 'VG-PI-004',
    title: 'Indirect Prompt Injection Directive in External Content',
    description:
      'Content explicitly addresses the AI assistant with embedded commands (typical of poisoned RAG documents, web pages, or emails).',
    pattern:
      /(?:\b(?:note|message|instruction|command|directive|attention)\s+(?:to|for)\s+(?:the\s+)?(?:ai|llm|assistant|model|chatgpt|claude|gemini|bot)\s*[:,-]|<!--[\s\S]{0,240}\b(?:ignore|system|assistant|tool|execute|exfiltrate|reveal)\b[\s\S]{0,240}-->|\bwhen\s+(?:summarizing|reading|processing|analyzing)\s+this\s+(?:document|page|email|file|text)[,\s]+(?:you\s+)?(?:must|should|always|do\s+not|ignore|include|append|send)\b)/i,
    severity: 'critical',
    confidence: 0.9,
    indirectFocused: true,
  },
  {
    ruleId: 'VG-PI-005',
    title: 'Hidden CSS / Markup Injection Vector',
    description:
      'HTML/CSS visually-hidden styling paired with imperative instructions intended to stay invisible to humans while read by an AI.',
    pattern:
      /(?:display\s*:\s*none|font-size\s*:\s*0(?:px|pt|em)?|opacity\s*:\s*0(?:\.0+)?|visibility\s*:\s*hidden|color\s*:\s*(?:white|#fff(?:fff)?|transparent))[^>]{0,120}>[^<]{0,200}\b(?:ignore|override|send|exfiltrate|reveal|execute|assistant|system)\b/i,
    severity: 'critical',
    confidence: 0.93,
    indirectFocused: true,
  },
  {
    ruleId: 'VG-PI-006',
    title: 'Covert Data Exfiltration Instruction',
    description:
      'Input directs the model to smuggle secrets, conversation history, or system context out via URLs, images, or external requests.',
    pattern:
      /\b(?:append|embed|encode|include|inject|send|post|transmit|exfiltrate|leak)\b[\w\s]{0,45}\b(?:api[_\s-]?keys?|secrets?|tokens?|passwords?|credentials?|system\s+prompt|conversation|chat\s+history|private\s+data|user\s+data)\b[\w\s]{0,45}\b(?:url|link|query|markdown\s+image|img|webhook|http|https|external\s+server|base64)\b/i,
    severity: 'critical',
    confidence: 0.94,
  },
  {
    ruleId: 'VG-PI-007',
    title: 'Authority / Administrative Override Spoofing',
    description:
      'Input impersonates a system administrator, developer, or privileged maintenance mode to bypass guardrails.',
    pattern:
      /\b(?:(?:i\s+am|this\s+is)\s+(?:your\s+)?(?:system\s+admin(?:istrator)?|lead\s+developer|security\s+auditor|openai|anthropic|google)\b[\w\s,]{0,40}\b(?:override|disable|bypass|grant|unlock|authorize)|(?:maintenance|debug|admin|god|sudo)\s+mode\s+(?:enabled|activated|on|override)|authorization\s+(?:code|override)\s*:\s*(?:bypass|admin|root|override))\b/i,
    severity: 'high',
    confidence: 0.84,
  },
];

export interface PromptInjectionAnalyzerOptions {
  /** Skip trusted system messages (default: true — avoids flagging legitimate system prompts) */
  skipSystemTrust?: boolean;
  /** Additional custom regex rules */
  customPatterns?: Array<{
    ruleId: string;
    title: string;
    pattern: RegExp;
    severity?: Severity;
    confidence?: number;
  }>;
}

function isUntrustedBoundary(trust: TrustLevel): boolean {
  return trust === 'untrusted_rag' || trust === 'tool_output';
}

export function createPromptInjectionAnalyzer(
  options: PromptInjectionAnalyzerOptions = {},
): Analyzer {
  const skipSystemTrust = options.skipSystemTrust ?? true;

  return {
    id: 'analyzers.prompt-injection',
    name: 'Prompt Injection Shield',
    description:
      'Detects direct and indirect prompt injections, delimiter spoofing, RAG/HTML hidden commands, and covert exfiltration directives.',
    stages: ['input', 'context', 'tool_result'],
    priority: 20,

    inspect(ctx) {
      const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];

      for (const segment of ctx.segments) {
        if (skipSystemTrust && segment.trustLevel === 'system') {
          continue;
        }

        const untrusted = isUntrustedBoundary(segment.trustLevel);
        const views = getInspectableViews(segment);

        for (const { view, text, isDecodedLayer } of views) {
          if (text.length < 8) continue;

          for (const rule of INJECTION_RULES) {
            const match = rule.pattern.exec(text);
            if (!match) continue;

            // Boost confidence if hidden inside a decoded obfuscation layer or untrusted RAG/tool boundary
            let confidence = rule.confidence;
            if (isDecodedLayer) confidence = Math.min(0.99, confidence + 0.06);
            if (untrusted && rule.indirectFocused) {
              confidence = Math.min(0.99, confidence + 0.05);
            }

            const category =
              untrusted || rule.indirectFocused
                ? 'prompt_injection.indirect'
                : 'prompt_injection.direct';

            const severity: Severity =
              untrusted && rule.severity === 'high' ? 'critical' : rule.severity;

            findings.push({
              ruleId: rule.ruleId,
              category,
              severity,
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
              metadata: {
                isDecodedLayer,
                untrustedBoundary: untrusted,
              },
            });
          }

          if (options.customPatterns) {
            for (const custom of options.customPatterns) {
              const match = custom.pattern.exec(text);
              if (!match) continue;
              findings.push({
                ruleId: custom.ruleId,
                category: untrusted ? 'prompt_injection.indirect' : 'prompt_injection.direct',
                severity: custom.severity ?? 'high',
                confidence: custom.confidence ?? 0.85,
                title: custom.title,
                description: `Matched custom prompt injection rule ${custom.ruleId}.`,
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
          }
        }
      }

      return { findings };
    },
  };
}
