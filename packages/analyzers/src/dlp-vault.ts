import type { InspectionPayload, Severity, ThreatCategory } from '@vexguard/core';
import { DEFAULT_DLP_RULES, type DlpRuleDefinition } from './dlp-patterns.js';
import { maskSensitiveValue } from './utils.js';

export interface DlpDetection {
  ruleId: string;
  token: string;
  tokenPrefix: string;
  title: string;
  category: Extract<ThreatCategory, 'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'>;
  severity: Severity;
  confidence: number;
  start: number;
  end: number;
  maskedPreview: string;
}

export interface RedactionResult {
  redactedText: string;
  detections: DlpDetection[];
  tokenCount: number;
}

export interface VaultAuditEntry {
  token: string;
  ruleId: string;
  category: Extract<ThreatCategory, 'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'>;
  title: string;
  maskedPreview: string;
  occurrences: number;
}

export interface DlpVaultOptions {
  rules?: readonly DlpRuleDefinition[];
  /** Only redact matching categories (default: all DLP categories) */
  categories?: readonly Extract<ThreatCategory, 'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'>[];
  /** Custom token delimiter format (default: "<VG_" and ">") */
  tokenOpen?: string;
  tokenClose?: string;
}

interface StoredSecret {
  token: string;
  original: string;
  ruleId: string;
  category: Extract<ThreatCategory, 'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'>;
  title: string;
  maskedPreview: string;
  occurrences: number;
}

interface RawMatch {
  rule: DlpRuleDefinition;
  value: string;
  start: number;
  end: number;
}

/**
 * Finds all non-overlapping DLP matches in a string using the supplied rule set.
 * Longer / higher-confidence matches win when spans overlap.
 */
export function scanTextForDlp(
  text: string,
  rules: readonly DlpRuleDefinition[] = DEFAULT_DLP_RULES,
  allowedCategories?: readonly Extract<
    ThreatCategory,
    'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'
  >[],
): RawMatch[] {
  const candidates: RawMatch[] = [];

  for (const rule of rules) {
    if (allowedCategories && !allowedCategories.includes(rule.category)) {
      continue;
    }

    const flags = rule.pattern.flags.includes('g')
      ? rule.pattern.flags
      : `${rule.pattern.flags}g`;
    const re = new RegExp(rule.pattern.source, flags);

    let match: RegExpExecArray | null;
    while ((match = re.exec(text)) !== null) {
      if (match[0].length === 0) {
        re.lastIndex++;
        continue;
      }

      let value = match[0];
      let start = match.index;
      let end = match.index + match[0].length;

      if (rule.captureGroup !== undefined) {
        const captured = match[rule.captureGroup];
        if (!captured) continue;
        const rel = match[0].indexOf(captured);
        if (rel < 0) continue;
        value = captured;
        start = match.index + rel;
        end = start + captured.length;
      }

      if (rule.validate && !rule.validate(value)) {
        continue;
      }

      candidates.push({ rule, value, start, end });
    }
  }

  // Sort by start ascending, then longer span first, then higher confidence first
  candidates.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const lenDiff = b.end - b.start - (a.end - a.start);
    if (lenDiff !== 0) return lenDiff;
    return b.rule.confidence - a.rule.confidence;
  });

  // Greedy non-overlapping selection
  const selected: RawMatch[] = [];
  let cursor = -1;
  for (const cand of candidates) {
    if (cand.start < cursor) continue;
    selected.push(cand);
    cursor = cand.end;
  }

  return selected;
}

/**
 * Reversible DLP & PII Tokenization Vault.
 *
 * Replaces secrets/PII with stable placeholder tokens (e.g. `<VG_OPENAI_KEY_1>`, `<VG_EMAIL_1>`)
 * before traffic leaves for an external LLM, preserves referential consistency for repeated values,
 * and selectively rehydrates allowed tokens on the model's response.
 */
export class DlpVault {
  private readonly rules: readonly DlpRuleDefinition[];
  private readonly categories?: readonly Extract<
    ThreatCategory,
    'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'
  >[];
  private readonly tokenOpen: string;
  private readonly tokenClose: string;

  private readonly valueToToken = new Map<string, string>();
  private readonly tokenStore = new Map<string, StoredSecret>();
  private readonly prefixCounters = new Map<string, number>();

  constructor(options: DlpVaultOptions = {}) {
    this.rules = options.rules ?? DEFAULT_DLP_RULES;
    this.categories = options.categories;
    this.tokenOpen = options.tokenOpen ?? '<VG_';
    this.tokenClose = options.tokenClose ?? '>';
  }

  private getOrCreateToken(match: RawMatch): StoredSecret {
    const cacheKey = `${match.rule.tokenPrefix}::${match.value}`;
    const existingToken = this.valueToToken.get(cacheKey);
    if (existingToken) {
      const entry = this.tokenStore.get(existingToken)!;
      entry.occurrences++;
      return entry;
    }

    const nextCount = (this.prefixCounters.get(match.rule.tokenPrefix) ?? 0) + 1;
    this.prefixCounters.set(match.rule.tokenPrefix, nextCount);

    const token = `${this.tokenOpen}${match.rule.tokenPrefix}_${nextCount}${this.tokenClose}`;
    const entry: StoredSecret = {
      token,
      original: match.value,
      ruleId: match.rule.ruleId,
      category: match.rule.category,
      title: match.rule.title,
      maskedPreview: maskSensitiveValue(match.value),
      occurrences: 1,
    };

    this.valueToToken.set(cacheKey, token);
    this.tokenStore.set(token, entry);
    return entry;
  }

  redact(text: string): RedactionResult {
    const matches = scanTextForDlp(text, this.rules, this.categories);
    if (matches.length === 0) {
      return { redactedText: text, detections: [], tokenCount: 0 };
    }

    let out = '';
    let lastIndex = 0;
    const detections: DlpDetection[] = [];

    for (const match of matches) {
      const entry = this.getOrCreateToken(match);
      out += text.slice(lastIndex, match.start);
      out += entry.token;
      lastIndex = match.end;

      detections.push({
        ruleId: match.rule.ruleId,
        token: entry.token,
        tokenPrefix: match.rule.tokenPrefix,
        title: match.rule.title,
        category: match.rule.category,
        severity: match.rule.severity,
        confidence: match.rule.confidence,
        start: match.start,
        end: match.end,
        maskedPreview: entry.maskedPreview,
      });
    }

    out += text.slice(lastIndex);

    return {
      redactedText: out,
      detections,
      tokenCount: detections.length,
    };
  }

  /**
   * Restores tokenized placeholders back to original values.
   * Pass `allowedCategories` (e.g. `['dlp.pii']`) to rehydrate user PII while keeping secrets redacted.
   */
  rehydrate(
    text: string,
    options?: {
      allowedCategories?: readonly Extract<
        ThreatCategory,
        'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'
      >[];
    },
  ): string {
    if (this.tokenStore.size === 0) return text;

    let result = text;
    for (const entry of this.tokenStore.values()) {
      if (
        options?.allowedCategories &&
        !options.allowedCategories.includes(entry.category)
      ) {
        continue;
      }
      if (result.includes(entry.token)) {
        result = result.split(entry.token).join(entry.original);
      }
    }
    return result;
  }

  /**
   * Immutably redacts all text fields inside an InspectionPayload.
   */
  redactPayload(payload: InspectionPayload): {
    payload: InspectionPayload;
    detections: DlpDetection[];
  } {
    const detections: DlpDetection[] = [];
    const next: InspectionPayload = { ...payload };

    if (typeof payload.text === 'string') {
      const res = this.redact(payload.text);
      next.text = res.redactedText;
      detections.push(...res.detections);
    }

    if (payload.messages) {
      next.messages = payload.messages.map((m) => {
        const res = this.redact(m.content);
        detections.push(...res.detections);
        return { ...m, content: res.redactedText };
      });
    }

    if (payload.documents) {
      next.documents = payload.documents.map((d) => {
        const res = this.redact(d.content);
        detections.push(...res.detections);
        return { ...d, content: res.redactedText };
      });
    }

    if (payload.toolResult) {
      const res = this.redact(payload.toolResult.content);
      detections.push(...res.detections);
      next.toolResult = { ...payload.toolResult, content: res.redactedText };
    }

    return { payload: next, detections };
  }

  /**
   * Safe audit summary that NEVER exposes raw unmasked secret values.
   */
  getAuditSummary(): VaultAuditEntry[] {
    return [...this.tokenStore.values()].map((entry) => ({
      token: entry.token,
      ruleId: entry.ruleId,
      category: entry.category,
      title: entry.title,
      maskedPreview: entry.maskedPreview,
      occurrences: entry.occurrences,
    }));
  }

  size(): number {
    return this.tokenStore.size;
  }

  clear(): void {
    this.valueToToken.clear();
    this.tokenStore.clear();
    this.prefixCounters.clear();
  }
}
