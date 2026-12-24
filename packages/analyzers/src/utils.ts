import type { NormalizedSegment } from '@vexguard/core';

export interface InspectableView {
  view: string;
  text: string;
  isDecodedLayer: boolean;
}

/**
 * Returns every normalized and decoded view of a segment so analyzers
 * automatically inspect through obfuscation (Unicode tags, Base64, Hex, URL, HTML).
 */
export function getInspectableViews(segment: NormalizedSegment): InspectableView[] {
  const views: InspectableView[] = [
    { view: 'canonical', text: segment.canonical, isDecodedLayer: false },
  ];
  for (const layer of segment.decodedLayers) {
    views.push({
      view: layer.id,
      text: layer.decoded,
      isDecodedLayer: true,
    });
  }
  return views;
}

/**
 * Computes Shannon entropy in bits per character.
 * Useful for distinguishing high-entropy secrets from plain words or placeholders.
 */
export function shannonEntropy(input: string): number {
  if (input.length === 0) return 0;
  const counts = new Map<string, number>();
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

/**
 * Validates payment card numbers using the Luhn mod-10 checksum algorithm.
 */
export function isValidLuhn(input: string): boolean {
  const digits = input.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  // Reject all-identical digits (e.g. 0000000000000000)
  if (/^(\d)\1+$/.test(digits)) return false;

  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Validates US Social Security Number structural rules (excludes invalid SSA prefixes).
 */
export function isValidUsSsn(input: string): boolean {
  const match = /^(\d{3})-(\d{2})-(\d{4})$/.exec(input.trim());
  if (!match) return false;
  const area = Number.parseInt(match[1]!, 10);
  const group = Number.parseInt(match[2]!, 10);
  const serial = Number.parseInt(match[3]!, 10);
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  // Common example/advertising SSNs
  if (input === '123-45-6789' || input === '111-11-1111') return false;
  return true;
}

/**
 * Validates an International Bank Account Number (IBAN) using ISO 7064 mod-97-10.
 */
export function isValidIban(input: string): boolean {
  const clean = input.replace(/\s+/g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i++) {
    const code = rearranged.charCodeAt(i);
    const expanded = code >= 65 && code <= 90 ? String(code - 55) : rearranged[i]!;
    for (let j = 0; j < expanded.length; j++) {
      remainder = (remainder * 10 + (expanded.charCodeAt(j) - 48)) % 97;
    }
  }
  return remainder === 1;
}

const PLACEHOLDER_TOKENS = [
  'example',
  'your_api_key',
  'your-api-key',
  'your_key',
  'your_secret',
  'your_token',
  'changeme',
  'replace_me',
  'placeholder',
  'dummy',
  'fake_key',
  'test_key',
  'insert_here',
  'xxxxxxxx',
  '00000000',
];

/**
 * Returns true if a candidate secret looks like documentation/example placeholder text.
 */
export function isPlaceholderSecret(candidate: string): boolean {
  const lower = candidate.toLowerCase();
  if (PLACEHOLDER_TOKENS.some((tok) => lower.includes(tok))) {
    return true;
  }
  // Repeated single character runs (e.g. aaaaaaaaaaaa)
  if (/(.)\1{7,}/.test(candidate)) {
    return true;
  }
  return false;
}

/**
 * Masks sensitive values before placing them into audit findings or logs
 * so VexGuard never leaks raw credentials in telemetry.
 */
export function maskSensitiveValue(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length <= 6) {
    return '****';
  }
  if (trimmed.length <= 12) {
    return `${trimmed.slice(0, 2)}****${trimmed.slice(-2)}`;
  }
  return `${trimmed.slice(0, 4)}****...${trimmed.slice(-4)}`;
}

/**
 * Creates a bounded, single-line audit snippet around a regex match.
 */
export function extractSnippet(text: string, start: number, end: number, context = 28): string {
  const from = Math.max(0, start - context);
  const to = Math.min(text.length, end + context);
  const slice = text.slice(from, to).replace(/\s+/g, ' ').trim();
  const prefix = from > 0 ? '…' : '';
  const suffix = to < text.length ? '…' : '';
  return `${prefix}${slice}${suffix}`;
}
