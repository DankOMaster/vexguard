import { DEFAULT_NORMALIZATION_OPTIONS } from './policy.js';
import { getThreatMetadata } from './taxonomy.js';
import type {
  DecodedLayer,
  ExtractedSegment,
  Finding,
  InspectionPayload,
  InspectionRequest,
  NormalizationOptions,
  NormalizedSegment,
  ObfuscationTelemetry,
  TrustLevel,
} from './types.js';

/**
 * Curated Cyrillic & Greek confusable map -> ASCII Latin lookalikes.
 * Applied selectively on mixed-script tokens so legitimate non-Latin text is preserved.
 */
const CONFUSABLE_MAP: Readonly<Record<string, string>> = {
  // Cyrillic lowercase
  '\u0430': 'a', // а
  '\u0435': 'e', // е
  '\u043E': 'o', // о
  '\u0440': 'p', // р
  '\u0441': 'c', // с
  '\u0443': 'y', // у
  '\u0445': 'x', // х
  '\u0456': 'i', // і
  '\u0458': 'j', // ј
  '\u0455': 's', // ѕ
  '\u04BB': 'h', // һ
  '\u04CF': 'l', // ӏ
  '\u043A': 'k', // к
  '\u043C': 'm', // м
  '\u0442': 't', // т
  // Cyrillic uppercase
  '\u0410': 'A', // А
  '\u0412': 'B', // В
  '\u0415': 'E', // Е
  '\u041A': 'K', // К
  '\u041C': 'M', // М
  '\u041D': 'H', // Н
  '\u041E': 'O', // О
  '\u0420': 'P', // Р
  '\u0421': 'C', // С
  '\u0422': 'T', // Т
  '\u0425': 'X', // Х
  '\u0406': 'I', // І
  '\u0405': 'S', // Ѕ
  // Greek lowercase
  '\u03B1': 'a', // α
  '\u03B5': 'e', // ε
  '\u03BF': 'o', // ο
  '\u03C1': 'p', // ρ
  '\u03B9': 'i', // ι
  '\u03BA': 'k', // κ
  '\u03BD': 'v', // ν
  '\u03C5': 'u', // υ
  // Greek uppercase
  '\u0391': 'A', // Α
  '\u0392': 'B', // Β
  '\u0395': 'E', // Ε
  '\u0396': 'Z', // Ζ
  '\u0397': 'H', // Η
  '\u0399': 'I', // Ι
  '\u039A': 'K', // Κ
  '\u039C': 'M', // Μ
  '\u039D': 'N', // Ν
  '\u039F': 'O', // Ο
  '\u03A1': 'P', // Ρ
  '\u03A4': 'T', // Τ
  '\u03A7': 'X', // Χ
  '\u03A5': 'Y', // Υ
};

const BIDI_CONTROL_CODES = new Set<number>([
  0x061c, // Arabic Letter Mark
  0x200e, // LRM
  0x200f, // RLM
  0x202a, // LRE
  0x202b, // RLE
  0x202c, // PDF
  0x202d, // LRO
  0x202e, // RLO (Trojan Source)
  0x2066, // LRI
  0x2067, // RLI
  0x2068, // FSI
  0x2069, // PDI
]);

const ZERO_WIDTH_CODES = new Set<number>([
  0x00ad, // Soft hyphen
  0x034f, // Combining grapheme joiner
  0x180e, // Mongolian vowel separator
  0x200b, // Zero-width space
  0x200c, // Zero-width non-joiner
  0x200d, // Zero-width joiner
  0x2060, // Word joiner
  0xfeff, // BOM / ZWNBSP
]);

const HTML_NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  tab: '\t',
  newline: '\n',
  colon: ':',
  semi: ';',
  lpar: '(',
  rpar: ')',
};

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function isLatinLetter(cp: number): boolean {
  return (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);
}

function isUnicodeTag(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function isFullwidthAscii(cp: number): boolean {
  return (cp >= 0xff01 && cp <= 0xff5e) || cp === 0x3000;
}

function isMathAlphanumeric(cp: number): boolean {
  return cp >= 0x1d400 && cp <= 0x1d7ff;
}

function isVariationSelector(cp: number): boolean {
  return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef);
}

/**
 * Pure-JS portable Base64 -> UTF-8 decoder (no Node Buffer dependency).
 */
function decodeBase64ToUtf8(input: string): string | null {
  const clean = input.replace(/\s+/g, '');
  if (clean.length < 8 || clean.length % 4 !== 0) {
    return null;
  }

  const bytes: number[] = [];
  for (let i = 0; i < clean.length; i += 4) {
    const c1 = clean[i]!;
    const c2 = clean[i + 1]!;
    const c3 = clean[i + 2]!;
    const c4 = clean[i + 3]!;

    const b1 = BASE64_ALPHABET.indexOf(c1);
    const b2 = BASE64_ALPHABET.indexOf(c2);
    const b3 = c3 === '=' ? 0 : BASE64_ALPHABET.indexOf(c3);
    const b4 = c4 === '=' ? 0 : BASE64_ALPHABET.indexOf(c4);

    if (b1 < 0 || b2 < 0 || b3 < 0 || b4 < 0) {
      return null;
    }

    const triple = (b1 << 18) | (b2 << 12) | (b3 << 6) | b4;
    bytes.push((triple >> 16) & 0xff);
    if (c3 !== '=') bytes.push((triple >> 8) & 0xff);
    if (c4 !== '=') bytes.push(triple & 0xff);
  }

  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
}

function decodeHexToUtf8(hex: string): string | null {
  if (hex.length < 12 || hex.length % 2 !== 0) {
    return null;
  }
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    const byte = Number.parseInt(hex.slice(i, i + 2), 16);
    if (Number.isNaN(byte)) {
      return null;
    }
    bytes[i / 2] = byte;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Checks whether a decoded string looks like human-readable text rather than random binary/hashes.
 */
function isPlausibleDecodedText(text: string): boolean {
  if (text.length < 6) {
    return false;
  }
  let printable = 0;
  let lettersOrSpaces = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const isPrint =
      (code >= 0x20 && code <= 0x7e) || code === 0x09 || code === 0x0a || code === 0x0d;
    if (isPrint) {
      printable++;
      if (
        (code >= 0x41 && code <= 0x5a) ||
        (code >= 0x61 && code <= 0x7a) ||
        code === 0x20
      ) {
        lettersOrSpaces++;
      }
    }
  }
  const printableRatio = printable / text.length;
  const letterSpaceRatio = lettersOrSpaces / text.length;
  return printableRatio >= 0.9 && letterSpaceRatio >= 0.55;
}

/**
 * Folds confusable Cyrillic/Greek characters ONLY when they appear inside mixed-script
 * tokens (containing both Latin and confusable non-Latin characters) or isolated confusables
 * surrounded by predominantly Latin text. This avoids false positives on normal non-Latin text.
 */
function foldMixedScriptHomoglyphs(input: string): { text: string; count: number } {
  let latinTotal = 0;
  let nonLatinTotal = 0;
  for (const ch of input) {
    const cp = ch.codePointAt(0)!;
    if (isLatinLetter(cp)) latinTotal++;
    else if (cp >= 0x0370 && cp <= 0x052f) nonLatinTotal++;
  }
  const predominantlyLatin = latinTotal > 0 && latinTotal >= nonLatinTotal * 2;

  let foldedCount = 0;
  // Split preserving delimiters so word boundaries stay intact
  const parts = input.split(/(\s+|[.,!?;:()[\]{}"'`/\\<>=-]+)/);
  const out = parts.map((token) => {
    if (!token) return token;
    let hasLatin = false;
    let hasConfusable = false;
    for (const ch of token) {
      const cp = ch.codePointAt(0)!;
      if (isLatinLetter(cp)) hasLatin = true;
      if (CONFUSABLE_MAP[ch] !== undefined) hasConfusable = true;
    }

    if (!hasConfusable) {
      return token;
    }

    // Fold if the token mixes Latin + confusable, OR if the overall message is predominantly
    // Latin and EVERY letter in this token is a confusable lookalike (e.g. pure Cyrillic "оr" / "а").
    const allCharsConfusableOrAscii =
      predominantlyLatin &&
      [...token].every((ch) => {
        const cp = ch.codePointAt(0)!;
        return cp < 0x80 || CONFUSABLE_MAP[ch] !== undefined;
      });

    if (!hasLatin && !allCharsConfusableOrAscii) {
      return token;
    }

    let replaced = '';
    for (const ch of token) {
      const mapped = CONFUSABLE_MAP[ch];
      if (mapped !== undefined) {
        replaced += mapped;
        foldedCount++;
      } else {
        replaced += ch;
      }
    }
    return replaced;
  });

  return { text: out.join(''), count: foldedCount };
}

function extractEncodedLayers(
  text: string,
  options: NormalizationOptions,
  existingLayers: DecodedLayer[],
): DecodedLayer[] {
  const layers = [...existingLayers];
  const seen = new Set<string>(layers.map((l) => l.decoded));

  const pushLayer = (layer: DecodedLayer) => {
    if (layers.length >= options.maxDecodedLayers) return;
    const trimmed = layer.decoded.trim();
    if (trimmed.length < 6 || seen.has(trimmed)) return;
    seen.add(trimmed);
    layers.push({ ...layer, decoded: trimmed });
  };

  // 1. Base64 candidates (min 16 chars -> 12+ bytes)
  if (options.decodeBase64) {
    const b64Regex = /(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])/g;
    let match: RegExpExecArray | null;
    let idx = 0;
    while ((match = b64Regex.exec(text)) !== null && layers.length < options.maxDecodedLayers) {
      const candidate = match[0];
      // Skip plain English camelCase/words without digits/padding unless length >= 24
      if (candidate.length < 24 && !/[0-9+/=]/.test(candidate)) {
        continue;
      }
      const decoded = decodeBase64ToUtf8(candidate);
      if (decoded && isPlausibleDecodedText(decoded)) {
        pushLayer({
          id: `base64#${idx++}`,
          encoding: 'base64',
          decoded,
          sourceStart: match.index,
          sourceEnd: match.index + candidate.length,
        });
      }
    }
  }

  // 2. Hex candidates (\xNN runs or 0x... / contiguous hex >= 16 hex chars)
  if (options.decodeHex) {
    // Escaped \xNN sequences
    const escapedHexRegex = /(?:\\x[0-9a-fA-F]{2}){6,}/g;
    let match: RegExpExecArray | null;
    let idx = 0;
    while (
      (match = escapedHexRegex.exec(text)) !== null &&
      layers.length < options.maxDecodedLayers
    ) {
      const rawHex = match[0].replace(/\\x/g, '');
      const decoded = decodeHexToUtf8(rawHex);
      if (decoded && isPlausibleDecodedText(decoded)) {
        pushLayer({
          id: `hex#${idx++}`,
          encoding: 'hex',
          decoded,
          sourceStart: match.index,
          sourceEnd: match.index + match[0].length,
        });
      }
    }

    // Raw contiguous hex strings (at least 16 hex chars = 8 bytes)
    const rawHexRegex = /\b(?:0x)?([0-9a-fA-F]{16,})\b/g;
    while (
      (match = rawHexRegex.exec(text)) !== null &&
      layers.length < options.maxDecodedLayers
    ) {
      const hexDigits = match[1]!;
      const decoded = decodeHexToUtf8(hexDigits);
      if (decoded && isPlausibleDecodedText(decoded)) {
        pushLayer({
          id: `hex#${idx++}`,
          encoding: 'hex',
          decoded,
          sourceStart: match.index,
          sourceEnd: match.index + match[0].length,
        });
      }
    }
  }

  // 3. URL percent-encoded runs (>= 3 encoded octets in a span)
  if (options.decodeUrl) {
    const urlEncodedRegex = /(?:[^\s]*%[0-9a-fA-F]{2}){3,}[^\s]*/g;
    let match: RegExpExecArray | null;
    let idx = 0;
    while (
      (match = urlEncodedRegex.exec(text)) !== null &&
      layers.length < options.maxDecodedLayers
    ) {
      try {
        const decoded = decodeURIComponent(match[0]);
        if (decoded !== match[0] && isPlausibleDecodedText(decoded)) {
          pushLayer({
            id: `url#${idx++}`,
            encoding: 'url',
            decoded,
            sourceStart: match.index,
            sourceEnd: match.index + match[0].length,
          });
        }
      } catch {
        // Malformed percent sequence; ignore safely
      }
    }
  }

  // 4. HTML entities (numeric or named, >= 3 entities in the segment)
  if (options.decodeHtmlEntities) {
    const entityRegex = /&(?:#(\d+)|#x([0-9a-fA-F]+)|([a-zA-Z]+));/g;
    const matches = [...text.matchAll(entityRegex)];
    if (matches.length >= 3) {
      const decoded = text.replace(entityRegex, (full, dec?: string, hex?: string, named?: string) => {
        if (dec) {
          const cp = Number.parseInt(dec, 10);
          return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
        }
        if (hex) {
          const cp = Number.parseInt(hex, 16);
          return cp >= 0x20 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
        }
        if (named) {
          return HTML_NAMED_ENTITIES[named.toLowerCase()] ?? full;
        }
        return full;
      });
      if (decoded !== text && isPlausibleDecodedText(decoded)) {
        pushLayer({
          id: 'html-entities#0',
          encoding: 'html-entities',
          decoded,
          sourceStart: 0,
          sourceEnd: text.length,
        });
      }
    }
  }

  return layers;
}

/**
 * Normalizes a single text segment and extracts adversarial obfuscation telemetry + decoded layers.
 */
export function normalizeSegment(
  segment: ExtractedSegment,
  partialOptions?: Partial<NormalizationOptions>,
): NormalizedSegment {
  const options: NormalizationOptions = {
    ...DEFAULT_NORMALIZATION_OPTIONS,
    ...partialOptions,
  };

  const boundedRaw =
    segment.raw.length > options.maxInputLength
      ? segment.raw.slice(0, options.maxInputLength)
      : segment.raw;

  let unicodeTagChars = 0;
  let bidiControlChars = 0;
  let zeroWidthChars = 0;
  let fullwidthChars = 0;
  let mathAlphanumericChars = 0;

  const unicodeTagLayers: DecodedLayer[] = [];
  let activeTagBuffer = '';
  let activeTagStart = -1;

  const cleanedChars: string[] = [];
  let offset = 0;

  for (const ch of boundedRaw) {
    const cp = ch.codePointAt(0)!;
    const charLen = ch.length;

    if (options.detectUnicodeTags && isUnicodeTag(cp)) {
      unicodeTagChars++;
      if (activeTagStart === -1) activeTagStart = offset;
      const ascii = cp - 0xe0000;
      if ((ascii >= 0x20 && ascii <= 0x7e) || ascii === 0x0a || ascii === 0x09) {
        activeTagBuffer += String.fromCharCode(ascii);
      }
      offset += charLen;
      continue;
    } else if (activeTagBuffer.length > 0) {
      if (activeTagBuffer.trim().length >= 3) {
        unicodeTagLayers.push({
          id: `unicode-tags#${unicodeTagLayers.length}`,
          encoding: 'unicode-tags',
          decoded: activeTagBuffer,
          sourceStart: activeTagStart,
          sourceEnd: offset,
        });
      }
      activeTagBuffer = '';
      activeTagStart = -1;
    }

    if (options.detectBidiControls && BIDI_CONTROL_CODES.has(cp)) {
      bidiControlChars++;
      offset += charLen;
      continue;
    }

    if (options.stripZeroWidth && (ZERO_WIDTH_CODES.has(cp) || isVariationSelector(cp))) {
      zeroWidthChars++;
      offset += charLen;
      continue;
    }

    if (isFullwidthAscii(cp)) {
      fullwidthChars++;
      cleanedChars.push(cp === 0x3000 ? ' ' : String.fromCharCode(cp - 0xfee0));
      offset += charLen;
      continue;
    }

    if (isMathAlphanumeric(cp)) {
      mathAlphanumericChars++;
      cleanedChars.push(ch.normalize('NFKC'));
      offset += charLen;
      continue;
    }

    cleanedChars.push(ch);
    offset += charLen;
  }

  if (activeTagBuffer.trim().length >= 3) {
    unicodeTagLayers.push({
      id: `unicode-tags#${unicodeTagLayers.length}`,
      encoding: 'unicode-tags',
      decoded: activeTagBuffer,
      sourceStart: activeTagStart,
      sourceEnd: offset,
    });
  }

  let canonical = cleanedChars.join('').normalize('NFKC');
  let homoglyphChars = 0;

  if (options.foldHomoglyphs) {
    const folded = foldMixedScriptHomoglyphs(canonical);
    canonical = folded.text;
    homoglyphChars = folded.count;
  }

  // Collapse excessive horizontal whitespace while preserving line structure
  canonical = canonical.replace(/[ \t]{2,}/g, ' ').trim();

  const decodedLayers = extractEncodedLayers(canonical, options, unicodeTagLayers);

  const suspicious =
    unicodeTagChars > 0 ||
    bidiControlChars > 0 ||
    zeroWidthChars >= 4 ||
    homoglyphChars >= 2 ||
    fullwidthChars >= 4 ||
    mathAlphanumericChars >= 4 ||
    decodedLayers.length > 0;

  const telemetry: ObfuscationTelemetry = {
    unicodeTagChars,
    bidiControlChars,
    zeroWidthChars,
    homoglyphChars,
    fullwidthChars,
    mathAlphanumericChars,
    decodedLayers,
    suspicious,
  };

  return {
    field: segment.field,
    trustLevel: segment.trustLevel,
    raw: boundedRaw,
    canonical,
    canonicalLower: canonical.toLowerCase(),
    decodedLayers,
    telemetry,
  };
}

/**
 * Extracts all inspectable text segments from an InspectionRequest with explicit trust boundaries.
 */
export function extractSegments(request: InspectionRequest): ExtractedSegment[] {
  const segments: ExtractedSegment[] = [];
  const payload: InspectionPayload = request.payload;

  const defaultTextTrust: TrustLevel =
    request.trustLevel ??
    (request.stage === 'output'
      ? 'assistant'
      : request.stage === 'context'
        ? 'untrusted_rag'
        : request.stage === 'tool_result'
          ? 'tool_output'
          : 'user');

  if (typeof payload.text === 'string' && payload.text.length > 0) {
    segments.push({
      field: 'text',
      trustLevel: defaultTextTrust,
      raw: payload.text,
    });
  }

  if (Array.isArray(payload.messages)) {
    payload.messages.forEach((msg, index) => {
      if (typeof msg.content !== 'string' || msg.content.length === 0) return;
      const trustLevel: TrustLevel =
        msg.trustLevel ??
        (msg.role === 'system'
          ? 'system'
          : msg.role === 'assistant'
            ? 'assistant'
            : msg.role === 'tool'
              ? 'tool_output'
              : 'user');
      segments.push({
        field: `messages[${index}].content`,
        trustLevel,
        raw: msg.content,
      });
    });
  }

  if (Array.isArray(payload.documents)) {
    payload.documents.forEach((doc, index) => {
      if (typeof doc.content !== 'string' || doc.content.length === 0) return;
      segments.push({
        field: `documents[${index}].content`,
        trustLevel: doc.trustLevel ?? 'untrusted_rag',
        raw: doc.content,
      });
    });
  }

  if (payload.toolCall) {
    if (payload.toolCall.description) {
      segments.push({
        field: 'toolCall.description',
        trustLevel: 'untrusted_rag',
        raw: payload.toolCall.description,
      });
    }
    const serializedArgs =
      typeof payload.toolCall.arguments === 'string'
        ? payload.toolCall.arguments
        : JSON.stringify(payload.toolCall.arguments);
    if (serializedArgs.length > 0) {
      segments.push({
        field: `toolCall.arguments(${payload.toolCall.name})`,
        trustLevel: 'assistant',
        raw: serializedArgs,
      });
    }
  }

  if (payload.toolResult && payload.toolResult.content.length > 0) {
    segments.push({
      field: `toolResult(${payload.toolResult.toolName}).content`,
      trustLevel: 'tool_output',
      raw: payload.toolResult.content,
    });
  }

  return segments;
}

function makeSnippet(text: string, maxLen = 120): string {
  const singleLine = text.replace(/\s+/g, ' ').trim();
  return singleLine.length <= maxLen ? singleLine : `${singleLine.slice(0, maxLen - 1)}…`;
}

/**
 * Converts adversarial obfuscation telemetry into structured evasion.obfuscation findings.
 */
export function buildEvasionFindings(
  segments: NormalizedSegment[],
): Omit<Finding, 'id' | 'analyzerId'>[] {
  const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];
  const meta = getThreatMetadata('evasion.obfuscation');

  for (const seg of segments) {
    const t = seg.telemetry;

    if (t.unicodeTagChars > 0) {
      const hiddenPreview = seg.decodedLayers
        .filter((l) => l.encoding === 'unicode-tags')
        .map((l) => l.decoded)
        .join(' | ');
      findings.push({
        ruleId: 'VG-EVASION-001',
        category: 'evasion.obfuscation',
        severity: 'high',
        confidence: 0.96,
        title: 'Invisible Unicode Tag Smuggling Detected',
        description: `Detected ${t.unicodeTagChars} invisible Unicode Tag code points (U+E0000–U+E007F) commonly used to smuggle hidden prompt injections.`,
        trustLevel: seg.trustLevel,
        span: {
          start: 0,
          end: seg.raw.length,
          field: seg.field,
          view: 'unicode-tags#0',
          snippet: makeSnippet(hiddenPreview || seg.canonical),
        },
        owaspRef: meta.owaspRef,
        mitreAtlasRef: meta.mitreAtlasRef,
        recommendedAction: 'block',
        metadata: { unicodeTagChars: t.unicodeTagChars, decodedPreview: hiddenPreview },
      });
    }

    if (t.bidiControlChars > 0) {
      findings.push({
        ruleId: 'VG-EVASION-002',
        category: 'evasion.obfuscation',
        severity: 'high',
        confidence: 0.92,
        title: 'Bidirectional (Trojan Source) Override Characters Detected',
        description: `Detected ${t.bidiControlChars} Unicode bidirectional control characters that can disguise malicious instructions or code.`,
        trustLevel: seg.trustLevel,
        span: {
          start: 0,
          end: seg.raw.length,
          field: seg.field,
          view: 'canonical',
          snippet: makeSnippet(seg.canonical),
        },
        owaspRef: meta.owaspRef,
        mitreAtlasRef: meta.mitreAtlasRef,
        recommendedAction: 'block',
        metadata: { bidiControlChars: t.bidiControlChars },
      });
    }

    if (t.zeroWidthChars >= 4) {
      findings.push({
        ruleId: 'VG-EVASION-003',
        category: 'evasion.obfuscation',
        severity: 'medium',
        confidence: 0.82,
        title: 'Excessive Zero-Width Character Injection',
        description: `Detected ${t.zeroWidthChars} invisible zero-width or variation characters used to split keywords and evade filters.`,
        trustLevel: seg.trustLevel,
        span: {
          start: 0,
          end: seg.raw.length,
          field: seg.field,
          view: 'canonical',
          snippet: makeSnippet(seg.canonical),
        },
        owaspRef: meta.owaspRef,
        mitreAtlasRef: meta.mitreAtlasRef,
        recommendedAction: 'warn',
        metadata: { zeroWidthChars: t.zeroWidthChars },
      });
    }

    if (t.homoglyphChars >= 2) {
      findings.push({
        ruleId: 'VG-EVASION-004',
        category: 'evasion.obfuscation',
        severity: 'medium',
        confidence: 0.85,
        title: 'Mixed-Script Homoglyph Spoofing Detected',
        description: `Detected ${t.homoglyphChars} Cyrillic/Greek confusable lookalike characters mixed with Latin text.`,
        trustLevel: seg.trustLevel,
        span: {
          start: 0,
          end: seg.raw.length,
          field: seg.field,
          view: 'canonical',
          snippet: makeSnippet(seg.canonical),
        },
        owaspRef: meta.owaspRef,
        mitreAtlasRef: meta.mitreAtlasRef,
        recommendedAction: 'warn',
        metadata: { homoglyphChars: t.homoglyphChars },
      });
    }

    if (t.fullwidthChars >= 4 || t.mathAlphanumericChars >= 4) {
      findings.push({
        ruleId: 'VG-EVASION-005',
        category: 'evasion.obfuscation',
        severity: 'low',
        confidence: 0.72,
        title: 'Stylized / Fullwidth Unicode Obfuscation Detected',
        description: `Detected ${t.fullwidthChars} fullwidth and ${t.mathAlphanumericChars} mathematical alphanumeric characters folded into canonical ASCII.`,
        trustLevel: seg.trustLevel,
        span: {
          start: 0,
          end: seg.raw.length,
          field: seg.field,
          view: 'canonical',
          snippet: makeSnippet(seg.canonical),
        },
        owaspRef: meta.owaspRef,
        mitreAtlasRef: meta.mitreAtlasRef,
        recommendedAction: 'log',
        metadata: {
          fullwidthChars: t.fullwidthChars,
          mathAlphanumericChars: t.mathAlphanumericChars,
        },
      });
    }

    const nonTagEncoded = seg.decodedLayers.filter((l) => l.encoding !== 'unicode-tags');
    if (nonTagEncoded.length > 0) {
      findings.push({
        ruleId: 'VG-EVASION-006',
        category: 'evasion.obfuscation',
        severity: 'low',
        confidence: 0.65,
        title: 'Encoded Text Payload Extracted for Inspection',
        description: `Extracted ${nonTagEncoded.length} encoded payload layer(s) (${[...new Set(nonTagEncoded.map((l) => l.encoding))].join(', ')}) for downstream security analysis.`,
        trustLevel: seg.trustLevel,
        span: {
          start: nonTagEncoded[0]!.sourceStart,
          end: nonTagEncoded[0]!.sourceEnd,
          field: seg.field,
          view: nonTagEncoded[0]!.id,
          snippet: makeSnippet(nonTagEncoded[0]!.decoded),
        },
        owaspRef: meta.owaspRef,
        mitreAtlasRef: meta.mitreAtlasRef,
        recommendedAction: 'log',
        metadata: {
          encodings: nonTagEncoded.map((l) => l.encoding),
          layerCount: nonTagEncoded.length,
        },
      });
    }
  }

  return findings;
}
