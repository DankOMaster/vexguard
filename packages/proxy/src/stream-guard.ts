import type { DlpVault } from '@vexguard/analyzers';
import type { ProviderName } from './types.js';

/**
 * Token-boundary-aware streaming DLP rehydrator.
 *
 * When LLMs stream text chunk-by-chunk, a placeholder token like `<VG_EMAIL_1>` can be split
 * across multiple SSE chunks (e.g. `"Hello <VG_EM"` + `"AIL_1>!"`). This class safely buffers
 * any trailing `<VG_...` prefix until `>` arrives (or flushes cleanly on EOF), ensuring zero
 * broken tokens while adding zero latency to regular text.
 */
export class StreamingTokenRehydrator {
  private pending = '';
  private readonly vault: DlpVault;
  private readonly allowedCategories: readonly ('dlp.secret' | 'dlp.pii' | 'dlp.proprietary')[];

  constructor(
    vault: DlpVault,
    allowedCategories: readonly ('dlp.secret' | 'dlp.pii' | 'dlp.proprietary')[],
  ) {
    this.vault = vault;
    this.allowedCategories = allowedCategories;
  }

  push(chunk: string): string {
    if (this.vault.size() === 0 || !chunk) {
      return chunk;
    }

    const combined = this.pending + chunk;
    this.pending = '';

    // Check if the tail could be an incomplete `<VG_...` token (max expected token length 48)
    const lastOpen = combined.lastIndexOf('<');
    if (lastOpen >= 0 && combined.indexOf('>', lastOpen) === -1) {
      const tail = combined.slice(lastOpen);
      const couldBeVgToken =
        '<VG_'.startsWith(tail) || (tail.startsWith('<VG_') && tail.length < 48);
      if (couldBeVgToken) {
        this.pending = tail;
        const safePrefix = combined.slice(0, lastOpen);
        return this.vault.rehydrate(safePrefix, {
          allowedCategories: this.allowedCategories,
        });
      }
    }

    return this.vault.rehydrate(combined, {
      allowedCategories: this.allowedCategories,
    });
  }

  flush(): string {
    if (!this.pending) return '';
    const tail = this.pending;
    this.pending = '';
    return this.vault.rehydrate(tail, {
      allowedCategories: this.allowedCategories,
    });
  }
}

export interface ParsedSseDelta {
  textDelta?: string;
  rewriteEvent?: (newText: string) => string;
}

/**
 * Extracts text deltas from OpenAI or Anthropic SSE `data: {...}` lines
 * and provides a safe JSON rewriter for streaming DLP rehydration.
 */
export function parseSseDataLine(
  provider: ProviderName,
  dataPayload: string,
): ParsedSseDelta | null {
  const trimmed = dataPayload.trim();
  if (!trimmed || trimmed === '[DONE]') return null;

  let json: Record<string, unknown>;
  try {
    json = JSON.parse(trimmed) as Record<string, unknown>;
  } catch {
    return null;
  }

  // OpenAI Chat Completions streaming chunk
  if (Array.isArray(json['choices'])) {
    const first = json['choices'][0] as Record<string, unknown> | undefined;
    const delta = first?.['delta'] as Record<string, unknown> | undefined;
    if (delta && typeof delta['content'] === 'string') {
      return {
        textDelta: delta['content'],
        rewriteEvent(newText: string) {
          const clone = structuredClone(json);
          ((clone['choices'] as Record<string, unknown>[])[0]!['delta'] as Record<
            string,
            unknown
          >)['content'] = newText;
          return JSON.stringify(clone);
        },
      };
    }
  }

  // Anthropic SSE content_block_delta
  if (provider === 'anthropic' && json['type'] === 'content_block_delta') {
    const delta = json['delta'] as Record<string, unknown> | undefined;
    if (delta && delta['type'] === 'text_delta' && typeof delta['text'] === 'string') {
      return {
        textDelta: delta['text'],
        rewriteEvent(newText: string) {
          const clone = structuredClone(json);
          (clone['delta'] as Record<string, unknown>)['text'] = newText;
          return JSON.stringify(clone);
        },
      };
    }
  }

  return null;
}
