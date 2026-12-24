import type { ChatMessage } from '@vexguard/core';
import { DlpVault } from '@vexguard/analyzers';
import { VexGuard, type VexGuardOptions } from './client.js';
import { VexGuardBlockedError } from './errors.js';

export interface ProtectedFetchOptions extends VexGuardOptions {
  /** Underlying fetch implementation (defaults to globalThis.fetch) */
  fetch?: typeof globalThis.fetch;
  /** Tokenize secrets/PII in outbound JSON bodies and restore allowed categories on response (default: true) */
  tokenizeDlp?: boolean;
  /** Categories restored on responses when tokenizeDlp is true (default: ['dlp.pii']) */
  rehydrateCategories?: Array<'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'>;
  /** Inspect non-streaming JSON responses for unsafe outputs (default: true) */
  inspectOutputs?: boolean;
}

function extractMessagesFromBody(body: Record<string, unknown>): ChatMessage[] {
  const out: ChatMessage[] = [];
  if (typeof body['system'] === 'string') {
    out.push({ role: 'system', content: body['system'], trustLevel: 'system' });
  }
  if (Array.isArray(body['messages'])) {
    for (const m of body['messages']) {
      if (!m || typeof m !== 'object') continue;
      const msg = m as Record<string, unknown>;
      const role =
        msg['role'] === 'system' || msg['role'] === 'assistant' || msg['role'] === 'tool'
          ? msg['role']
          : 'user';
      if (typeof msg['content'] === 'string' && msg['content'].length > 0) {
        out.push({ role, content: msg['content'] });
      }
    }
  }
  if (typeof body['prompt'] === 'string' && body['prompt'].length > 0) {
    out.push({ role: 'user', content: body['prompt'], trustLevel: 'user' });
  }
  return out;
}

function walkStrings(node: unknown, transform: (s: string) => string): unknown {
  if (typeof node === 'string') return transform(node);
  if (Array.isArray(node)) return node.map((item) => walkStrings(item, transform));
  if (node && typeof node === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      out[k] = walkStrings(v, transform);
    }
    return out;
  }
  return node;
}

/**
 * Wraps `fetch` to automatically shield OpenAI, Anthropic, or Ollama SDK calls with
 * prompt-injection blocking, reversible DLP tokenization, and output safety checks.
 */
export function createProtectedFetch(
  options: ProtectedFetchOptions = {},
): typeof globalThis.fetch {
  const guard = new VexGuard(options);
  const baseFetch = options.fetch ?? globalThis.fetch;
  const tokenizeDlp = options.tokenizeDlp ?? true;
  const rehydrateCategories = options.rehydrateCategories ?? ['dlp.pii'];
  const inspectOutputs = options.inspectOutputs ?? true;

  return async (input, init) => {
    const method = (init?.method ?? 'GET').toUpperCase();
    if (method !== 'POST' || typeof init?.body !== 'string') {
      return baseFetch(input, init);
    }

    let parsedBody: Record<string, unknown>;
    try {
      const raw = JSON.parse(init.body) as unknown;
      if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
        return baseFetch(input, init);
      }
      parsedBody = raw as Record<string, unknown>;
    } catch {
      return baseFetch(input, init);
    }

    const messages = extractMessagesFromBody(parsedBody);
    if (messages.length > 0) {
      const verdict = await guard.guardMessages(messages);
      if (!verdict.allowed) {
        throw new VexGuardBlockedError(verdict);
      }
    }

    const vault = new DlpVault();
    let outboundBody = init.body;
    if (tokenizeDlp && Array.isArray(parsedBody['messages'])) {
      const redacted = {
        ...parsedBody,
        messages: parsedBody['messages'].map((m) => {
          if (!m || typeof m !== 'object') return m;
          const msg = m as Record<string, unknown>;
          return {
            ...msg,
            content: walkStrings(msg['content'], (s) => vault.redact(s).redactedText),
          };
        }),
      };
      outboundBody = JSON.stringify(redacted);
    }

    const response = await baseFetch(input, { ...init, body: outboundBody });
    const contentType = response.headers.get('content-type') ?? '';
    if (!response.ok || !contentType.includes('application/json')) {
      return response;
    }

    const resJson = (await response.json()) as Record<string, unknown>;

    if (inspectOutputs) {
      const texts: string[] = [];
      if (Array.isArray(resJson['choices'])) {
        for (const c of resJson['choices']) {
          const msg = (c as Record<string, unknown>)?.['message'] as
            | Record<string, unknown>
            | undefined;
          if (typeof msg?.['content'] === 'string') texts.push(msg['content']);
        }
      }
      if (Array.isArray(resJson['content'])) {
        for (const b of resJson['content']) {
          const block = b as Record<string, unknown>;
          if (block['type'] === 'text' && typeof block['text'] === 'string') {
            texts.push(block['text']);
          }
        }
      }
      if (texts.length > 0) {
        const outVerdict = await guard.guardOutput(texts.join('\n'));
        if (!outVerdict.allowed) {
          throw new VexGuardBlockedError(outVerdict);
        }
      }
    }

    const finalJson =
      tokenizeDlp && vault.size() > 0
        ? walkStrings(resJson, (s) => vault.rehydrate(s, { allowedCategories: rehydrateCategories }))
        : resJson;

    const headers = new Headers(response.headers);
    headers.delete('content-length');
    return new Response(JSON.stringify(finalJson), {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  };
}
