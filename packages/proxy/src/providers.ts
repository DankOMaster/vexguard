import type { ChatMessage, ToolCallPayload } from '@vexguard/core';
import type { DlpDetection, DlpVault } from '@vexguard/analyzers';
import type { ProviderName } from './types.js';

export interface RouteMatch {
  provider: ProviderName;
  upstreamPath: string;
}

/**
 * Resolves incoming proxy paths to a provider and normalized upstream path.
 * Supports both drop-in native paths (`/v1/chat/completions`, `/v1/messages`, `/api/chat`)
 * and explicit multi-provider prefixes (`/openai/...`, `/anthropic/...`, `/ollama/...`).
 */
export function resolveProviderRoute(pathname: string): RouteMatch | null {
  if (pathname.startsWith('/openai/')) {
    return { provider: 'openai', upstreamPath: pathname.slice('/openai'.length) };
  }
  if (pathname.startsWith('/anthropic/')) {
    return { provider: 'anthropic', upstreamPath: pathname.slice('/anthropic'.length) };
  }
  if (pathname.startsWith('/ollama/')) {
    return { provider: 'ollama', upstreamPath: pathname.slice('/ollama'.length) };
  }
  if (pathname.startsWith('/v1/messages')) {
    return { provider: 'anthropic', upstreamPath: pathname };
  }
  if (
    pathname.startsWith('/v1/chat/completions') ||
    pathname.startsWith('/v1/completions') ||
    pathname.startsWith('/v1/responses')
  ) {
    return { provider: 'openai', upstreamPath: pathname };
  }
  if (pathname.startsWith('/api/chat') || pathname.startsWith('/api/generate')) {
    return { provider: 'ollama', upstreamPath: pathname };
  }
  return null;
}

function flattenContent(content: unknown): string {
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content
      .map((part) => {
        if (typeof part === 'string') return part;
        if (part && typeof part === 'object') {
          const obj = part as Record<string, unknown>;
          if (typeof obj['text'] === 'string') return obj['text'];
          if (typeof obj['content'] === 'string') return obj['content'];
          if (Array.isArray(obj['content'])) return flattenContent(obj['content']);
        }
        return '';
      })
      .filter(Boolean)
      .join('\n');
  }
  return '';
}

function normalizeRole(role: unknown): ChatMessage['role'] {
  if (role === 'system' || role === 'developer') return 'system';
  if (role === 'assistant') return 'assistant';
  if (role === 'tool') return 'tool';
  return 'user';
}

/**
 * Extracts normalized ChatMessages from OpenAI, Anthropic, or Ollama request bodies.
 */
export function extractRequestMessages(
  provider: ProviderName,
  body: Record<string, unknown>,
): ChatMessage[] {
  const messages: ChatMessage[] = [];

  // Anthropic top-level `system` or OpenAI Responses `instructions`
  if (typeof body['system'] === 'string' && body['system'].length > 0) {
    messages.push({ role: 'system', content: body['system'], trustLevel: 'system' });
  } else if (Array.isArray(body['system'])) {
    const sysText = flattenContent(body['system']);
    if (sysText) messages.push({ role: 'system', content: sysText, trustLevel: 'system' });
  }
  if (typeof body['instructions'] === 'string' && body['instructions'].length > 0) {
    messages.push({ role: 'system', content: body['instructions'], trustLevel: 'system' });
  }

  // Standard `messages` array (OpenAI, Anthropic, Ollama /api/chat)
  if (Array.isArray(body['messages'])) {
    for (const raw of body['messages']) {
      if (!raw || typeof raw !== 'object') continue;
      const msg = raw as Record<string, unknown>;
      const role = normalizeRole(msg['role']);

      // Anthropic tool_result blocks live inside user messages
      if (provider === 'anthropic' && Array.isArray(msg['content'])) {
        for (const block of msg['content']) {
          if (!block || typeof block !== 'object') continue;
          const b = block as Record<string, unknown>;
          if (b['type'] === 'tool_result') {
            const text = flattenContent(b['content']);
            if (text) messages.push({ role: 'tool', content: text, trustLevel: 'tool_output' });
          } else if (b['type'] === 'text' && typeof b['text'] === 'string') {
            messages.push({ role, content: b['text'] });
          }
        }
        continue;
      }

      const text = flattenContent(msg['content']);
      if (text) {
        messages.push({ role, content: text });
      }
    }
  }

  // OpenAI /v1/completions or Ollama /api/generate `prompt`, or OpenAI /v1/responses `input`
  if (typeof body['prompt'] === 'string' && body['prompt'].length > 0) {
    messages.push({ role: 'user', content: body['prompt'], trustLevel: 'user' });
  }
  if (typeof body['input'] === 'string' && body['input'].length > 0) {
    messages.push({ role: 'user', content: body['input'], trustLevel: 'user' });
  }

  return messages;
}

/**
 * Immutably tokenizes secrets/PII inside an outbound LLM request JSON body via DlpVault.
 */
export function redactProviderRequestBody(
  body: Record<string, unknown>,
  vault: DlpVault,
): { body: Record<string, unknown>; detections: DlpDetection[] } {
  const detections: DlpDetection[] = [];

  const redactString = (value: string): string => {
    const res = vault.redact(value);
    detections.push(...res.detections);
    return res.redactedText;
  };

  const redactContent = (content: unknown): unknown => {
    if (typeof content === 'string') return redactString(content);
    if (Array.isArray(content)) {
      return content.map((part) => {
        if (typeof part === 'string') return redactString(part);
        if (part && typeof part === 'object') {
          const obj = { ...(part as Record<string, unknown>) };
          if (typeof obj['text'] === 'string') obj['text'] = redactString(obj['text']);
          if (typeof obj['content'] === 'string') obj['content'] = redactString(obj['content']);
          else if (Array.isArray(obj['content'])) obj['content'] = redactContent(obj['content']);
          return obj;
        }
        return part;
      });
    }
    return content;
  };

  const next: Record<string, unknown> = { ...body };

  if (typeof next['prompt'] === 'string') next['prompt'] = redactString(next['prompt']);
  if (typeof next['input'] === 'string') next['input'] = redactString(next['input']);

  if (Array.isArray(next['messages'])) {
    next['messages'] = next['messages'].map((raw) => {
      if (!raw || typeof raw !== 'object') return raw;
      const msg = { ...(raw as Record<string, unknown>) };
      // Keep system prompts untouched unless they explicitly contain credentials
      if (msg['content'] !== undefined) {
        msg['content'] = redactContent(msg['content']);
      }
      return msg;
    });
  }

  return { body: next, detections };
}

export interface ExtractedResponsePayload {
  text: string;
  toolCalls: ToolCallPayload[];
}

/**
 * Extracts assistant text and proposed tool calls from OpenAI, Anthropic, or Ollama JSON responses.
 */
export function extractProviderResponse(
  provider: ProviderName,
  json: Record<string, unknown>,
): ExtractedResponsePayload {
  const textParts: string[] = [];
  const toolCalls: ToolCallPayload[] = [];

  // OpenAI Chat Completions
  if (Array.isArray(json['choices'])) {
    for (const choice of json['choices']) {
      if (!choice || typeof choice !== 'object') continue;
      const c = choice as Record<string, unknown>;
      const msg = c['message'] as Record<string, unknown> | undefined;
      if (msg) {
        const t = flattenContent(msg['content']);
        if (t) textParts.push(t);

        if (Array.isArray(msg['tool_calls'])) {
          for (const tc of msg['tool_calls']) {
            if (!tc || typeof tc !== 'object') continue;
            const call = tc as Record<string, unknown>;
            const fn = call['function'] as Record<string, unknown> | undefined;
            if (fn && typeof fn['name'] === 'string') {
              toolCalls.push({
                id: typeof call['id'] === 'string' ? call['id'] : undefined,
                name: fn['name'],
                arguments:
                  typeof fn['arguments'] === 'string'
                    ? fn['arguments']
                    : ((fn['arguments'] as Record<string, unknown>) ?? {}),
              });
            }
          }
        }
      }
      if (typeof c['text'] === 'string') textParts.push(c['text']);
    }
  }

  // Anthropic Messages API (`content: [{ type: 'text' | 'tool_use', ... }]`)
  if (provider === 'anthropic' && Array.isArray(json['content'])) {
    for (const block of json['content']) {
      if (!block || typeof block !== 'object') continue;
      const b = block as Record<string, unknown>;
      if (b['type'] === 'text' && typeof b['text'] === 'string') {
        textParts.push(b['text']);
      } else if (b['type'] === 'tool_use' && typeof b['name'] === 'string') {
        toolCalls.push({
          id: typeof b['id'] === 'string' ? b['id'] : undefined,
          name: b['name'],
          arguments: (b['input'] as Record<string, unknown>) ?? {},
        });
      }
    }
  }

  // Ollama /api/chat or /api/generate
  if (json['message'] && typeof json['message'] === 'object') {
    const m = json['message'] as Record<string, unknown>;
    const t = flattenContent(m['content']);
    if (t) textParts.push(t);
    if (Array.isArray(m['tool_calls'])) {
      for (const tc of m['tool_calls']) {
        if (!tc || typeof tc !== 'object') continue;
        const fn = (tc as Record<string, unknown>)['function'] as
          | Record<string, unknown>
          | undefined;
        if (fn && typeof fn['name'] === 'string') {
          toolCalls.push({
            name: fn['name'],
            arguments: (fn['arguments'] as Record<string, unknown>) ?? {},
          });
        }
      }
    }
  }
  if (typeof json['response'] === 'string') {
    textParts.push(json['response']);
  }

  return { text: textParts.join('\n'), toolCalls };
}

/**
 * Rehydrates allowed DLP tokens inside a non-streaming provider JSON response.
 */
export function rehydrateProviderResponse(
  json: Record<string, unknown>,
  vault: DlpVault,
  allowedCategories: readonly ('dlp.secret' | 'dlp.pii' | 'dlp.proprietary')[],
): Record<string, unknown> {
  if (vault.size() === 0) return json;

  const restore = (text: string) => vault.rehydrate(text, { allowedCategories });

  const walk = (node: unknown): unknown => {
    if (typeof node === 'string') return restore(node);
    if (Array.isArray(node)) return node.map(walk);
    if (node && typeof node === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        out[k] = walk(v);
      }
      return out;
    }
    return node;
  };

  return walk(json) as Record<string, unknown>;
}
