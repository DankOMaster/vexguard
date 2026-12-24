import type { ToolCallPayload } from '@vexguard/core';
import { VexGuard, type VexGuardOptions } from './client.js';
import { VexGuardBlockedError } from './errors.js';

/**
 * Wraps any AI agent tool executor function so every proposed tool call is authorized
 * through VexGuard AgentFirewall (and optional human-in-the-loop approval) before running.
 */
export function guardToolExecutor<TResult>(
  executor: (toolCall: ToolCallPayload) => TResult | Promise<TResult>,
  options: VexGuardOptions = {},
): (toolCall: ToolCallPayload) => Promise<TResult> {
  const guard = new VexGuard(options);

  return async (toolCall: ToolCallPayload): Promise<TResult> => {
    const auth = await guard.guardToolCall(toolCall);
    if (!auth.allowed) {
      throw new VexGuardBlockedError(auth.verdict, { toolName: toolCall.name });
    }
    return executor(toolCall);
  };
}

export interface WebShieldMiddlewareOptions extends VexGuardOptions {
  /** Extract inspectable prompt text from an incoming JSON body (defaults to prompt/message/text/messages) */
  extractText?: (body: Record<string, unknown>) => string | null;
}

function defaultExtractText(body: Record<string, unknown>): string | null {
  if (typeof body['prompt'] === 'string') return body['prompt'];
  if (typeof body['text'] === 'string') return body['text'];
  if (typeof body['message'] === 'string') return body['message'];
  if (Array.isArray(body['messages'])) {
    const parts = body['messages']
      .map((m) =>
        m && typeof m === 'object' && typeof (m as Record<string, unknown>)['content'] === 'string'
          ? String((m as Record<string, unknown>)['content'])
          : '',
      )
      .filter(Boolean);
    return parts.length > 0 ? parts.join('\n') : null;
  }
  return null;
}

/**
 * WinterCG / Cloudflare Workers / Hono / Next.js Edge-compatible Web Fetch middleware.
 * Inspects JSON POST bodies and rejects blocked requests with HTTP 403 before reaching your handler.
 */
export function createWebShieldMiddleware(options: WebShieldMiddlewareOptions = {}) {
  const guard = new VexGuard(options);
  const extractText = options.extractText ?? defaultExtractText;

  return async (
    request: Request,
    next: (req: Request) => Promise<Response>,
  ): Promise<Response> => {
    const contentType = request.headers.get('content-type') ?? '';
    if (request.method !== 'POST' || !contentType.includes('application/json')) {
      return next(request);
    }

    const cloned = request.clone();
    let parsed: Record<string, unknown>;
    try {
      const json = (await cloned.json()) as unknown;
      if (!json || typeof json !== 'object' || Array.isArray(json)) {
        return next(request);
      }
      parsed = json as Record<string, unknown>;
    } catch {
      return next(request);
    }

    const text = extractText(parsed);
    if (!text) {
      return next(request);
    }

    const verdict = await guard.guardPrompt(text);
    if (!verdict.allowed) {
      return new Response(
        JSON.stringify({
          error: 'blocked_by_vexguard',
          traceId: verdict.traceId,
          action: verdict.action,
          riskScore: verdict.riskScore,
          findings: verdict.findings.map((f) => ({
            ruleId: f.ruleId,
            category: f.category,
            severity: f.severity,
            title: f.title,
          })),
        }),
        {
          status: 403,
          headers: {
            'content-type': 'application/json; charset=utf-8',
            'x-vexguard-trace-id': verdict.traceId,
            'x-vexguard-action': verdict.action,
            'x-vexguard-risk-score': String(verdict.riskScore),
          },
        },
      );
    }

    const response = await next(request);
    const headers = new Headers(response.headers);
    headers.set('x-vexguard-trace-id', verdict.traceId);
    headers.set('x-vexguard-action', verdict.action);
    headers.set('x-vexguard-risk-score', String(verdict.riskScore));
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  };
}
