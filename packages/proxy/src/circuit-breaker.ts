import { createHash } from 'node:crypto';
import type { CircuitBreakerConfig } from './types.js';

export const DEFAULT_CIRCUIT_BREAKER_CONFIG: Readonly<CircuitBreakerConfig> = {
  enabled: true,
  maxRequestsPerMinute: 120,
  maxTokensPerHour: 500_000,
  maxIdenticalInWindow: 5,
  loopWindowMs: 60_000,
};

export interface CircuitCheckResult {
  allowed: boolean;
  reason?: 'rate_limit' | 'token_budget' | 'runaway_loop';
  message?: string;
  retryAfterSec?: number;
}

interface ClientWindowState {
  requestTimestamps: number[];
  tokenEvents: Array<{ ts: number; tokens: number }>;
  fingerprints: Array<{ ts: number; hash: string }>;
}

/**
 * OWASP LLM10 (Unbounded Consumption) protection:
 * enforces sliding-window RPM limits, estimated hourly token budgets,
 * and runaway autonomous-agent loop detection.
 */
export class CircuitBreaker {
  private readonly config: CircuitBreakerConfig;
  private readonly clients = new Map<string, ClientWindowState>();

  constructor(partial?: Partial<CircuitBreakerConfig>) {
    this.config = { ...DEFAULT_CIRCUIT_BREAKER_CONFIG, ...partial };
  }

  private getState(clientId: string): ClientWindowState {
    let state = this.clients.get(clientId);
    if (!state) {
      state = { requestTimestamps: [], tokenEvents: [], fingerprints: [] };
      this.clients.set(clientId, state);
    }
    return state;
  }

  checkAndRecord(
    clientId: string,
    payloadSummary: string,
    nowMs: number = Date.now(),
  ): CircuitCheckResult {
    if (!this.config.enabled) {
      return { allowed: true };
    }

    const state = this.getState(clientId);
    const oneMinuteAgo = nowMs - 60_000;
    const oneHourAgo = nowMs - 3_600_000;
    const loopCutoff = nowMs - this.config.loopWindowMs;

    // Prune expired entries
    state.requestTimestamps = state.requestTimestamps.filter((ts) => ts > oneMinuteAgo);
    state.tokenEvents = state.tokenEvents.filter((ev) => ev.ts > oneHourAgo);
    state.fingerprints = state.fingerprints.filter((fp) => fp.ts > loopCutoff);

    // 1. Rate limit check
    if (state.requestTimestamps.length >= this.config.maxRequestsPerMinute) {
      const oldest = state.requestTimestamps[0] ?? nowMs;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + 60_000 - nowMs) / 1000));
      return {
        allowed: false,
        reason: 'rate_limit',
        message: `Rate limit exceeded (${this.config.maxRequestsPerMinute} req/min) for client "${clientId}".`,
        retryAfterSec,
      };
    }

    // 2. Estimated token budget check (~4 chars/token)
    const estimatedTokens = Math.max(1, Math.ceil(payloadSummary.length / 4));
    const usedTokens = state.tokenEvents.reduce((acc, ev) => acc + ev.tokens, 0);
    if (usedTokens + estimatedTokens > this.config.maxTokensPerHour) {
      return {
        allowed: false,
        reason: 'token_budget',
        message: `Hourly token budget exceeded (${this.config.maxTokensPerHour} tokens/hr) for client "${clientId}".`,
        retryAfterSec: 60,
      };
    }

    // 3. Runaway agent loop detection
    const hash = createHash('sha256').update(payloadSummary.trim()).digest('hex').slice(0, 16);
    const sameCount = state.fingerprints.filter((fp) => fp.hash === hash).length;
    if (sameCount >= this.config.maxIdenticalInWindow) {
      return {
        allowed: false,
        reason: 'runaway_loop',
        message: `Runaway agent loop detected: identical request repeated ${sameCount + 1} times within ${Math.round(this.config.loopWindowMs / 1000)}s.`,
        retryAfterSec: Math.max(5, Math.ceil(this.config.loopWindowMs / 1000)),
      };
    }

    // Record accepted request
    state.requestTimestamps.push(nowMs);
    state.tokenEvents.push({ ts: nowMs, tokens: estimatedTokens });
    state.fingerprints.push({ ts: nowMs, hash });

    return { allowed: true };
  }

  reset(clientId?: string): void {
    if (clientId) {
      this.clients.delete(clientId);
    } else {
      this.clients.clear();
    }
  }
}
