import { describe, expect, it } from 'vitest';
import { AuditStore, CircuitBreaker } from '../src/index.js';

describe('SQLite Forensic Audit Store & LLM10 Circuit Breaker', () => {
  it('persists, queries, and aggregates security events in SQLite', () => {
    const store = new AuditStore({ sqlitePath: ':memory:' });
    expect(store.backend).toBe('sqlite');

    store.record({
      traceId: 'trc_1',
      timestamp: '2026-12-18T22:00:01.000Z',
      provider: 'openai',
      model: 'gpt-4.1',
      stage: 'input',
      endpoint: '/v1/chat/completions',
      clientId: 'client-a',
      allowed: false,
      action: 'block',
      riskScore: 94,
      severity: 'critical',
      findingCount: 1,
      redactedCount: 0,
      durationMs: 2.4,
      findings: [
        {
          id: 'f1',
          ruleId: 'VG-PI-001',
          analyzerId: 'analyzers.prompt-injection',
          category: 'prompt_injection.direct',
          severity: 'high',
          confidence: 0.92,
          title: 'Instruction Override Attempt',
          description: 'Blocked',
          trustLevel: 'user',
        },
      ],
    });

    store.record({
      traceId: 'trc_2',
      timestamp: '2026-12-18T22:00:05.000Z',
      provider: 'anthropic',
      model: 'claude-sonnet',
      stage: 'input',
      endpoint: '/v1/messages',
      clientId: 'client-a',
      allowed: true,
      action: 'redact',
      riskScore: 30,
      severity: 'medium',
      findingCount: 1,
      redactedCount: 2,
      durationMs: 1.6,
      findings: [],
    });

    const blockedOnly = store.query({ onlyBlocked: true });
    expect(blockedOnly).toHaveLength(1);
    expect(blockedOnly[0]?.traceId).toBe('trc_1');

    const byTrace = store.getByTraceId('trc_2');
    expect(byTrace).toHaveLength(1);
    expect(byTrace[0]?.redactedCount).toBe(2);

    const stats = store.getStats();
    expect(stats.totalRequests).toBe(2);
    expect(stats.blockedRequests).toBe(1);
    expect(stats.redactedRequests).toBe(1);
    expect(stats.topRules[0]?.ruleId).toBe('VG-PI-001');

    store.close();
  });

  it('enforces RPM rate limits, hourly token budgets, and runaway agent loop detection', () => {
    const cb = new CircuitBreaker({
      enabled: true,
      maxRequestsPerMinute: 3,
      maxTokensPerHour: 200,
      maxIdenticalInWindow: 2,
      loopWindowMs: 60_000,
    });

    const t0 = 1_000_000;
    // Same prompt repeated 3 times -> 3rd trips runaway_loop
    expect(cb.checkAndRecord('agent-1', 'loop prompt', t0).allowed).toBe(true);
    expect(cb.checkAndRecord('agent-1', 'loop prompt', t0 + 100).allowed).toBe(true);
    const loopRes = cb.checkAndRecord('agent-1', 'loop prompt', t0 + 200);
    expect(loopRes.allowed).toBe(false);
    expect(loopRes.reason).toBe('runaway_loop');

    // Distinct prompts exceeding RPM
    const cbRate = new CircuitBreaker({ maxRequestsPerMinute: 2, maxIdenticalInWindow: 10 });
    expect(cbRate.checkAndRecord('c1', 'a', t0).allowed).toBe(true);
    expect(cbRate.checkAndRecord('c1', 'b', t0 + 10).allowed).toBe(true);
    const rateRes = cbRate.checkAndRecord('c1', 'c', t0 + 20);
    expect(rateRes.allowed).toBe(false);
    expect(rateRes.reason).toBe('rate_limit');

    // Token budget exceeded
    const cbBudget = new CircuitBreaker({ maxTokensPerHour: 10, maxRequestsPerMinute: 100 });
    const budgetRes = cbBudget.checkAndRecord('c2', 'x'.repeat(200), t0);
    expect(budgetRes.allowed).toBe(false);
    expect(budgetRes.reason).toBe('token_budget');
  });
});
