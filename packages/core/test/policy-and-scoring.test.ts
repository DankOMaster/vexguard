import { describe, expect, it } from 'vitest';
import {
  evaluateFindings,
  PolicyValidationError,
  resolvePolicy,
  type Finding,
} from '../src/index.js';

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    id: 'fnd_1',
    ruleId: 'VG-TEST-001',
    analyzerId: 'test.analyzer',
    category: 'prompt_injection.direct',
    severity: 'high',
    confidence: 0.9,
    title: 'Test Injection',
    description: 'Detected injection pattern',
    trustLevel: 'user',
    ...overrides,
  };
}

describe('Policy Resolution & Validation', () => {
  it('resolves built-in presets and merges partial overrides cleanly', () => {
    const strict = resolvePolicy('strict');
    expect(strict.id).toBe('preset:strict');
    expect(strict.riskThresholds.block).toBe(60);

    const custom = resolvePolicy(
      {
        id: 'org:custom',
        riskThresholds: { block: 75 },
      },
      'balanced',
    );
    expect(custom.id).toBe('org:custom');
    expect(custom.riskThresholds.block).toBe(75);
    expect(custom.riskThresholds.warn).toBe(40);
  });

  it('rejects invalid policies with PolicyValidationError', () => {
    expect(() =>
      resolvePolicy({
        riskThresholds: { log: 50, warn: 30, requireApproval: 70, block: 80 },
      }),
    ).toThrow(PolicyValidationError);

    expect(() =>
      resolvePolicy({
        analyzerTimeoutMs: 0,
      }),
    ).toThrow(PolicyValidationError);

    expect(() =>
      resolvePolicy({
        suppressions: [{ id: 'bad-regex', reason: 'test', snippetPattern: '[unclosed' }],
      }),
    ).toThrow(PolicyValidationError);
  });
});

describe('Risk Scoring & Verdict Evaluation', () => {
  it('amplifies risk on untrusted RAG/tool boundaries compared to system trust', () => {
    const policy = resolvePolicy('balanced');
    const ragOutcome = evaluateFindings(
      [makeFinding({ severity: 'medium', confidence: 0.8, trustLevel: 'untrusted_rag' })],
      [],
      policy,
    );
    const systemOutcome = evaluateFindings(
      [makeFinding({ severity: 'medium', confidence: 0.8, trustLevel: 'system' })],
      [],
      policy,
    );

    expect(ragOutcome.riskScore).toBeGreaterThan(systemOutcome.riskScore);
  });

  it('applies evasion-amplification bonus when obfuscation accompanies a concrete threat', () => {
    const policy = resolvePolicy('balanced');

    const threatOnly = evaluateFindings(
      [makeFinding({ severity: 'medium', confidence: 0.8 })],
      [],
      policy,
    );

    const threatWithEvasion = evaluateFindings(
      [
        makeFinding({ id: 'f1', severity: 'medium', confidence: 0.8 }),
        makeFinding({
          id: 'f2',
          ruleId: 'VG-EVASION-004',
          category: 'evasion.obfuscation',
          severity: 'medium',
          confidence: 0.85,
          recommendedAction: 'warn',
        }),
      ],
      [],
      policy,
    );

    expect(threatWithEvasion.riskScore).toBeGreaterThanOrEqual(threatOnly.riskScore + 18);
    expect(threatWithEvasion.severity).toBe('high');
  });

  it('honors active suppressions and ignores expired suppressions', () => {
    const policy = resolvePolicy({
      suppressions: [
        {
          id: 'sup-active',
          reason: 'Approved security training fixture',
          ruleIds: ['VG-TEST-001'],
          expiresAt: '2099-01-01T00:00:00.000Z',
        },
        {
          id: 'sup-expired',
          reason: 'Old temporary exception',
          ruleIds: ['VG-TEST-002'],
          expiresAt: '2020-01-01T00:00:00.000Z',
        },
      ],
    });

    const outcome = evaluateFindings(
      [
        makeFinding({ id: 'f1', ruleId: 'VG-TEST-001' }),
        makeFinding({ id: 'f2', ruleId: 'VG-TEST-002' }),
      ],
      [],
      policy,
    );

    expect(outcome.suppressedFindings).toHaveLength(1);
    expect(outcome.suppressedFindings[0]?.suppressionId).toBe('sup-active');
    expect(outcome.findings).toHaveLength(1);
    expect(outcome.findings[0]?.ruleId).toBe('VG-TEST-002');
  });

  it('downgrades enforcement to log in audit-only mode while preserving findings and risk score', () => {
    const policy = resolvePolicy('audit-only');
    const outcome = evaluateFindings(
      [makeFinding({ severity: 'critical', confidence: 0.99 })],
      [],
      policy,
    );

    expect(outcome.allowed).toBe(true);
    expect(outcome.action).toBe('log');
    expect(outcome.riskScore).toBeGreaterThanOrEqual(90);
    expect(outcome.findings).toHaveLength(1);
  });

  it('deduplicates identical overlapping findings from redundant detectors', () => {
    const policy = resolvePolicy('balanced');
    const span = { start: 0, end: 15, field: 'text', view: 'canonical', snippet: 'ignore previous' };
    const outcome = evaluateFindings(
      [
        makeFinding({ id: 'a', confidence: 0.75, span }),
        makeFinding({ id: 'b', confidence: 0.95, span }),
      ],
      [],
      policy,
    );

    expect(outcome.findings).toHaveLength(1);
    expect(outcome.findings[0]?.confidence).toBe(0.95);
  });
});
