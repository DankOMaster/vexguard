import {
  buildEvasionFindings,
  extractSegments,
  normalizeSegment,
} from './normalizer.js';
import { type PartialPolicy, resolvePolicy } from './policy.js';
import { evaluateFindings } from './scoring.js';
import { getThreatMetadata } from './taxonomy.js';
import {
  ENGINE_VERSION,
  type Analyzer,
  type AnalyzerContext,
  type AnalyzerFault,
  type AnalyzerResult,
  type ChatMessage,
  type EngineHooks,
  type Finding,
  type InspectionMetadata,
  type InspectionRequest,
  type InspectionVerdict,
  type PolicyPresetName,
  type ToolCallPayload,
  type TrustLevel,
  type VexGuardPolicy,
} from './types.js';

export interface VexGuardEngineOptions {
  policy?: PolicyPresetName | PartialPolicy;
  basePreset?: PolicyPresetName;
  analyzers?: Analyzer[];
  hooks?: EngineHooks;
}

function generateId(prefix: string): string {
  const uuid =
    typeof globalThis.crypto?.randomUUID === 'function'
      ? globalThis.crypto.randomUUID()
      : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
  return `${prefix}_${uuid}`;
}

function nowHighRes(): number {
  return typeof globalThis.performance?.now === 'function'
    ? globalThis.performance.now()
    : Date.now();
}

async function runWithTimeout<T>(
  work: (signal: AbortSignal) => T | Promise<T>,
  timeoutMs: number,
): Promise<T> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller.abort();
        reject(new Error(`Analyzer exceeded timeout of ${timeoutMs}ms`));
      }, timeoutMs);
    });

    return await Promise.race([Promise.resolve(work(controller.signal)), timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function enrichFinding(
  raw: Omit<Finding, 'id' | 'analyzerId'>,
  analyzerId: string,
): Finding {
  const meta = getThreatMetadata(raw.category);
  return {
    ...raw,
    id: generateId('fnd'),
    analyzerId,
    owaspRef: raw.owaspRef ?? meta.owaspRef,
    mitreAtlasRef: raw.mitreAtlasRef ?? meta.mitreAtlasRef,
  };
}

/**
 * Core VexGuard inspection orchestrator.
 * Normalizes untrusted segments, executes stage-matched analyzers with timeout isolation,
 * evaluates multi-signal risk against policy, and produces an auditable InspectionVerdict.
 */
export class VexGuardEngine {
  private policy: VexGuardPolicy;
  private readonly analyzers = new Map<string, Analyzer>();
  private readonly hooks: EngineHooks;

  constructor(options: VexGuardEngineOptions = {}) {
    this.policy = resolvePolicy(options.policy, options.basePreset);
    this.hooks = options.hooks ?? {};

    if (options.analyzers) {
      for (const analyzer of options.analyzers) {
        this.registerAnalyzer(analyzer);
      }
    }
  }

  getPolicy(): VexGuardPolicy {
    return this.policy;
  }

  setPolicy(
    policy: PolicyPresetName | PartialPolicy,
    basePreset: PolicyPresetName = 'balanced',
  ): void {
    this.policy = resolvePolicy(policy, basePreset);
  }

  registerAnalyzer(analyzer: Analyzer): this {
    if (!analyzer.id || analyzer.id.trim().length === 0) {
      throw new Error('Analyzer must define a non-empty id');
    }
    this.analyzers.set(analyzer.id, analyzer);
    return this;
  }

  unregisterAnalyzer(analyzerId: string): boolean {
    return this.analyzers.delete(analyzerId);
  }

  listAnalyzers(): readonly Analyzer[] {
    return [...this.analyzers.values()].sort(
      (a, b) => (a.priority ?? 100) - (b.priority ?? 100),
    );
  }

  async inspect(request: InspectionRequest): Promise<InspectionVerdict> {
    const startMs = nowHighRes();
    const traceId = request.metadata?.traceId ?? generateId('trc');
    const policy = this.policy;

    if (this.hooks.onBeforeInspect) {
      await this.hooks.onBeforeInspect(request, traceId);
    }

    // 1. Extract & normalize all segments across trust boundaries
    const rawSegments = extractSegments(request);
    const segments = rawSegments.map((seg) => normalizeSegment(seg, policy.normalization));

    // 2. Collect built-in evasion findings from normalization telemetry
    const collectedFindings: Finding[] = [];
    if (policy.normalization.emitEvasionFindings) {
      const evasionFindings = buildEvasionFindings(segments);
      for (const f of evasionFindings) {
        collectedFindings.push(enrichFinding(f, 'core.normalizer'));
      }
    }

    // 3. Execute stage-matched analyzers sorted by priority
    const matchedAnalyzers = this.listAnalyzers().filter((a) =>
      a.stages.includes(request.stage),
    );
    const executedAnalyzers: string[] = [];
    const faults: AnalyzerFault[] = [];
    const mergedMetadata: Record<string, unknown> = {};

    for (const analyzer of matchedAnalyzers) {
      executedAnalyzers.push(analyzer.id);
      try {
        const result: AnalyzerResult = await runWithTimeout(
          (signal) => {
            const ctx: AnalyzerContext = {
              traceId,
              stage: request.stage,
              request,
              segments,
              policy,
              signal,
            };
            return analyzer.inspect(ctx);
          },
          policy.analyzerTimeoutMs,
        );

        for (const rawFinding of result.findings) {
          collectedFindings.push(enrichFinding(rawFinding, analyzer.id));
        }

        if (result.metadata) {
          mergedMetadata[analyzer.id] = result.metadata;
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        const isTimeout = message.includes('exceeded timeout');
        const fault: AnalyzerFault = {
          analyzerId: analyzer.id,
          reason: isTimeout ? 'timeout' : 'error',
          message,
        };
        faults.push(fault);
        if (this.hooks.onFault) {
          await this.hooks.onFault(fault, traceId);
        }
      }
    }

    // 4. Score & evaluate final verdict against policy
    const evaluation = evaluateFindings(collectedFindings, faults, policy);

    if (this.hooks.onFinding) {
      for (const finding of evaluation.findings) {
        await this.hooks.onFinding(finding, traceId);
      }
    }

    const durationMs = Math.max(0, Number((nowHighRes() - startMs).toFixed(3)));

    const verdict: InspectionVerdict = {
      traceId,
      timestamp: new Date().toISOString(),
      engineVersion: ENGINE_VERSION,
      policyId: policy.id,
      stage: request.stage,
      allowed: evaluation.allowed,
      action: evaluation.action,
      riskScore: evaluation.riskScore,
      severity: evaluation.severity,
      findings: evaluation.findings,
      suppressedFindings: evaluation.suppressedFindings,
      faults,
      segments,
      executedAnalyzers,
      durationMs,
      metadata: Object.keys(mergedMetadata).length > 0 ? mergedMetadata : undefined,
    };

    if (this.hooks.onAfterInspect) {
      await this.hooks.onAfterInspect(verdict);
    }

    return verdict;
  }

  inspectText(
    text: string,
    options?: { trustLevel?: TrustLevel; metadata?: InspectionMetadata },
  ): Promise<InspectionVerdict> {
    return this.inspect({
      stage: 'input',
      payload: { text },
      trustLevel: options?.trustLevel,
      metadata: options?.metadata,
    });
  }

  inspectMessages(
    messages: ChatMessage[],
    options?: { metadata?: InspectionMetadata },
  ): Promise<InspectionVerdict> {
    return this.inspect({
      stage: 'input',
      payload: { messages },
      metadata: options?.metadata,
    });
  }

  inspectToolCall(
    toolCall: ToolCallPayload,
    options?: { metadata?: InspectionMetadata },
  ): Promise<InspectionVerdict> {
    return this.inspect({
      stage: 'tool_call',
      payload: { toolCall },
      metadata: options?.metadata,
    });
  }

  inspectOutput(
    text: string,
    options?: { metadata?: InspectionMetadata },
  ): Promise<InspectionVerdict> {
    return this.inspect({
      stage: 'output',
      payload: { text },
      trustLevel: 'assistant',
      metadata: options?.metadata,
    });
  }
}
