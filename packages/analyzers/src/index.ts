import {
  VexGuardEngine,
  type Analyzer,
  type EngineHooks,
  type PartialPolicy,
  type PolicyPresetName,
} from '@vexguard/core';
import { createDlpAnalyzer, type DlpAnalyzerOptions } from './dlp-analyzer.js';
import { createJailbreakAnalyzer, type JailbreakAnalyzerOptions } from './jailbreak.js';
import {
  createOutputSafetyAnalyzer,
  type OutputSafetyAnalyzerOptions,
} from './output-safety.js';
import {
  createPromptInjectionAnalyzer,
  type PromptInjectionAnalyzerOptions,
} from './prompt-injection.js';

export {
  extractSnippet,
  getInspectableViews,
  isPlaceholderSecret,
  isValidIban,
  isValidLuhn,
  isValidUsSsn,
  maskSensitiveValue,
  shannonEntropy,
  type InspectableView,
} from './utils.js';

export {
  createPromptInjectionAnalyzer,
  type PromptInjectionAnalyzerOptions,
} from './prompt-injection.js';

export {
  createJailbreakAnalyzer,
  type JailbreakAnalyzerOptions,
} from './jailbreak.js';

export { DEFAULT_DLP_RULES, type DlpRuleDefinition } from './dlp-patterns.js';

export {
  DlpVault,
  scanTextForDlp,
  type DlpDetection,
  type DlpVaultOptions,
  type RedactionResult,
  type VaultAuditEntry,
} from './dlp-vault.js';

export { createDlpAnalyzer, type DlpAnalyzerOptions } from './dlp-analyzer.js';

export {
  createOutputSafetyAnalyzer,
  type OutputSafetyAnalyzerOptions,
} from './output-safety.js';

export interface DefaultAnalyzersOptions {
  promptInjection?: PromptInjectionAnalyzerOptions | false;
  jailbreak?: JailbreakAnalyzerOptions | false;
  dlp?: DlpAnalyzerOptions | false;
  outputSafety?: OutputSafetyAnalyzerOptions | false;
}

/**
 * Creates the full battery of built-in VexGuard security analyzers.
 */
export function createDefaultAnalyzers(options: DefaultAnalyzersOptions = {}): Analyzer[] {
  const analyzers: Analyzer[] = [];
  if (options.dlp !== false) {
    analyzers.push(createDlpAnalyzer(options.dlp));
  }
  if (options.promptInjection !== false) {
    analyzers.push(createPromptInjectionAnalyzer(options.promptInjection));
  }
  if (options.jailbreak !== false) {
    analyzers.push(createJailbreakAnalyzer(options.jailbreak));
  }
  if (options.outputSafety !== false) {
    analyzers.push(createOutputSafetyAnalyzer(options.outputSafety));
  }
  return analyzers;
}

export interface CreateShieldEngineOptions {
  policy?: PolicyPresetName | PartialPolicy;
  basePreset?: PolicyPresetName;
  analyzers?: DefaultAnalyzersOptions;
  extraAnalyzers?: Analyzer[];
  hooks?: EngineHooks;
}

/**
 * Convenience factory that wires a VexGuardEngine with all built-in analyzers enabled.
 */
export function createShieldEngine(options: CreateShieldEngineOptions = {}): VexGuardEngine {
  return new VexGuardEngine({
    policy: options.policy,
    basePreset: options.basePreset,
    analyzers: [
      ...createDefaultAnalyzers(options.analyzers),
      ...(options.extraAnalyzers ?? []),
    ],
    hooks: options.hooks,
  });
}
