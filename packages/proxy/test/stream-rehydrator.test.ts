import { describe, expect, it } from 'vitest';
import { DlpVault } from '@vexguard/analyzers';
import { StreamingTokenRehydrator } from '../src/index.js';

describe('Streaming Token-Boundary DLP Rehydrator', () => {
  it('rehydrates split <VG_EMAIL_1> tokens across arbitrary SSE chunks while keeping secrets redacted', () => {
    const vault = new DlpVault();
    const apiKey = ['sk-proj-', 'AbCdEf9876543210GhIjKlMnOpQrStUvWxYz99'].join('');
    const email = 'maya.patel@vexguard.io';
    vault.redact(`Use ${apiKey} and notify ${email}.`);

    const rehydrator = new StreamingTokenRehydrator(vault, ['dlp.pii']);

    // Simulate LLM splitting tokens right in the middle of `<VG_EMAIL_1>`
    const chunks = [
      'Confirmation: sent to <VG_',
      'EM',
      'AIL_1> using key <VG_OPEN',
      'AI_KEY_1> (note: 3 < 5).',
    ];

    const output = chunks.map((c) => rehydrator.push(c)).join('') + rehydrator.flush();

    expect(output).toBe(
      'Confirmation: sent to maya.patel@vexguard.io using key <VG_OPENAI_KEY_1> (note: 3 < 5).',
    );
  });
});
