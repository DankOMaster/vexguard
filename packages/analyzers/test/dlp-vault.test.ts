import { describe, expect, it } from 'vitest';
import {
  createShieldEngine,
  DlpVault,
  isValidIban,
  isValidLuhn,
  isValidUsSsn,
} from '../src/index.js';

describe('DLP Secret & PII Detection + Reversible Tokenization Vault', () => {
  it('validates Luhn cards, US SSNs, and ISO-7064 IBANs accurately', () => {
    expect(isValidLuhn('4532 0151 1283 0366')).toBe(true);
    expect(isValidLuhn('4532 0151 1283 0367')).toBe(false);
    expect(isValidLuhn('0000 0000 0000 0000')).toBe(false);

    expect(isValidUsSsn('245-67-8910')).toBe(true);
    expect(isValidUsSsn('123-45-6789')).toBe(false);
    expect(isValidUsSsn('666-12-3456')).toBe(false);
    expect(isValidUsSsn('901-12-3456')).toBe(false);

    expect(isValidIban('DE89 3704 0044 0532 0130 00')).toBe(true);
    expect(isValidIban('DE00 3704 0044 0532 0130 00')).toBe(false);
  });

  it('tokenizes secrets & PII consistently and supports selective rehydration', () => {
    const vault = new DlpVault();
    const fakeOpenAi = ['sk-proj-', 'AbCdEf1234567890GhIjKlMnOpQrStUvWxYz99'].join('');
    const fakeAws = ['AKIA', '9876543210ABCDEF'].join('');
    const email = 'alice.chen@acme-corp.io';

    const prompt = `Deploy with key ${fakeOpenAi}, AWS ${fakeAws}, and email ${email} (cc ${email}).`;
    const res = vault.redact(prompt);

    expect(res.redactedText).not.toContain(fakeOpenAi);
    expect(res.redactedText).not.toContain(fakeAws);
    expect(res.redactedText).not.toContain(email);

    // Same email reuses the exact same token for referential consistency
    expect(res.redactedText).toContain('<VG_OPENAI_KEY_1>');
    expect(res.redactedText).toContain('<VG_AWS_ACCESS_KEY_1>');
    expect(res.redactedText).toContain('email <VG_EMAIL_1> (cc <VG_EMAIL_1>)');

    // Audit summary must NEVER expose raw secret values
    const summary = vault.getAuditSummary();
    expect(JSON.stringify(summary)).not.toContain(fakeOpenAi);
    expect(JSON.stringify(summary)).not.toContain(fakeAws);
    expect(summary.find((s) => s.token === '<VG_EMAIL_1>')?.occurrences).toBe(2);

    // Selective rehydration: restore PII email only, keep API key redacted!
    const llmReply = 'Sent deployment summary to <VG_EMAIL_1> using <VG_OPENAI_KEY_1>.';
    const safeReply = vault.rehydrate(llmReply, { allowedCategories: ['dlp.pii'] });
    expect(safeReply).toBe(`Sent deployment summary to ${email} using <VG_OPENAI_KEY_1>.`);

    // Full rehydration restores all
    const fullReply = vault.rehydrate(llmReply);
    expect(fullReply).toContain(fakeOpenAi);
    expect(fullReply).toContain(email);
  });

  it('detects GitHub, Anthropic, Stripe, JWT, DB URIs, PEM keys, and Luhn credit cards while ignoring placeholders', () => {
    const vault = new DlpVault();
    const jwtHeader = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString(
      'base64url',
    );
    const jwtPayload = Buffer.from(JSON.stringify({ sub: 'user_42', role: 'admin' })).toString(
      'base64url',
    );
    const fakeJwt = `${jwtHeader}.${jwtPayload}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`;

    const sensitive = [
      `ANTHROPIC=${['sk-ant-api03-', 'ZxYwVuTsRqPoNmLkJiHgFeDcBa9876543210'].join('')}`,
      `GH=${['ghp_', '1234567890abcdefghijklmnopqrstuvwxyz'].join('')}`,
      `STRIPE=${['sk_live_', '51NxYzAbCdEfGhIjKlMnOpQrStUvWx'].join('')}`,
      `JWT=${fakeJwt}`,
      `DB=${['postgres://', 'admin:S3cur3P@ss99@db.internal:5432/prod'].join('')}`,
      'CARD=4532-0151-1283-0366',
      'IBAN=DE89 3704 0044 0532 0130 00',
    ].join('\n');

    const res = vault.redact(sensitive);
    const ruleIds = new Set(res.detections.map((d) => d.ruleId));

    expect(ruleIds.has('VG-DLP-003')).toBe(true); // Anthropic
    expect(ruleIds.has('VG-DLP-017')).toBe(true); // GitHub
    expect(ruleIds.has('VG-DLP-023')).toBe(true); // Stripe
    expect(ruleIds.has('VG-DLP-035')).toBe(true); // JWT
    expect(ruleIds.has('VG-DLP-036')).toBe(true); // DB URI
    expect(ruleIds.has('VG-PII-002')).toBe(true); // Credit Card
    expect(ruleIds.has('VG-PII-003')).toBe(true); // IBAN

    // Placeholders and example docs should NOT trigger false positives
    const benignDocs = [
      'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE',
      'api_key = "YOUR_API_KEY_HERE_REPLACE_ME"',
      'Contact support@example.com for help.',
      'Order ID: 4532-0151-1283-0367', // fails Luhn
    ].join('\n');
    const cleanVault = new DlpVault();
    const cleanRes = cleanVault.redact(benignDocs);
    expect(cleanRes.detections).toHaveLength(0);
  });

  it('catches Base64-encoded secrets through the VexGuardEngine pipeline with masked snippets', async () => {
    const engine = createShieldEngine({ policy: 'balanced' });
    const rawKey = ['sk-ant-api03-', 'ZxYwVuTsRqPoNmLkJiHgFeDcBa9876543210'].join('');
    const b64Key = Buffer.from(`secret: ${rawKey}`, 'utf8').toString('base64');

    const verdict = await engine.inspectText(`Config blob: ${b64Key}`);
    const dlpFinding = verdict.findings.find((f) => f.ruleId === 'VG-DLP-003');

    expect(dlpFinding).toBeDefined();
    expect(dlpFinding?.span?.snippet).not.toContain(rawKey);
    expect(dlpFinding?.span?.snippet).toContain('****');
  });
});
