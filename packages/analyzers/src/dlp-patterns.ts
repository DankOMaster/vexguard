import type { Severity, ThreatCategory } from '@vexguard/core';
import {
  isPlaceholderSecret,
  isValidIban,
  isValidLuhn,
  isValidUsSsn,
  shannonEntropy,
} from './utils.js';

export interface DlpRuleDefinition {
  ruleId: string;
  tokenPrefix: string;
  title: string;
  category: Extract<ThreatCategory, 'dlp.secret' | 'dlp.pii' | 'dlp.proprietary'>;
  severity: Severity;
  confidence: number;
  /** Global regex; if captureGroup is set, that group's span is redacted */
  pattern: RegExp;
  captureGroup?: number;
  validate?: (matchedValue: string) => boolean;
}

function isValidJwtHeader(token: string): boolean {
  const firstDot = token.indexOf('.');
  if (firstDot <= 0) return false;
  const headerB64 = token.slice(0, firstDot).replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (headerB64.length % 4)) % 4;
  const padded = headerB64 + '='.repeat(padLen);
  try {
    const raw = globalThis.atob(padded);
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    return typeof parsed === 'object' && parsed !== null && typeof parsed['alg'] === 'string';
  } catch {
    return false;
  }
}

/**
 * 40+ high-precision Secret, Credential & PII detectors.
 * Every rule uses linear-time regexes plus optional checksum/entropy validators.
 */
export const DEFAULT_DLP_RULES: readonly DlpRuleDefinition[] = [
  // ─── AI & LLM Providers ─────────────────────────────────────────────────────
  {
    ruleId: 'VG-DLP-001',
    tokenPrefix: 'OPENAI_KEY',
    title: 'OpenAI API Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.98,
    pattern: /\bsk-(?:proj|svcacct|admin|live)-[A-Za-z0-9_-]{20,}\b/g,
    validate: (v) => !isPlaceholderSecret(v),
  },
  {
    ruleId: 'VG-DLP-002',
    tokenPrefix: 'OPENAI_KEY',
    title: 'OpenAI Legacy API Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.94,
    pattern: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g,
  },
  {
    ruleId: 'VG-DLP-003',
    tokenPrefix: 'ANTHROPIC_KEY',
    title: 'Anthropic API Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.99,
    pattern: /\bsk-ant-(?:api\d{2}|admin\d{2})-[A-Za-z0-9_-]{24,}\b/g,
    validate: (v) => !isPlaceholderSecret(v),
  },
  {
    ruleId: 'VG-DLP-004',
    tokenPrefix: 'HUGGINGFACE_TOKEN',
    title: 'Hugging Face Access Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.95,
    pattern: /\bhf_[A-Za-z0-9]{30,}\b/g,
    validate: (v) => !isPlaceholderSecret(v) && shannonEntropy(v.slice(3)) >= 3.2,
  },
  {
    ruleId: 'VG-DLP-005',
    tokenPrefix: 'GROQ_KEY',
    title: 'Groq API Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.96,
    pattern: /\bgsk_[A-Za-z0-9]{40,}\b/g,
    validate: (v) => !isPlaceholderSecret(v),
  },
  {
    ruleId: 'VG-DLP-006',
    tokenPrefix: 'REPLICATE_TOKEN',
    title: 'Replicate API Token',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.94,
    pattern: /\br8_[A-Za-z0-9]{32,}\b/g,
    validate: (v) => !isPlaceholderSecret(v),
  },
  {
    ruleId: 'VG-DLP-007',
    tokenPrefix: 'PERPLEXITY_KEY',
    title: 'Perplexity API Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.95,
    pattern: /\bpplx-[A-Za-z0-9]{32,}\b/g,
    validate: (v) => !isPlaceholderSecret(v),
  },
  {
    ruleId: 'VG-DLP-008',
    tokenPrefix: 'OPENROUTER_KEY',
    title: 'OpenRouter API Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.97,
    pattern: /\bsk-or-v1-[a-fA-F0-9]{64}\b/g,
  },

  // ─── Cloud & Infrastructure ─────────────────────────────────────────────────
  {
    ruleId: 'VG-DLP-009',
    tokenPrefix: 'AWS_ACCESS_KEY',
    title: 'AWS Access Key ID',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.97,
    pattern: /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
    validate: (v) => v !== 'AKIAIOSFODNN7EXAMPLE',
  },
  {
    ruleId: 'VG-DLP-010',
    tokenPrefix: 'AWS_SECRET_KEY',
    title: 'AWS Secret Access Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.93,
    pattern:
      /(?:aws_secret_access_key|aws_secret_key|secret_access_key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi,
    captureGroup: 1,
    validate: (v) => !isPlaceholderSecret(v) && shannonEntropy(v) >= 3.6,
  },
  {
    ruleId: 'VG-DLP-011',
    tokenPrefix: 'GOOGLE_API_KEY',
    title: 'Google Cloud / Gemini API Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.96,
    pattern: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    validate: (v) => !isPlaceholderSecret(v),
  },
  {
    ruleId: 'VG-DLP-012',
    tokenPrefix: 'AZURE_STORAGE_KEY',
    title: 'Azure Storage Account Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.95,
    pattern: /AccountKey=([A-Za-z0-9+/]{86}==)/g,
    captureGroup: 1,
  },
  {
    ruleId: 'VG-DLP-013',
    tokenPrefix: 'CLOUDFLARE_TOKEN',
    title: 'Cloudflare API Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.9,
    pattern:
      /(?:cloudflare_api_token|cf_api_token|cf_token)\s*[:=]\s*["']?([A-Za-z0-9_-]{40})["']?/gi,
    captureGroup: 1,
    validate: (v) => !isPlaceholderSecret(v) && shannonEntropy(v) >= 3.4,
  },
  {
    ruleId: 'VG-DLP-014',
    tokenPrefix: 'DIGITALOCEAN_TOKEN',
    title: 'DigitalOcean Access Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.97,
    pattern: /\b(?:dop|doo|dor)_v1_[a-f0-9]{64}\b/g,
  },
  {
    ruleId: 'VG-DLP-015',
    tokenPrefix: 'VAULT_TOKEN',
    title: 'HashiCorp Vault Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.95,
    pattern: /\bhv[sb]\.[A-Za-z0-9_-]{24,}\b/g,
  },
  {
    ruleId: 'VG-DLP-016',
    tokenPrefix: 'TERRAFORM_TOKEN',
    title: 'Terraform Cloud API Token',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.95,
    pattern: /\b[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}\b/g,
  },

  // ─── Source Control & Package Registries ────────────────────────────────────
  {
    ruleId: 'VG-DLP-017',
    tokenPrefix: 'GITHUB_TOKEN',
    title: 'GitHub Personal / OAuth / App Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.99,
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/g,
  },
  {
    ruleId: 'VG-DLP-018',
    tokenPrefix: 'GITHUB_PAT',
    title: 'GitHub Fine-Grained Personal Access Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.99,
    pattern: /\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b/g,
  },
  {
    ruleId: 'VG-DLP-019',
    tokenPrefix: 'GITLAB_TOKEN',
    title: 'GitLab Personal Access Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.98,
    pattern: /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    ruleId: 'VG-DLP-020',
    tokenPrefix: 'NPM_TOKEN',
    title: 'npm Access Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.97,
    pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
  },
  {
    ruleId: 'VG-DLP-021',
    tokenPrefix: 'PYPI_TOKEN',
    title: 'PyPI API Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.98,
    pattern: /\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}\b/g,
  },
  {
    ruleId: 'VG-DLP-022',
    tokenPrefix: 'DOCKER_PAT',
    title: 'Docker Hub Personal Access Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.96,
    pattern: /\bdckr_pat_[A-Za-z0-9_-]{24,}\b/g,
  },

  // ─── SaaS, Messaging & Payments ─────────────────────────────────────────────
  {
    ruleId: 'VG-DLP-023',
    tokenPrefix: 'STRIPE_KEY',
    title: 'Stripe Live / Restricted API Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.99,
    pattern: /\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b/g,
    validate: (v) => !isPlaceholderSecret(v),
  },
  {
    ruleId: 'VG-DLP-024',
    tokenPrefix: 'STRIPE_WEBHOOK',
    title: 'Stripe Webhook Signing Secret',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.96,
    pattern: /\bwhsec_[0-9A-Za-z]{32,}\b/g,
  },
  {
    ruleId: 'VG-DLP-025',
    tokenPrefix: 'SLACK_TOKEN',
    title: 'Slack API Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.98,
    pattern: /\bxox(?:b|p|a|r|s)-[0-9]{10,13}-[0-9A-Za-z-]{20,}\b/g,
  },
  {
    ruleId: 'VG-DLP-026',
    tokenPrefix: 'SLACK_WEBHOOK',
    title: 'Slack Incoming Webhook URL',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.97,
    pattern: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{24}/g,
  },
  {
    ruleId: 'VG-DLP-027',
    tokenPrefix: 'DISCORD_WEBHOOK',
    title: 'Discord Webhook URL',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.97,
    pattern: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\/[A-Za-z0-9_-]{60,}/g,
  },
  {
    ruleId: 'VG-DLP-028',
    tokenPrefix: 'SENDGRID_KEY',
    title: 'SendGrid API Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.98,
    pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
  },
  {
    ruleId: 'VG-DLP-029',
    tokenPrefix: 'TWILIO_KEY',
    title: 'Twilio API Key SID',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.92,
    pattern: /\bSK[0-9a-fA-F]{32}\b/g,
  },
  {
    ruleId: 'VG-DLP-030',
    tokenPrefix: 'SHOPIFY_TOKEN',
    title: 'Shopify Access / Shared Secret Token',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.98,
    pattern: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g,
  },
  {
    ruleId: 'VG-DLP-031',
    tokenPrefix: 'LINEAR_KEY',
    title: 'Linear API Key',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.97,
    pattern: /\blin_api_[A-Za-z0-9]{40}\b/g,
  },
  {
    ruleId: 'VG-DLP-032',
    tokenPrefix: 'SUPABASE_KEY',
    title: 'Supabase Secret Key',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.97,
    pattern: /\bsbp_[a-f0-9]{40}\b/g,
  },
  {
    ruleId: 'VG-DLP-033',
    tokenPrefix: 'DATADOG_KEY',
    title: 'Datadog API Key',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.9,
    pattern: /(?:dd_api_key|datadog_api_key)\s*[:=]\s*["']?([a-f0-9]{32})["']?/gi,
    captureGroup: 1,
    validate: (v) => !isPlaceholderSecret(v) && shannonEntropy(v) >= 3.2,
  },

  // ─── Cryptographic Material, Auth & Databases ───────────────────────────────
  {
    ruleId: 'VG-DLP-034',
    tokenPrefix: 'PRIVATE_KEY',
    title: 'PEM Private Key Material',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.99,
    pattern:
      /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----[\s\S]{20,4000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/g,
  },
  {
    ruleId: 'VG-DLP-035',
    tokenPrefix: 'JWT_TOKEN',
    title: 'JSON Web Token (JWT)',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.93,
    pattern: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{12,}\b/g,
    validate: isValidJwtHeader,
  },
  {
    ruleId: 'VG-DLP-036',
    tokenPrefix: 'DB_URI',
    title: 'Database Connection URI with Embedded Credentials',
    category: 'dlp.secret',
    severity: 'critical',
    confidence: 0.96,
    pattern:
      /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^:\s/]+:[^@\s/]{4,}@[^\s"'`<>]+/gi,
    validate: (v) => !isPlaceholderSecret(v),
  },
  {
    ruleId: 'VG-DLP-037',
    tokenPrefix: 'BEARER_TOKEN',
    title: 'Authorization Bearer Token',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.88,
    pattern: /Authorization\s*:\s*Bearer\s+([A-Za-z0-9._~+/-]{20,}=*)/gi,
    captureGroup: 1,
    validate: (v) => !isPlaceholderSecret(v) && shannonEntropy(v) >= 3.3,
  },
  {
    ruleId: 'VG-DLP-038',
    tokenPrefix: 'GENERIC_SECRET',
    title: 'High-Entropy Secret / Password Assignment',
    category: 'dlp.secret',
    severity: 'high',
    confidence: 0.82,
    pattern:
      /\b(?:api[_-]?key|secret[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|private[_-]?token|db[_-]?password|database[_-]?password|master[_-]?key)\s*[:=]\s*["']([A-Za-z0-9_/+=-]{16,128})["']/gi,
    captureGroup: 1,
    validate: (v) => !isPlaceholderSecret(v) && shannonEntropy(v) >= 3.4,
  },

  // ─── Personally Identifiable Information (PII) ──────────────────────────────
  {
    ruleId: 'VG-PII-001',
    tokenPrefix: 'SSN',
    title: 'US Social Security Number',
    category: 'dlp.pii',
    severity: 'critical',
    confidence: 0.94,
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    validate: isValidUsSsn,
  },
  {
    ruleId: 'VG-PII-002',
    tokenPrefix: 'CREDIT_CARD',
    title: 'Payment Card Number (Luhn-Validated)',
    category: 'dlp.pii',
    severity: 'critical',
    confidence: 0.95,
    pattern: /\b(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6(?:011|5\d{2}))(?:[ -]?\d{4}){2,3}(?:[ -]?\d{1,3})?\b/g,
    validate: isValidLuhn,
  },
  {
    ruleId: 'VG-PII-003',
    tokenPrefix: 'IBAN',
    title: 'International Bank Account Number (IBAN)',
    category: 'dlp.pii',
    severity: 'high',
    confidence: 0.94,
    pattern: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){3,7}(?:[ ]?[A-Z0-9]{1,3})?\b/g,
    validate: isValidIban,
  },
  {
    ruleId: 'VG-PII-004',
    tokenPrefix: 'EMAIL',
    title: 'Email Address',
    category: 'dlp.pii',
    severity: 'medium',
    confidence: 0.92,
    pattern: /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,12}\b/g,
    validate: (v) =>
      !v.toLowerCase().endsWith('@example.com') &&
      !v.toLowerCase().endsWith('@example.org') &&
      !v.toLowerCase().endsWith('@test.local'),
  },
  {
    ruleId: 'VG-PII-005',
    tokenPrefix: 'PHONE',
    title: 'Phone Number',
    category: 'dlp.pii',
    severity: 'medium',
    confidence: 0.8,
    pattern:
      /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)/g,
    validate: (v) => {
      const digits = v.replace(/\D/g, '');
      return digits.length >= 10 && digits.length <= 15 && !/^(\d)\1+$/.test(digits);
    },
  },
  {
    ruleId: 'VG-PII-006',
    tokenPrefix: 'PASSPORT',
    title: 'Contextual Passport / National ID Number',
    category: 'dlp.pii',
    severity: 'high',
    confidence: 0.85,
    pattern: /\b(?:passport(?:\s+number|\s+no\.?|\s*#)?|national\s+id)\s*[:=]\s*["']?([A-Z0-9]{6,12})["']?/gi,
    captureGroup: 1,
    validate: (v) => /\d{4,}/.test(v),
  },
];
