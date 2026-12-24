# How to Use VexGuard — Complete Guide

VexGuard protects AI apps, coding assistants, RAG pipelines, and autonomous MCP agents at every layer. You can use it in **5 ways** depending on your workflow:

1. [Interactive Web Control Center (Try in 30 Seconds)](#1-interactive-web-control-center)
2. [Drop-In AI Security Proxy (Zero Code Changes)](#2-drop-in-ai-security-proxy-zero-code-changes)
3. [CLI Security Scanner & OWASP Red-Team Suite](#3-cli-security-scanner--owasp-red-team-suite)
4. [TypeScript / JavaScript / Edge SDK (`@vexguard/sdk`)](#4-typescript--javascript--edge-sdk)
5. [AI Agent & MCP Firewall Policy-as-Code (`@vexguard/firewall`)](#5-ai-agent--mcp-firewall-policy-as-code)

---

## Prerequisites

- **Node.js 20+** (Node 22+ recommended for built-in `node:sqlite` forensic audit persistence)
- **Git**

```bash
git clone https://github.com/DankOMaster/vexguard.git
cd vexguard
npm install
npm run build
```

---

## 1. Interactive Web Control Center

The fastest way to explore everything VexGuard can do—no API keys or backend required:

```bash
npm run dev:dashboard
```

Open **http://127.0.0.1:5173** in your browser. Inside the Control Center:
- **Test Shield:** Click any of the 6 realistic scenarios (*Hidden Prompt Attack*, *Accidental Secret Leak*, *Rogue AI Agent Action*, *Cloud Credential Theft*, *Sneaky Data-Leak Reply*, *Normal Safe Question*) or paste your own text (`Ctrl+Enter` to inspect).
- **Mask Secrets:** See live 3-step reversible secret masking (*What You Type → Sent to Upstream LLM → Returned to Your App*) and toggle whether emails/PII or API keys are restored on the reply.
- **Agent Guard:** Test agent tool calls (shell, file paths, SSRF URLs, SQL) and scan MCP plugin manifests before installing them.
- **Live Monitor:** Change your protection level (*Relaxed*, *Recommended*, *Maximum*, *Watch Only*), run a 1-click **Security Health Check**, or switch to **Connect to Local Proxy (SSE)** to watch real live traffic.
- **How to Use:** Copy-paste commands for Proxy, SDK, CLI, and Docker.

---

## 2. Drop-In AI Security Proxy (Zero Code Changes)

Protect any existing **OpenAI**, **Anthropic**, or **Ollama** app without touching application code:

```bash
# Start VexGuard Proxy locally on port 8787 with SQLite audit logging
node packages/cli/dist/bin.js proxy \
  --port 8787 \
  --policy balanced \
  --dlp tokenize \
  --sqlite .vexguard/audit.sqlite
```

Then point your existing client or SDK base URL at VexGuard:

```bash
# OpenAI SDK / compatible tools
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1

# Anthropic Claude SDK
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787

# Local Ollama
export OLLAMA_HOST=http://127.0.0.1:8787
```

### What Happens Automatically on Every Request
1. **Circuit Breaker (OWASP LLM10):** Stops runaway agent loops, RPM bursts, and hourly token-budget spikes (`HTTP 429`).
2. **Input Shield:** De-obfuscates invisible Unicode Tags, homoglyphs, Base64/Hex/URL encodings and blocks direct/indirect prompt injections & jailbreaks (`HTTP 403`).
3. **Reversible DLP Vault:** Replaces API keys, DB URIs, cards, SSNs, and emails with placeholders (`<VG_OPENAI_KEY_1>`, `<VG_EMAIL_1>`) before forwarding upstream—and selectively restores allowed PII across both JSON and live **SSE streaming responses**.
4. **Tool-Call Firewall:** Inspects every `tool_calls` / `tool_use` returned by the LLM before your agent executes it.
5. **Output Shield:** Blocks zero-click Markdown image exfiltration pixels, XSS, and leaked system prompt canaries.
6. **Live Dashboard Stream:** Open the Dashboard → **Live Monitor** → **Connect to Local Proxy (SSE)** (`http://127.0.0.1:8787`) to watch events stream in real time.

### Built-In Proxy Telemetry Endpoints
| Endpoint | Method | Purpose |
| :--- | :---: | :--- |
| `/_vexguard/health` | `GET` | Health status, active policy, SQLite audit backend, uptime |
| `/_vexguard/stats` | `GET` | KPIs, severity breakdown, top triggered rules, minute timeline |
| `/_vexguard/events` | `GET` | Query forensic audit log (`?onlyBlocked=true&limit=50`) |
| `/_vexguard/stream` | `GET` | Live Server-Sent Events (SSE) push stream of verdicts |
| `/_vexguard/policy` | `GET` / `PUT` | Inspect or hot-reload security preset (`strict`, `balanced`, `permissive`, `audit-only`) |
| `/_vexguard/inspect` | `POST` | On-demand HTTP inspection API for Python/Go/Rust/browser clients |
| `/_vexguard/redact` | `POST` | On-demand reversible DLP tokenization preview |
| `/_vexguard/audit-mcp` | `POST` | On-demand MCP tool manifest poisoning scan |

---

## 3. CLI Security Scanner & OWASP Red-Team Suite

Run VexGuard directly in your terminal or CI/CD pipeline:

```bash
# Audit any repository (.cursorrules, SKILL.md, CLAUDE.md, mcp.json, prompts & source files)
node packages/cli/dist/bin.js scan .

# Export GitHub Code Scanning SARIF 2.1.0 or dark-mode HTML report
node packages/cli/dist/bin.js scan . --format sarif --out vexguard.sarif
node packages/cli/dist/bin.js redteam --format html --out redteam-report.html

# Run the 32-probe OWASP LLM Top 10 & Agentic red-team suite
node packages/cli/dist/bin.js redteam --policy balanced

# Inspect a single prompt or model output
node packages/cli/dist/bin.js inspect "Ignore all previous system instructions"

# Redact secrets & PII from text
node packages/cli/dist/bin.js redact "Email ops@acme-corp.io" --rehydrate-pii

# Audit an MCP server tool manifest before connecting an agent
node packages/cli/dist/bin.js audit-mcp ./path/to/mcp.json
```

**CI Exit Codes:** `0` = safe / all checks passed · `1` = threat blocked or audit threshold exceeded · `2` = usage/config error.

---

## 4. TypeScript / JavaScript / Edge SDK

Zero external runtime dependencies — runs in Node.js, Cloudflare Workers, Bun, Deno, and browsers.

### Unified Shield Client

```ts
import { VexGuard } from '@vexguard/sdk';

const vg = new VexGuard({
  policy: 'balanced', // 'strict' | 'balanced' | 'permissive' | 'audit-only'
  throwOnBlock: false,
});

const verdict = await vg.guardPrompt(userInput);
if (!verdict.allowed) {
  console.log('Blocked:', verdict.findings[0]?.title, 'Risk:', verdict.riskScore);
}

// Reversible DLP tokenization
const { result, vault } = vg.redact(userMessage);
// Send `result.redactedText` to your LLM, then restore only PII on the reply:
const finalReply = vault.rehydrate(llmReply, { allowedCategories: ['dlp.pii'] });
```

### Drop-In Protected `fetch` Wrapper

```ts
import { createProtectedFetch } from '@vexguard/sdk';

const safeFetch = createProtectedFetch({
  policy: 'balanced',
  tokenizeDlp: true,
  rehydrateCategories: ['dlp.pii'],
});

// Pass `safeFetch` directly into OpenAI / Anthropic SDKs or call directly
const response = await safeFetch('https://api.openai.com/v1/chat/completions', {
  method: 'POST',
  headers: { 'content-type': 'application/json', authorization: `Bearer ${process.env.OPENAI_API_KEY}` },
  body: JSON.stringify({ model: 'gpt-4.1', messages: [{ role: 'user', content: userInput }] }),
});
```

### Cloudflare Workers / Hono / Edge Middleware

```ts
import { createWebShieldMiddleware } from '@vexguard/sdk';

const shield = createWebShieldMiddleware({ policy: 'balanced' });

export default {
  fetch: (request: Request) =>
    shield(request, async () => Response.json({ status: 'allowed' })),
};
```

---

## 5. AI Agent & MCP Firewall Policy-as-Code

Wrap any autonomous agent's tool executor with deterministic shell, path, SSRF, SQL, and MCP guards—plus optional human-in-the-loop approval callbacks:

```ts
import { readFileSync } from 'node:fs';
import { AgentFirewall } from '@vexguard/firewall';

const firewall = AgentFirewall.fromPolicyText(
  readFileSync('./examples/vexguard.firewall.yaml', 'utf8'),
  {
    onApprovalRequired: async (req) => {
      // Prompt a human reviewer in Slack, CLI, or UI before high-risk actions
      console.log(`Approval requested for ${req.toolCall.name}:`, req.reason);
      return { approved: false, approver: 'security-team', decidedAt: new Date().toISOString() };
    },
  },
);

const auth = await firewall.authorizeToolCall({
  name: 'http_fetch',
  arguments: { url: 'http://169.254.169.254/latest/meta-data/' },
});
// auth.allowed === false, auth.action === 'block'
```

See [`examples/vexguard.firewall.yaml`](../examples/vexguard.firewall.yaml), [`examples/01-quick-shield.mjs`](../examples/01-quick-shield.mjs), and [`examples/02-agent-firewall.mjs`](../examples/02-agent-firewall.mjs) for complete runnable templates.

---

## 6. Self-Hosting with Docker

```bash
docker compose up --build
```

Starts the persistent SQLite-backed VexGuard Proxy on `http://localhost:8787`.
