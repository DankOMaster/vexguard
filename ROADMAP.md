# VexGuard Engineering Roadmap

VexGuard is built deliberately across **7 structured phases**, each verified with strict TypeScript types, unit tests, and adversarial security test vectors.

- [x] **Phase 1 — Foundation & Core Runtime (`@vexguard/core`)**
  - Monorepo workspace & strict TypeScript/Vitest harness
  - OWASP LLM Top 10 (2025) & Agentic AI threat taxonomy
  - Adversarial text normalizer & de-obfuscator (Unicode Tag smuggling, Bidi overrides, zero-width stripping, homoglyphs, Base64/Hex/URL/HTML entity decoding)
  - Policy-as-code schema, presets (`strict`, `balanced`, `permissive`, `audit-only`), suppression/allowlist rules
  - Multi-signal risk scoring with evasion-escalation & deterministic verdict precedence
  - Pluggable `VexGuardEngine` pipeline with stage filtering, timeouts, fail-open/fail-closed fault handling, span deduplication, and lifecycle event hooks
- [x] **Phase 2 — Detection Analyzers & Reversible DLP Vault (`@vexguard/analyzers`)**
  - Direct & indirect prompt injection analyzers (structural, intent, trust-boundary aware)
  - Jailbreak & system-prompt extraction detectors
  - 40+ Secret & PII detectors (with entropy & checksum validation like Luhn) + reversible tokenization vault
  - Output safety analyzer (Markdown image/link exfiltration, XSS, insecure code sinks, slopsquatted packages)
- [x] **Phase 3 — AI Agent & MCP Tool-Call Firewall (`@vexguard/firewall`)**
  - YAML/JSON policy loader & schema validator
  - MCP tool description poisoning scanner
  - Shell command chain, path traversal, SSRF/private-IP, and SQL mutation guards
  - Human-in-the-loop approval gate interface
- [x] **Phase 4 — Drop-In Streaming Security Proxy & Audit Store (`@vexguard/proxy`)**
  - OpenAI, Anthropic, and Ollama-compatible HTTP & SSE streaming proxy
  - SQLite (`node:sqlite`) forensic audit log & incident queries
  - Token/cost/rate/loop circuit breakers
  - Live SSE event stream for the dashboard
- [x] **Phase 5 — CLI & Automated OWASP Red-Team Suite (`@vexguard/redteam`, `@vexguard/cli`)**
  - Static auditor for prompts, repos, `.cursorrules`, `SKILL.md`, and MCP configs
  - Live red-team probe suite mapped to OWASP LLM Top 10 & Agentic AI
  - SARIF, HTML, Markdown, and JSON report generators
- [x] **Phase 6 — Live Web Security Control Center (`apps/dashboard`)**
  - Real-time threat monitor, interactive playground, visual policy builder, forensic trace viewer, red-team UI
- [x] **Phase 7 — SDKs, Precision/Recall Benchmarks & Release Polish (`@vexguard/sdk`, `benchmarks/`)**
  - Client wrappers & server middleware (Node, Edge/Cloudflare Workers)
  - Precision, recall, F1, false-positive rate, and p95 latency benchmark suite
  - Full documentation, Docker/Cloudflare deployment templates, and examples
