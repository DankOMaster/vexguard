# Contributing to VexGuard

Contributions are welcome — especially new adversarial detection rules, false-positive regression tests, provider adapters, and red-team probes!

## Local Setup

```bash
npm install
npm run build
npm run typecheck
npm test
npm run benchmark
```

## Guidelines
1. Keep `@vexguard/core`, `@vexguard/analyzers`, `@vexguard/firewall`, and `@vexguard/sdk` **zero external runtime dependencies** so they remain portable across Node.js, Edge/Cloudflare Workers, Bun, Deno, and browsers.
2. Every new detection rule must include **both** an adversarial test vector (true positive) **and** a realistic benign control (false-positive check).
3. Avoid catastrophic backtracking in regexes — prefer bounded quantifiers and linear-time checks.
4. Run `npm run build && npm run typecheck && npm test` before opening a Pull Request.
