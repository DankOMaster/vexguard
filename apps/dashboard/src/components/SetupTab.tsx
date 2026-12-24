import { useState } from 'react';
import { CheckIcon, CopyIcon, TerminalIcon } from './Icons.js';

interface SnippetBlock {
  id: string;
  step: string;
  title: string;
  summary: string;
  code: string;
}

const GUIDES: readonly SnippetBlock[] = [
  {
    id: 'proxy',
    step: 'OPTION 1 · EASIEST (ZERO CODE CHANGES)',
    title: 'Drop-In AI Security Proxy (OpenAI, Anthropic & Ollama)',
    summary:
      'Start VexGuard locally and point your existing app or SDK base URL at port 8787. Every prompt, stream, secret, and agent tool call is protected automatically.',
    code: `# 1. Start the VexGuard Security Proxy with SQLite audit logging
node packages/cli/dist/bin.js proxy --port 8787 --sqlite .vexguard/audit.sqlite

# 2. Point any OpenAI / Anthropic / Ollama app at VexGuard
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787`,
  },
  {
    id: 'sdk',
    step: 'OPTION 2 · IN-APP TYPESCRIPT / EDGE SDK',
    title: 'Embed VexGuard in Node.js, Cloudflare Workers, or Browser',
    summary:
      'Zero external runtime dependencies. Shield prompts, mask secrets with reversible tokenization, and guard AI agent tools directly in your code.',
    code: `import { VexGuard, guardToolExecutor } from '@vexguard/sdk';

const vg = new VexGuard({ policy: 'balanced' });

// Block prompt injections before calling an LLM
const check = await vg.guardPrompt(userInput);
if (!check.allowed) throw new Error(check.findings[0]?.title);

// Protect AI agent tools (shell, files, URLs, SQL)
const safeTool = guardToolExecutor(myToolRunner, {
  firewallPolicy: {
    path: { enabled: true, allowedRoots: ['/workspace/app'], blockSensitiveFiles: true },
    ssrf: { enabled: true, blockPrivateNetworks: true, blockDangerousSchemes: true },
  },
});`,
  },
  {
    id: 'cli',
    step: 'OPTION 3 · TERMINAL & GITHUB ACTIONS CI',
    title: 'Audit Repos, .cursorrules, SKILL.md, mcp.json & Run Red-Team Probes',
    summary:
      'Scan your codebase for hidden prompt injections, poisoned MCP configs, or leaked API keys — and export GitHub Security SARIF or dark-mode HTML reports.',
    code: `# Scan your project (including .cursorrules, SKILL.md, mcp.json)
node packages/cli/dist/bin.js scan .

# Run the 32-probe OWASP LLM Top 10 & Agentic red-team suite
node packages/cli/dist/bin.js redteam --format html --out security-report.html

# Audit an MCP server tool manifest before installing it
node packages/cli/dist/bin.js audit-mcp ./mcp.json`,
  },
  {
    id: 'docker',
    step: 'OPTION 4 · SELF-HOST WITH DOCKER',
    title: 'Run VexGuard Proxy in One Docker Command',
    summary:
      'Launch the persistent SQLite-backed VexGuard gateway in a container for teams and production clusters.',
    code: `git clone https://github.com/DankOMaster/vexguard.git
cd vexguard
docker compose up --build`,
  },
];

export function SetupTab() {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copySnippet = async (id: string, code: string) => {
    try {
      await navigator.clipboard.writeText(code);
      setCopiedId(id);
      setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1800);
    } catch {
      // ignore if clipboard blocked
    }
  };

  return (
    <>
      <section className="hero-head">
        <div>
          <div className="hero-kicker">
            <TerminalIcon size={13} />
            <span>STEP-BY-STEP INTEGRATION GUIDE</span>
          </div>
          <h1 className="hero-title">How to Use VexGuard in Your Own Projects</h1>
          <p className="hero-sub">
            Pick whichever workflow fits your stack — zero-code drop-in proxy, embedded TypeScript
            SDK, CLI security scanner, or self-hosted Docker container.
          </p>
        </div>
      </section>

      <section className="grid-2">
        {GUIDES.map((g) => (
          <article key={g.id} className="surface">
            <div className="pane-head">
              <span className="pane-label" style={{ color: 'var(--emerald)' }}>
                {g.step}
              </span>
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                onClick={() => void copySnippet(g.id, g.code)}
              >
                {copiedId === g.id ? <CheckIcon /> : <CopyIcon />}
                <span>{copiedId === g.id ? 'Copied' : 'Copy'}</span>
              </button>
            </div>
            <h2 style={{ margin: 0, fontSize: 17, fontWeight: 700, color: '#ffffff' }}>
              {g.title}
            </h2>
            <p style={{ margin: 0, fontSize: 13.5, color: 'var(--text-secondary)', lineHeight: 1.55 }}>
              {g.summary}
            </p>
            <pre className="code-block" style={{ margin: 0 }}>
              {g.code}
            </pre>
          </article>
        ))}
      </section>
    </>
  );
}
