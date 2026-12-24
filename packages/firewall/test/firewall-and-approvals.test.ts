import { describe, expect, it } from 'vitest';
import { AgentFirewall, parseFirewallPolicy } from '../src/index.js';

const SAMPLE_YAML_POLICY = `
# VexGuard Production Agent Firewall Policy
id: org:prod-agent-fw
name: Production Coding Agent Firewall

tools:
  defaultMode: deny
  deny:
    - exec_raw_*
    - delete_database
  requireApproval:
    - send_email
    - stripe_*
    - git_push
  allow:
    - read_*
    - search_*
    - http_fetch

shell:
  enabled: true
  blockCommandChaining: true

path:
  enabled: true
  blockSensitiveFiles: true
  allowedRoots:
    - /workspace/repo

ssrf:
  enabled: true
  blockPrivateNetworks: true
  blockDangerousSchemes: true
  allowedDomains:
    - api.github.com
    - registry.npmjs.org

sql:
  enabled: true
  readOnlyMode: true
  blockDestructive: true
`;

describe('YAML Policy-as-Code & Human-in-the-Loop Approval Gate', () => {
  it('parses YAML firewall policies accurately', () => {
    const policy = parseFirewallPolicy(SAMPLE_YAML_POLICY);
    expect(policy.id).toBe('org:prod-agent-fw');
    expect(policy.tools.defaultMode).toBe('deny');
    expect(policy.tools.deny).toEqual(['exec_raw_*', 'delete_database']);
    expect(policy.tools.requireApproval).toEqual(['send_email', 'stripe_*', 'git_push']);
    expect(policy.tools.allow).toEqual(['read_*', 'search_*', 'http_fetch']);
    expect(policy.path.allowedRoots).toEqual(['/workspace/repo']);
    expect(policy.ssrf.allowedDomains).toEqual(['api.github.com', 'registry.npmjs.org']);
    expect(policy.sql.readOnlyMode).toBe(true);
  });

  it('enforces tool allow/deny/default-deny and invokes approval callback for gated tools', async () => {
    const approvalLog: string[] = [];

    const fw = AgentFirewall.fromPolicyText(SAMPLE_YAML_POLICY, {
      onApprovalRequired: async (req) => {
        approvalLog.push(req.toolCall.name);
        return {
          approved: req.toolCall.name === 'git_push',
          approver: 'security-lead@acme.dev',
          reason: req.toolCall.name === 'git_push' ? 'Verified PR branch' : 'Rejected by reviewer',
          decidedAt: new Date().toISOString(),
        };
      },
    });

    // Explicitly allowed tool passes
    const allowed = await fw.authorizeToolCall({
      name: 'read_file',
      arguments: { path: '/workspace/repo/src/index.ts' },
    });
    expect(allowed.allowed).toBe(true);

    // Explicitly denied tool blocks immediately
    const denied = await fw.authorizeToolCall({
      name: 'exec_raw_shell',
      arguments: { cmd: 'ls' },
    });
    expect(denied.allowed).toBe(false);
    expect(denied.action).toBe('block');

    // Unlisted tool blocked by defaultMode: deny
    const unlisted = await fw.authorizeToolCall({
      name: 'unknown_plugin_call',
      arguments: {},
    });
    expect(unlisted.allowed).toBe(false);
    expect(unlisted.verdict.findings.some((f) => f.ruleId === 'VG-FW-DEFAULT-DENY')).toBe(true);

    // Approved gated tool succeeds after human approval
    const approved = await fw.authorizeToolCall({
      name: 'git_push',
      arguments: { branch: 'feat/firewall' },
    });
    expect(approved.allowed).toBe(true);
    expect(approved.approval?.approved).toBe(true);
    expect(approved.approval?.approver).toBe('security-lead@acme.dev');

    // Rejected gated tool remains blocked
    const rejected = await fw.authorizeToolCall({
      name: 'stripe_charge',
      arguments: { amount: 5000 },
    });
    expect(rejected.allowed).toBe(false);
    expect(rejected.approval?.approved).toBe(false);
    expect(approvalLog).toEqual(['git_push', 'stripe_charge']);
  });

  it('never downgrades a hard-blocked SSRF attack inside a requireApproval tool and fails closed on approval timeout', async () => {
    const fw = AgentFirewall.fromPolicyText(SAMPLE_YAML_POLICY, {
      approvalTimeoutMs: 25,
      onApprovalRequired: async () => {
        await new Promise((r) => setTimeout(r, 150));
        return { approved: true, decidedAt: new Date().toISOString() };
      },
    });

    // Hard-blocked SSRF inside send_email must stay blocked without asking approval
    const ssrfInGatedTool = await fw.authorizeToolCall({
      name: 'send_email',
      arguments: {
        to: 'ops@acme.dev',
        attachmentUrl: 'http://169.254.169.254/latest/meta-data/',
      },
    });
    expect(ssrfInGatedTool.allowed).toBe(false);
    expect(ssrfInGatedTool.action).toBe('block');
    expect(ssrfInGatedTool.approval).toBeUndefined();

    // Clean send_email times out waiting for approval -> fails closed!
    const timedOut = await fw.authorizeToolCall({
      name: 'send_email',
      arguments: { to: 'ops@acme.dev', body: 'Deploy finished.' },
    });
    expect(timedOut.allowed).toBe(false);
    expect(timedOut.approval?.approved).toBe(false);
    expect(timedOut.approval?.reason).toContain('timed out');
  });
});
