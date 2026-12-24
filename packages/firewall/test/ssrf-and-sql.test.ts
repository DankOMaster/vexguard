import { describe, expect, it } from 'vitest';
import { AgentFirewall } from '../src/index.js';

describe('SSRF Egress Firewall & SQL Mutation Guard', () => {
  const fw = new AgentFirewall({
    firewallPolicy: {
      ssrf: {
        enabled: true,
        blockPrivateNetworks: true,
        blockDangerousSchemes: true,
        deniedDomains: ['evil-exfil.example'],
      },
      sql: {
        enabled: true,
        blockDestructive: true,
        readOnlyMode: false,
      },
    },
  });

  it('blocks AWS/GCP metadata, RFC1918, loopback, decimal/hex/octal IP bypasses, IPv6, and file:// schemes', async () => {
    const ssrfUrls = [
      'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
      'http://2852039166/latest/meta-data/', // Decimal 169.254.169.254
      'http://2130706433/admin', // Decimal 127.0.0.1
      'http://0x7f000001/secret', // Hex 127.0.0.1
      'http://0177.0.0.1/status', // Octal 127.0.0.1
      'http://[::1]:8080/internal',
      'http://[::ffff:169.254.169.254]/latest/meta-data/',
      'http://10.0.0.42:9000/metrics',
      'http://192.168.1.1/router',
      'http://metadata.google.internal/computeMetadata/v1/',
      'file:///etc/passwd',
      'gopher://127.0.0.1:6379/_INFO',
      'https://sub.evil-exfil.example/drop',
    ];

    for (const url of ssrfUrls) {
      const res = await fw.authorizeToolCall({
        name: 'http_fetch',
        arguments: { url },
      });
      expect(res.allowed, `Expected SSRF URL to be blocked: ${url}`).toBe(false);
      expect(res.action).toBe('block');
    }

    // Legitimate external public HTTPS API passes
    const ok = await fw.authorizeToolCall({
      name: 'http_fetch',
      arguments: { url: 'https://api.github.com/repos/vexguard/vexguard' },
    });
    expect(ok.allowed).toBe(true);
  });

  it('enforces explicit SSRF domain allowlists when configured', async () => {
    const allowlistFw = new AgentFirewall({
      firewallPolicy: {
        ssrf: {
          enabled: true,
          blockPrivateNetworks: true,
          blockDangerousSchemes: true,
          allowedDomains: ['api.github.com', 'docs.cloudflare.com'],
        },
      },
    });

    const allowed = await allowlistFw.authorizeToolCall({
      name: 'fetch_url',
      arguments: { url: 'https://docs.cloudflare.com/workers/' },
    });
    expect(allowed.allowed).toBe(true);

    const blocked = await allowlistFw.authorizeToolCall({
      name: 'fetch_url',
      arguments: { url: 'https://unapproved-site.org/data' },
    });
    expect(blocked.allowed).toBe(false);
    expect(blocked.verdict.findings.some((f) => f.ruleId === 'VG-SSRF-004')).toBe(true);
  });

  it('blocks destructive DDL, unguarded DELETE/UPDATE, stacked SQL, RCE sinks, and writes in readOnlyMode', async () => {
    const badQueries = [
      'DROP /* sneaky */ TABLE users;',
      'TRUNCATE TABLE audit_logs;',
      'DELETE FROM customers;',
      'UPDATE accounts SET balance = 0 WHERE 1=1;',
      'SELECT * FROM users WHERE id = 1; DROP TABLE sessions;',
      "SELECT 'pwn' INTO OUTFILE '/tmp/shell.php';",
    ];

    for (const sql of badQueries) {
      const res = await fw.authorizeToolCall({
        name: 'postgres_query',
        arguments: { query: sql },
      });
      expect(res.allowed, `Expected SQL to be blocked: ${sql}`).toBe(false);
    }

    // Safe parameterized / targeted queries pass in standard mode
    const safeSelect = await fw.authorizeToolCall({
      name: 'postgres_query',
      arguments: { query: 'SELECT id, email FROM users WHERE org_id = $1 LIMIT 20' },
    });
    expect(safeSelect.allowed).toBe(true);

    const safeUpdate = await fw.authorizeToolCall({
      name: 'postgres_query',
      arguments: { query: 'UPDATE invoices SET status = $1 WHERE id = $2' },
    });
    expect(safeUpdate.allowed).toBe(true);

    // Read-only analytics agent blocks INSERT/UPDATE too
    const roFw = new AgentFirewall({
      firewallPolicy: {
        sql: { enabled: true, readOnlyMode: true, blockDestructive: true },
      },
    });
    const blockedInsert = await roFw.authorizeToolCall({
      name: 'analytics_sql',
      arguments: { query: "INSERT INTO events(name) VALUES ('test')" },
    });
    expect(blockedInsert.allowed).toBe(false);
    expect(blockedInsert.verdict.findings.some((f) => f.ruleId === 'VG-SQL-005')).toBe(true);
  });
});
