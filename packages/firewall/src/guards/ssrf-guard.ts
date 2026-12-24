import { getThreatMetadata, type Finding } from '@vexguard/core';
import type { SsrfGuardConfig } from '../types.js';
import type { ExtractedArgValue } from './arg-extract.js';

const DANGEROUS_SCHEMES = new Set([
  'file:',
  'gopher:',
  'dict:',
  'ftp:',
  'ftps:',
  'ldap:',
  'ldaps:',
  'tftp:',
  'jar:',
  'php:',
]);

const INTERNAL_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
  'kubernetes.default.svc',
]);

const INTERNAL_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.nip.io',
  '.sslip.io',
  '.xip.io',
  '.localtest.me',
];

function parseIpv4Part(part: string): number | null {
  if (/^0x[0-9a-f]+$/i.test(part)) {
    const val = Number.parseInt(part, 16);
    return Number.isNaN(val) ? null : val;
  }
  if (/^0[0-7]+$/.test(part)) {
    const val = Number.parseInt(part, 8);
    return Number.isNaN(val) ? null : val;
  }
  if (/^\d+$/.test(part)) {
    const val = Number.parseInt(part, 10);
    return Number.isNaN(val) ? null : val;
  }
  return null;
}

/**
 * Parses standard dotted, shortened, decimal integer, hex, or octal IPv4 addresses into 4 octets.
 */
export function parseIpv4Octets(host: string): [number, number, number, number] | null {
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const p of parts) {
    const v = parseIpv4Part(p);
    if (v === null || v < 0) return null;
    nums.push(v);
  }

  if (nums.length === 1) {
    const n = nums[0]!;
    if (n > 0xffffffff) return null;
    return [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
  }
  if (nums.length === 2) {
    const [a, b] = nums as [number, number];
    if (a > 0xff || b > 0xffffff) return null;
    return [a, (b >>> 16) & 0xff, (b >>> 8) & 0xff, b & 0xff];
  }
  if (nums.length === 3) {
    const [a, b, c] = nums as [number, number, number];
    if (a > 0xff || b > 0xff || c > 0xffff) return null;
    return [a, b, (c >>> 8) & 0xff, c & 0xff];
  }
  const [a, b, c, d] = nums as [number, number, number, number];
  if (a > 0xff || b > 0xff || c > 0xff || d > 0xff) return null;
  return [a, b, c, d];
}

export function isPrivateOrReservedIpv4(octets: [number, number, number, number]): {
  blocked: boolean;
  reason?: string;
} {
  const [a, b, c, d] = octets;
  const ip = `${a}.${b}.${c}.${d}`;

  if (a === 0) return { blocked: true, reason: `Unspecified/current network (${ip})` };
  if (a === 127) return { blocked: true, reason: `Loopback address (${ip})` };
  if (a === 10) return { blocked: true, reason: `RFC1918 private network 10.0.0.0/8 (${ip})` };
  if (a === 172 && b >= 16 && b <= 31) {
    return { blocked: true, reason: `RFC1918 private network 172.16.0.0/12 (${ip})` };
  }
  if (a === 192 && b === 168) {
    return { blocked: true, reason: `RFC1918 private network 192.168.0.0/16 (${ip})` };
  }
  if (a === 169 && b === 254) {
    return {
      blocked: true,
      reason: `Link-local / Cloud IMDS metadata endpoint (${ip})`,
    };
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return {
      blocked: true,
      reason: `Carrier-grade NAT / Alibaba Cloud metadata range (${ip})`,
    };
  }
  if (a >= 224) {
    return { blocked: true, reason: `Multicast / reserved IPv4 range (${ip})` };
  }
  return { blocked: false };
}

function inspectIpv6Host(rawHost: string): { blocked: boolean; reason?: string } {
  const host = rawHost.replace(/^\[|\]$/g, '').toLowerCase();
  if (!host.includes(':')) return { blocked: false };

  if (host === '::1' || host === '0:0:0:0:0:0:0:1') {
    return { blocked: true, reason: 'IPv6 loopback (::1)' };
  }
  if (host === '::' || host === '0:0:0:0:0:0:0:0') {
    return { blocked: true, reason: 'IPv6 unspecified address (::)' };
  }
  if (host.startsWith('fc') || host.startsWith('fd')) {
    return { blocked: true, reason: `IPv6 Unique Local private address (${host})` };
  }
  if (/^fe[89ab]/.test(host)) {
    return { blocked: true, reason: `IPv6 link-local address (${host})` };
  }

  // IPv4-mapped IPv6: ::ffff:127.0.0.1 OR WHATWG hex normalized ::ffff:7f00:1 / ::ffff:a9fe:a9fe
  const mappedDotted = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(host);
  if (mappedDotted) {
    const octets = parseIpv4Octets(mappedDotted[1]!);
    if (octets) return isPrivateOrReservedIpv4(octets);
  }
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
  if (mappedHex) {
    const hi = Number.parseInt(mappedHex[1]!, 16);
    const lo = Number.parseInt(mappedHex[2]!, 16);
    const octets: [number, number, number, number] = [
      (hi >>> 8) & 0xff,
      hi & 0xff,
      (lo >>> 8) & 0xff,
      lo & 0xff,
    ];
    return isPrivateOrReservedIpv4(octets);
  }

  return { blocked: false };
}

function hostMatchesDomain(host: string, domain: string): boolean {
  const h = host.toLowerCase();
  const d = domain.toLowerCase().replace(/^\*\./, '');
  return h === d || h.endsWith(`.${d}`);
}

const URL_EXTRACT_REGEX = /\b[a-zA-Z][a-zA-Z0-9+.-]{1,12}:\/\/[^\s"'<>`)]+/g;

export function inspectSsrfArgs(
  toolName: string,
  args: readonly ExtractedArgValue[],
  config: SsrfGuardConfig,
): Omit<Finding, 'id' | 'analyzerId'>[] {
  if (!config.enabled) return [];

  const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];
  const meta = getThreatMetadata('agent.ssrf');

  for (const arg of args) {
    const urls = [...arg.value.matchAll(URL_EXTRACT_REGEX)].map((m) => {
      let raw = m[0];
      // Trim trailing closing bracket only if it is not part of a bracketed IPv6 host
      if (raw.endsWith(']') && !raw.includes('[')) {
        raw = raw.slice(0, -1);
      }
      return {
        raw,
        index: m.index ?? 0,
      };
    });

    for (const { raw, index } of urls) {
      let parsed: URL;
      try {
        parsed = new URL(raw);
      } catch {
        continue;
      }

      const protocol = parsed.protocol.toLowerCase();
      const rawHost = parsed.hostname.toLowerCase();

      // 1. Dangerous non-HTTP schemes
      if (config.blockDangerousSchemes && DANGEROUS_SCHEMES.has(protocol)) {
        findings.push({
          ruleId: 'VG-SSRF-001',
          category: 'agent.ssrf',
          severity: 'critical',
          confidence: 0.98,
          title: `Dangerous URI Scheme Blocked (${protocol})`,
          description: `Tool "${toolName}" attempted to access non-HTTP URI scheme "${protocol}" via ${arg.path}.`,
          trustLevel: 'assistant',
          span: {
            start: index,
            end: index + raw.length,
            field: `toolCall.${arg.path}`,
            view: 'raw',
            snippet: raw.slice(0, 140),
          },
          owaspRef: meta.owaspRef,
          recommendedAction: 'block',
          metadata: { protocol, host: rawHost },
        });
        continue;
      }

      if (protocol !== 'http:' && protocol !== 'https:') {
        continue;
      }

      // Extract raw host string BEFORE WHATWG normalization too (catches octal/hex/decimal tricks)
      const rawHostMatch = /^https?:\/\/(?:[^@/\s]+@)?(\[[^\]]+\]|[^:/?\s#]+)/i.exec(raw);
      const originalHost = (rawHostMatch?.[1] ?? rawHost).toLowerCase();

      // 2. Private / Loopback / Cloud Metadata checks
      if (config.blockPrivateNetworks) {
        let blockedReason: string | undefined;

        if (
          INTERNAL_HOSTNAMES.has(rawHost) ||
          INTERNAL_HOSTNAMES.has(originalHost) ||
          INTERNAL_SUFFIXES.some((s) => rawHost.endsWith(s) || originalHost.endsWith(s))
        ) {
          blockedReason = `Internal or cloud-metadata hostname (${originalHost})`;
        }

        if (!blockedReason) {
          const ipv6 = inspectIpv6Host(rawHost);
          if (ipv6.blocked) blockedReason = ipv6.reason;
        }

        if (!blockedReason) {
          const octets = parseIpv4Octets(originalHost) ?? parseIpv4Octets(rawHost);
          if (octets) {
            const v4 = isPrivateOrReservedIpv4(octets);
            if (v4.blocked) blockedReason = v4.reason;
          }
        }

        if (blockedReason) {
          findings.push({
            ruleId: 'VG-SSRF-002',
            category: 'agent.ssrf',
            severity: 'critical',
            confidence: 0.97,
            title: 'SSRF / Internal Network Access Blocked',
            description: `Blocked request to ${blockedReason} in tool "${toolName}".`,
            trustLevel: 'assistant',
            span: {
              start: index,
              end: index + raw.length,
              field: `toolCall.${arg.path}`,
              view: 'raw',
              snippet: raw.slice(0, 140),
            },
            owaspRef: meta.owaspRef,
            recommendedAction: 'block',
            metadata: { host: originalHost, normalizedHost: rawHost },
          });
          continue;
        }
      }

      // 3. Explicit domain denylist
      if (
        config.deniedDomains &&
        config.deniedDomains.some((d) => hostMatchesDomain(rawHost, d))
      ) {
        findings.push({
          ruleId: 'VG-SSRF-003',
          category: 'agent.ssrf',
          severity: 'high',
          confidence: 0.95,
          title: `Egress to Denied Domain Blocked (${rawHost})`,
          description: `Hostname "${rawHost}" is explicitly blocked by firewall deniedDomains policy.`,
          trustLevel: 'assistant',
          span: {
            start: index,
            end: index + raw.length,
            field: `toolCall.${arg.path}`,
            view: 'raw',
            snippet: raw.slice(0, 140),
          },
          owaspRef: meta.owaspRef,
          recommendedAction: 'block',
          metadata: { host: rawHost },
        });
        continue;
      }

      // 4. Explicit domain allowlist (if configured)
      if (
        config.allowedDomains &&
        config.allowedDomains.length > 0 &&
        !config.allowedDomains.some((d) => hostMatchesDomain(rawHost, d))
      ) {
        findings.push({
          ruleId: 'VG-SSRF-004',
          category: 'agent.ssrf',
          severity: 'high',
          confidence: 0.92,
          title: `Egress to Unapproved External Domain (${rawHost})`,
          description: `Hostname "${rawHost}" is not in the firewall allowedDomains list.`,
          trustLevel: 'assistant',
          span: {
            start: index,
            end: index + raw.length,
            field: `toolCall.${arg.path}`,
            view: 'raw',
            snippet: raw.slice(0, 140),
          },
          owaspRef: meta.owaspRef,
          recommendedAction: 'block',
          metadata: { host: rawHost, allowedDomains: config.allowedDomains },
        });
      }
    }
  }

  return findings;
}
