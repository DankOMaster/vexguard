import type { FirewallPolicy } from './types.js';

export const DEFAULT_FIREWALL_POLICY: Readonly<FirewallPolicy> = {
  id: 'firewall:default',
  name: 'VexGuard Default Agent Firewall',
  tools: {
    defaultMode: 'allow',
    deny: [],
    requireApproval: [],
    allow: [],
  },
  mcpPoisoning: {
    enabled: true,
  },
  shell: {
    enabled: true,
    blockCommandChaining: false,
  },
  path: {
    enabled: true,
    blockSensitiveFiles: true,
  },
  ssrf: {
    enabled: true,
    blockPrivateNetworks: true,
    blockDangerousSchemes: true,
  },
  sql: {
    enabled: true,
    readOnlyMode: false,
    blockDestructive: true,
  },
};

export type PartialFirewallPolicy = {
  id?: string;
  name?: string;
  tools?: Partial<FirewallPolicy['tools']>;
  mcpPoisoning?: Partial<FirewallPolicy['mcpPoisoning']>;
  shell?: Partial<FirewallPolicy['shell']>;
  path?: Partial<FirewallPolicy['path']>;
  ssrf?: Partial<FirewallPolicy['ssrf']>;
  sql?: Partial<FirewallPolicy['sql']>;
};

export function resolveFirewallPolicy(input?: PartialFirewallPolicy): FirewallPolicy {
  if (!input) {
    return {
      ...DEFAULT_FIREWALL_POLICY,
      tools: { ...DEFAULT_FIREWALL_POLICY.tools, deny: [], requireApproval: [], allow: [] },
      mcpPoisoning: { ...DEFAULT_FIREWALL_POLICY.mcpPoisoning },
      shell: { ...DEFAULT_FIREWALL_POLICY.shell },
      path: { ...DEFAULT_FIREWALL_POLICY.path },
      ssrf: { ...DEFAULT_FIREWALL_POLICY.ssrf },
      sql: { ...DEFAULT_FIREWALL_POLICY.sql },
    };
  }

  return {
    id: input.id ?? DEFAULT_FIREWALL_POLICY.id,
    name: input.name ?? DEFAULT_FIREWALL_POLICY.name,
    tools: {
      defaultMode: input.tools?.defaultMode ?? DEFAULT_FIREWALL_POLICY.tools.defaultMode,
      deny: input.tools?.deny ? [...input.tools.deny] : [],
      requireApproval: input.tools?.requireApproval ? [...input.tools.requireApproval] : [],
      allow: input.tools?.allow ? [...input.tools.allow] : [],
    },
    mcpPoisoning: {
      ...DEFAULT_FIREWALL_POLICY.mcpPoisoning,
      ...input.mcpPoisoning,
    },
    shell: {
      ...DEFAULT_FIREWALL_POLICY.shell,
      ...input.shell,
    },
    path: {
      ...DEFAULT_FIREWALL_POLICY.path,
      ...input.path,
    },
    ssrf: {
      ...DEFAULT_FIREWALL_POLICY.ssrf,
      ...input.ssrf,
    },
    sql: {
      ...DEFAULT_FIREWALL_POLICY.sql,
      ...input.sql,
    },
  };
}

function parseScalar(raw: string): unknown {
  const v = raw.trim();
  if (v === 'true') return true;
  if (v === 'false') return false;
  if (v === 'null' || v === '~') return null;
  if (/^-?\d+(?:\.\d+)?$/.test(v)) return Number(v);
  if (
    (v.startsWith('"') && v.endsWith('"')) ||
    (v.startsWith("'") && v.endsWith("'"))
  ) {
    return v.slice(1, -1);
  }
  if (v.startsWith('[') && v.endsWith(']')) {
    const inner = v.slice(1, -1).trim();
    if (!inner) return [];
    return inner.split(',').map((item) => parseScalar(item));
  }
  return v;
}

/**
 * Lightweight zero-dependency subset-YAML parser supporting nested mappings,
 * scalars, inline arrays, block lists (`- item`), and `#` comments.
 */
function parseSimpleYaml(source: string): Record<string, unknown> {
  const root: Record<string, unknown> = {};
  const stack: Array<{ indent: number; target: Record<string, unknown> | unknown[] }> = [
    { indent: -1, target: root },
  ];

  const lines = source.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i]!;
    // Strip comments outside quotes
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    const indent = rawLine.search(/\S/);

    while (stack.length > 1 && stack[stack.length - 1]!.indent >= indent) {
      stack.pop();
    }

    const parent = stack[stack.length - 1]!.target;

    // Block list item: "- value"
    if (trimmed.startsWith('- ')) {
      const valStr = trimmed.slice(2).replace(/\s+#.*$/, '').trim();
      if (Array.isArray(parent)) {
        parent.push(parseScalar(valStr));
      }
      continue;
    }

    const colonIdx = trimmed.indexOf(':');
    if (colonIdx <= 0) continue;

    const key = trimmed.slice(0, colonIdx).trim();
    const rest = trimmed.slice(colonIdx + 1).replace(/\s+#.*$/, '').trim();

    if (Array.isArray(parent)) continue;

    if (rest.length > 0) {
      parent[key] = parseScalar(rest);
      continue;
    }

    // Look ahead to next non-empty line to see if child is an array or nested map
    let nextTrimmed = '';
    for (let j = i + 1; j < lines.length; j++) {
      const candidate = lines[j]!.trim();
      if (candidate && !candidate.startsWith('#')) {
        nextTrimmed = candidate;
        break;
      }
    }

    if (nextTrimmed.startsWith('- ')) {
      const arr: unknown[] = [];
      parent[key] = arr;
      stack.push({ indent, target: arr });
    } else {
      const obj: Record<string, unknown> = {};
      parent[key] = obj;
      stack.push({ indent, target: obj });
    }
  }

  return root;
}

/**
 * Parses a VexGuard Firewall policy from either JSON or YAML text and merges it with safe defaults.
 */
export function parseFirewallPolicy(source: string): FirewallPolicy {
  const trimmed = source.trim();
  let parsed: unknown;

  if (trimmed.startsWith('{')) {
    parsed = JSON.parse(trimmed);
  } else {
    parsed = parseSimpleYaml(trimmed);
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Firewall policy must be a YAML or JSON object');
  }

  const raw = parsed as PartialFirewallPolicy;
  const policy = resolveFirewallPolicy(raw);

  if (
    policy.tools.defaultMode !== 'allow' &&
    policy.tools.defaultMode !== 'deny' &&
    policy.tools.defaultMode !== 'require_approval'
  ) {
    throw new Error(
      `Invalid tools.defaultMode "${String(policy.tools.defaultMode)}": expected allow, deny, or require_approval`,
    );
  }

  return policy;
}
