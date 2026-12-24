export interface ExtractedArgValue {
  /** Dotted key path, e.g. "arguments.cmd" or "arguments.files[0]" */
  path: string;
  /** Leaf key name, e.g. "cmd" */
  key: string;
  value: string;
}

/**
 * Parses a ToolCallPayload's arguments (object or JSON string) and recursively
 * extracts all string leaf values with their dotted key paths.
 */
export function extractStringArgs(
  rawArgs: Record<string, unknown> | string,
  maxDepth = 8,
): ExtractedArgValue[] {
  let root: unknown = rawArgs;
  if (typeof rawArgs === 'string') {
    const trimmed = rawArgs.trim();
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        root = JSON.parse(trimmed);
      } catch {
        return [{ path: 'arguments', key: 'arguments', value: rawArgs }];
      }
    } else {
      return [{ path: 'arguments', key: 'arguments', value: rawArgs }];
    }
  }

  const out: ExtractedArgValue[] = [];

  const visit = (node: unknown, path: string, key: string, depth: number) => {
    if (depth > maxDepth || node === null || node === undefined) return;
    if (typeof node === 'string') {
      if (node.length > 0) {
        out.push({ path, key, value: node });
      }
      return;
    }
    if (Array.isArray(node)) {
      node.forEach((item, idx) => visit(item, `${path}[${idx}]`, key, depth + 1));
      return;
    }
    if (typeof node === 'object') {
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        visit(v, `${path}.${k}`, k, depth + 1);
      }
    }
  };

  visit(root, 'arguments', 'arguments', 0);
  return out;
}

/**
 * Simple glob matcher supporting `*` and `?` wildcards (case-insensitive).
 */
export function matchesGlob(value: string, pattern: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp(`^${escaped}$`, 'i').test(value);
}
