import { createRequire } from 'node:module';
import type { Action, Finding, InspectionStage, Severity } from '@vexguard/core';
import type {
  AuditEventRecord,
  AuditQueryFilter,
  AuditStatsSummary,
  AuditStoreConfig,
} from './types.js';

interface SqliteStatementLike {
  run(...params: unknown[]): { lastInsertRowid: number | bigint; changes: number | bigint };
  get(...params: unknown[]): Record<string, unknown> | undefined;
  all(...params: unknown[]): Array<Record<string, unknown>>;
}

interface SqliteDatabaseLike {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatementLike;
  close(): void;
}

interface NewAuditEvent {
  traceId: string;
  timestamp: string;
  provider: string;
  model: string;
  stage: InspectionStage;
  endpoint: string;
  clientId: string;
  allowed: boolean;
  action: Action;
  riskScore: number;
  severity: Severity;
  findingCount: number;
  redactedCount: number;
  durationMs: number;
  findings: Finding[];
  metadata?: Record<string, unknown>;
}

function tryOpenNodeSqlite(sqlitePath: string): SqliteDatabaseLike | null {
  if (sqlitePath === 'none') return null;
  try {
    const req = createRequire(import.meta.url);
    const mod = req('node:sqlite') as {
      DatabaseSync?: new (location: string) => SqliteDatabaseLike;
    };
    if (typeof mod.DatabaseSync !== 'function') {
      return null;
    }
    return new mod.DatabaseSync(sqlitePath);
  } catch {
    return null;
  }
}

function rowToRecord(row: Record<string, unknown>): AuditEventRecord {
  let findings: Finding[] = [];
  let metadata: Record<string, unknown> | undefined;
  try {
    findings = JSON.parse(String(row['findings_json'] ?? '[]')) as Finding[];
  } catch {
    findings = [];
  }
  try {
    if (row['metadata_json']) {
      metadata = JSON.parse(String(row['metadata_json'])) as Record<string, unknown>;
    }
  } catch {
    metadata = undefined;
  }

  return {
    id: Number(row['id'] ?? 0),
    traceId: String(row['trace_id'] ?? ''),
    timestamp: String(row['timestamp'] ?? ''),
    provider: String(row['provider'] ?? ''),
    model: String(row['model'] ?? ''),
    stage: String(row['stage'] ?? 'input') as InspectionStage,
    endpoint: String(row['endpoint'] ?? ''),
    clientId: String(row['client_id'] ?? ''),
    allowed: Boolean(Number(row['allowed'] ?? 0)),
    action: String(row['action'] ?? 'allow') as Action,
    riskScore: Number(row['risk_score'] ?? 0),
    severity: String(row['severity'] ?? 'info') as Severity,
    findingCount: Number(row['finding_count'] ?? 0),
    redactedCount: Number(row['redacted_count'] ?? 0),
    durationMs: Number(row['duration_ms'] ?? 0),
    findings,
    metadata,
  };
}

/**
 * Forensic audit store backed by Node's built-in `node:sqlite` (zero native compile deps)
 * with automatic fallback to an in-memory ring buffer.
 */
export class AuditStore {
  private readonly db: SqliteDatabaseLike | null;
  private readonly memoryEvents: AuditEventRecord[] = [];
  private readonly maxMemoryEvents: number;
  private nextMemoryId = 1;
  readonly backend: 'sqlite' | 'memory';

  constructor(config: AuditStoreConfig = {}) {
    const sqlitePath = config.sqlitePath ?? ':memory:';
    this.maxMemoryEvents = config.maxMemoryEvents ?? 5_000;
    this.db = tryOpenNodeSqlite(sqlitePath);
    this.backend = this.db ? 'sqlite' : 'memory';

    if (this.db) {
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS audit_events (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          trace_id TEXT NOT NULL,
          timestamp TEXT NOT NULL,
          provider TEXT NOT NULL,
          model TEXT NOT NULL,
          stage TEXT NOT NULL,
          endpoint TEXT NOT NULL,
          client_id TEXT NOT NULL,
          allowed INTEGER NOT NULL,
          action TEXT NOT NULL,
          risk_score INTEGER NOT NULL,
          severity TEXT NOT NULL,
          finding_count INTEGER NOT NULL,
          redacted_count INTEGER NOT NULL,
          duration_ms REAL NOT NULL,
          findings_json TEXT NOT NULL,
          metadata_json TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_trace ON audit_events(trace_id);
        CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);
        CREATE INDEX IF NOT EXISTS idx_audit_severity ON audit_events(severity);
      `);
    }
  }

  record(event: NewAuditEvent): AuditEventRecord {
    if (this.db) {
      const stmt = this.db.prepare(`
        INSERT INTO audit_events (
          trace_id, timestamp, provider, model, stage, endpoint, client_id,
          allowed, action, risk_score, severity, finding_count, redacted_count,
          duration_ms, findings_json, metadata_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      const info = stmt.run(
        event.traceId,
        event.timestamp,
        event.provider,
        event.model,
        event.stage,
        event.endpoint,
        event.clientId,
        event.allowed ? 1 : 0,
        event.action,
        event.riskScore,
        event.severity,
        event.findingCount,
        event.redactedCount,
        event.durationMs,
        JSON.stringify(event.findings),
        event.metadata ? JSON.stringify(event.metadata) : null,
      );
      return { id: Number(info.lastInsertRowid), ...event };
    }

    const record: AuditEventRecord = { id: this.nextMemoryId++, ...event };
    this.memoryEvents.push(record);
    if (this.memoryEvents.length > this.maxMemoryEvents) {
      this.memoryEvents.shift();
    }
    return record;
  }

  query(filter: AuditQueryFilter = {}): AuditEventRecord[] {
    const limit = Math.max(1, Math.min(500, filter.limit ?? 50));
    const offset = Math.max(0, filter.offset ?? 0);

    if (this.db) {
      const clauses: string[] = [];
      const params: unknown[] = [];

      if (filter.action) {
        clauses.push('action = ?');
        params.push(filter.action);
      }
      if (filter.severity) {
        clauses.push('severity = ?');
        params.push(filter.severity);
      }
      if (filter.stage) {
        clauses.push('stage = ?');
        params.push(filter.stage);
      }
      if (filter.provider) {
        clauses.push('provider = ?');
        params.push(filter.provider);
      }
      if (filter.onlyBlocked) {
        clauses.push('allowed = 0');
      }
      if (filter.search) {
        clauses.push('(trace_id LIKE ? OR model LIKE ? OR findings_json LIKE ?)');
        const q = `%${filter.search}%`;
        params.push(q, q, q);
      }

      const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
      const sql = `SELECT * FROM audit_events ${where} ORDER BY id DESC LIMIT ? OFFSET ?`;
      const rows = this.db.prepare(sql).all(...params, limit, offset);
      return rows.map(rowToRecord);
    }

    const filtered = this.memoryEvents
      .slice()
      .reverse()
      .filter((e) => {
        if (filter.action && e.action !== filter.action) return false;
        if (filter.severity && e.severity !== filter.severity) return false;
        if (filter.stage && e.stage !== filter.stage) return false;
        if (filter.provider && e.provider !== filter.provider) return false;
        if (filter.onlyBlocked && e.allowed) return false;
        if (filter.search) {
          const s = filter.search.toLowerCase();
          const hay = `${e.traceId} ${e.model} ${JSON.stringify(e.findings)}`.toLowerCase();
          if (!hay.includes(s)) return false;
        }
        return true;
      });

    return filtered.slice(offset, offset + limit);
  }

  getByTraceId(traceId: string): AuditEventRecord[] {
    if (this.db) {
      const rows = this.db
        .prepare('SELECT * FROM audit_events WHERE trace_id = ? ORDER BY id ASC')
        .all(traceId);
      return rows.map(rowToRecord);
    }
    return this.memoryEvents.filter((e) => e.traceId === traceId);
  }

  getStats(): AuditStatsSummary {
    const events = this.query({ limit: 500, offset: 0 });
    const totalRequests = events.length;

    const bySeverity: Record<Severity, number> = {
      info: 0,
      low: 0,
      medium: 0,
      high: 0,
      critical: 0,
    };
    const byAction: Record<Action, number> = {
      allow: 0,
      log: 0,
      warn: 0,
      redact: 0,
      require_approval: 0,
      block: 0,
    };

    let blockedRequests = 0;
    let redactedRequests = 0;
    let warnedRequests = 0;
    let allowedRequests = 0;
    let riskSum = 0;
    let latencySum = 0;

    const ruleCounts = new Map<
      string,
      { ruleId: string; title: string; count: number; severity: Severity }
    >();
    const timelineBuckets = new Map<
      string,
      { bucket: string; total: number; blocked: number; redacted: number }
    >();

    for (const ev of events) {
      bySeverity[ev.severity]++;
      byAction[ev.action]++;
      riskSum += ev.riskScore;
      latencySum += ev.durationMs;

      if (!ev.allowed) blockedRequests++;
      else allowedRequests++;
      if (ev.redactedCount > 0 || ev.action === 'redact') redactedRequests++;
      if (ev.action === 'warn') warnedRequests++;

      for (const f of ev.findings) {
        const cur = ruleCounts.get(f.ruleId);
        if (cur) {
          cur.count++;
        } else {
          ruleCounts.set(f.ruleId, {
            ruleId: f.ruleId,
            title: f.title,
            count: 1,
            severity: f.severity,
          });
        }
      }

      // Minute-level bucket YYYY-MM-DDTHH:MM
      const bucket = ev.timestamp.slice(0, 16);
      const b = timelineBuckets.get(bucket) ?? {
        bucket,
        total: 0,
        blocked: 0,
        redacted: 0,
      };
      b.total++;
      if (!ev.allowed) b.blocked++;
      if (ev.redactedCount > 0 || ev.action === 'redact') b.redacted++;
      timelineBuckets.set(bucket, b);
    }

    const topRules = [...ruleCounts.values()]
      .sort((a, b) => b.count - a.count)
      .slice(0, 10);

    const recentTimeline = [...timelineBuckets.values()]
      .sort((a, b) => a.bucket.localeCompare(b.bucket))
      .slice(-24);

    return {
      totalRequests,
      blockedRequests,
      redactedRequests,
      warnedRequests,
      allowedRequests,
      avgRiskScore: totalRequests > 0 ? Number((riskSum / totalRequests).toFixed(1)) : 0,
      avgLatencyMs: totalRequests > 0 ? Number((latencySum / totalRequests).toFixed(2)) : 0,
      bySeverity,
      byAction,
      topRules,
      recentTimeline,
    };
  }

  clear(): void {
    if (this.db) {
      this.db.exec('DELETE FROM audit_events');
    } else {
      this.memoryEvents.length = 0;
    }
  }

  close(): void {
    if (this.db) {
      this.db.close();
    }
  }
}
