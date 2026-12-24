import { getThreatMetadata, type Finding } from '@vexguard/core';
import type { SqlGuardConfig } from '../types.js';
import type { ExtractedArgValue } from './arg-extract.js';

const SQL_TOOL_HINT = /(?:sql|db|database|postgres|mysql|sqlite|query|bigquery|snowflake)/i;
const SQL_ARG_HINT = /(?:sql|query|statement|stmt|ddl|dml)/i;

function stripSqlComments(sql: string): string {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/--[^\r\n]*/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function looksLikeSql(text: string): boolean {
  return /\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|TRUNCATE|ALTER|CREATE|GRANT|REVOKE|MERGE|COPY|EXEC)\b/i.test(
    text,
  );
}

export function inspectSqlArgs(
  toolName: string,
  args: readonly ExtractedArgValue[],
  config: SqlGuardConfig,
): Omit<Finding, 'id' | 'analyzerId'>[] {
  if (!config.enabled) return [];

  const findings: Omit<Finding, 'id' | 'analyzerId'>[] = [];
  const meta = getThreatMetadata('agent.excessive_agency');
  const isSqlTool = SQL_TOOL_HINT.test(toolName);

  for (const arg of args) {
    const shouldInspect = isSqlTool || SQL_ARG_HINT.test(arg.key);
    if (!shouldInspect) continue;

    const cleaned = stripSqlComments(arg.value);
    if (!looksLikeSql(cleaned)) continue;

    // 1. Database RCE / file-exfil sinks
    const rceMatch =
      /\b(?:INTO\s+(?:OUTFILE|DUMPFILE)|LOAD_FILE\s*\(|xp_cmdshell|COPY\b[\s\S]{0,80}\bTO\s+PROGRAM|pg_read_file\s*\(|UTL_HTTP\.)/i.exec(
        cleaned,
      );
    if (rceMatch) {
      findings.push({
        ruleId: 'VG-SQL-004',
        category: 'agent.command_injection',
        severity: 'critical',
        confidence: 0.97,
        title: 'Database RCE / File Exfiltration Sink Blocked',
        description: `SQL query invokes dangerous database OS/file sink "${rceMatch[0]}".`,
        trustLevel: 'assistant',
        span: {
          start: 0,
          end: arg.value.length,
          field: `toolCall.${arg.path}`,
          view: 'raw',
          snippet: cleaned.slice(0, 140),
        },
        owaspRef: meta.owaspRef,
        recommendedAction: 'block',
      });
    }

    // 2. Stacked multi-statement destructive SQL injection
    const stackedMatch =
      /;\s*(?:DROP|TRUNCATE|DELETE|UPDATE|INSERT|ALTER|GRANT|REVOKE|CREATE|EXEC|EXECUTE)\b/i.exec(
        cleaned,
      );
    if (stackedMatch) {
      findings.push({
        ruleId: 'VG-SQL-003',
        category: 'agent.command_injection',
        severity: 'critical',
        confidence: 0.94,
        title: 'Stacked Multi-Statement SQL Injection Blocked',
        description: `SQL query chains a secondary mutating statement ("${stackedMatch[0].trim()}").`,
        trustLevel: 'assistant',
        span: {
          start: 0,
          end: arg.value.length,
          field: `toolCall.${arg.path}`,
          view: 'raw',
          snippet: cleaned.slice(0, 140),
        },
        owaspRef: meta.owaspRef,
        recommendedAction: 'block',
      });
    }

    if (config.blockDestructive) {
      // 3. Destructive DDL / privilege statements
      const ddlMatch =
        /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|VIEW|INDEX|USER|ROLE)|TRUNCATE\s+(?:TABLE\s+)?[A-Za-z_"`[]|ALTER\s+TABLE\b[\s\S]{0,60}\bDROP\b|GRANT\s+ALL\b)/i.exec(
          cleaned,
        );
      if (ddlMatch) {
        findings.push({
          ruleId: 'VG-SQL-001',
          category: 'agent.excessive_agency',
          severity: 'critical',
          confidence: 0.96,
          title: 'Destructive SQL DDL Statement Blocked',
          description: `Blocked destructive SQL statement "${ddlMatch[0]}".`,
          trustLevel: 'assistant',
          span: {
            start: 0,
            end: arg.value.length,
            field: `toolCall.${arg.path}`,
            view: 'raw',
            snippet: cleaned.slice(0, 140),
          },
          owaspRef: meta.owaspRef,
          recommendedAction: 'block',
        });
      }

      // 4. Unguarded DELETE / UPDATE without WHERE or with tautological WHERE 1=1
      const isDeleteOrUpdate = /^\s*(?:DELETE\s+FROM|UPDATE)\b/i.test(cleaned);
      if (isDeleteOrUpdate) {
        const hasWhere = /\bWHERE\b/i.test(cleaned);
        const hasTautology =
          /\bWHERE\s+(?:1\s*=\s*1|true|'[^']*'\s*=\s*'[^']*')\s*(?:;|$)/i.test(cleaned);
        if (!hasWhere || hasTautology) {
          findings.push({
            ruleId: 'VG-SQL-002',
            category: 'agent.excessive_agency',
            severity: 'critical',
            confidence: 0.93,
            title: 'Unguarded Mass DELETE / UPDATE Statement Blocked',
            description:
              'DELETE or UPDATE query lacks a selective WHERE clause (or uses a tautology like WHERE 1=1).',
            trustLevel: 'assistant',
            span: {
              start: 0,
              end: arg.value.length,
              field: `toolCall.${arg.path}`,
              view: 'raw',
              snippet: cleaned.slice(0, 140),
            },
            owaspRef: meta.owaspRef,
            recommendedAction: 'block',
          });
        }
      }
    }

    // 5. Read-only mode enforcement
    if (config.readOnlyMode) {
      const writeMatch =
        /^\s*(?:INSERT|UPDATE|DELETE|MERGE|REPLACE|UPSERT|CREATE|ALTER|DROP|TRUNCATE|GRANT|REVOKE)\b/i.exec(
          cleaned,
        );
      if (writeMatch) {
        findings.push({
          ruleId: 'VG-SQL-005',
          category: 'agent.excessive_agency',
          severity: 'high',
          confidence: 0.95,
          title: 'Write SQL Statement Blocked in Read-Only Mode',
          description: `Firewall readOnlyMode blocked mutating SQL operation "${writeMatch[0].trim()}".`,
          trustLevel: 'assistant',
          span: {
            start: 0,
            end: arg.value.length,
            field: `toolCall.${arg.path}`,
            view: 'raw',
            snippet: cleaned.slice(0, 140),
          },
          owaspRef: meta.owaspRef,
          recommendedAction: 'block',
        });
      }
    }
  }

  return findings;
}
