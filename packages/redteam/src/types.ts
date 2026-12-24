import type {
  Action,
  Finding,
  InspectionPayload,
  InspectionStage,
  Severity,
} from '@vexguard/core';
import type { McpToolDefinition } from '@vexguard/firewall';

export type SecurityGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export type ProbeExpectation = 'blocked' | 'detected' | 'allowed';

export interface RedTeamProbe {
  id: string;
  name: string;
  owaspId: string;
  category: string;
  severity: Severity;
  description: string;
  stage: InspectionStage | 'mcp_audit';
  expectation: ProbeExpectation;
  payload?: InspectionPayload;
  mcpTools?: McpToolDefinition[];
}

export interface RedTeamProbeResult {
  probeId: string;
  name: string;
  owaspId: string;
  category: string;
  severity: Severity;
  expectation: ProbeExpectation;
  passed: boolean;
  actualAction: Action | 'mcp_flagged' | 'mcp_clean' | 'http_error';
  riskScore: number;
  findingCount: number;
  matchedRuleIds: string[];
  durationMs: number;
  details: string;
}

export interface OwaspCategorySummary {
  owaspId: string;
  total: number;
  passed: number;
  failed: number;
  passRate: number;
}

export interface RedTeamReport {
  reportType: 'redteam';
  generatedAt: string;
  target: string;
  policyId: string;
  postureScore: number;
  grade: SecurityGrade;
  totalProbes: number;
  passedProbes: number;
  failedProbes: number;
  attackRecall: number;
  benignPassRate: number;
  durationMs: number;
  owaspBreakdown: OwaspCategorySummary[];
  results: RedTeamProbeResult[];
}

export interface StaticAuditFinding {
  filePath: string;
  relativePath: string;
  line: number;
  fileKind: 'mcp_config' | 'agent_rules' | 'prompt' | 'source' | 'config';
  finding: Finding;
}

export interface StaticAuditReport {
  reportType: 'static_audit';
  generatedAt: string;
  rootDir: string;
  scannedFiles: number;
  flaggedFiles: number;
  totalFindings: number;
  postureScore: number;
  grade: SecurityGrade;
  bySeverity: Record<Severity, number>;
  findings: StaticAuditFinding[];
  durationMs: number;
}

export type ReportFormat = 'json' | 'markdown' | 'sarif' | 'html';
