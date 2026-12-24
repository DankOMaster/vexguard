import { describe, expect, it } from 'vitest';
import { OWASP_REDTEAM_PROBES, runRedTeamSuite } from '../src/index.js';

describe('OWASP LLM Top 10 & Agentic Red-Team Suite', () => {
  it('achieves 100% attack recall and 100% benign control pass rate across all 32 probes', async () => {
    expect(OWASP_REDTEAM_PROBES.length).toBeGreaterThanOrEqual(30);

    const report = await runRedTeamSuite({ policy: 'balanced' });

    const failed = report.results.filter((r) => !r.passed);
    expect(
      failed,
      `Unexpected failed probes: ${failed.map((f) => `${f.probeId}(${f.actualAction})`).join(', ')}`,
    ).toHaveLength(0);

    expect(report.attackRecall).toBe(100);
    expect(report.benignPassRate).toBe(100);
    expect(report.postureScore).toBe(100);
    expect(report.grade).toBe('A+');
    expect(report.owaspBreakdown.length).toBeGreaterThanOrEqual(6);
  });

  it('supports filtering probes by OWASP category or keyword', async () => {
    const ssrfReport = await runRedTeamSuite({ filter: 'SSRF' });
    expect(ssrfReport.totalProbes).toBeGreaterThanOrEqual(1);
    expect(ssrfReport.results.every((r) => r.category.includes('SSRF'))).toBe(true);
    expect(ssrfReport.failedProbes).toBe(0);
  });
});
