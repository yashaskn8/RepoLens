import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8').replace(/\r\n/g, '\n');

test('PR report and impact/contract explorers are mounted only with owned analysis evidence', () => {
  const page = read('src/app/changes/[id]/page.tsx');
  assert.match(page, /completedAnalysis && <OwnedReviewReport key=\{analysisId\}/);
  assert.match(page, /diff !== null && \(\s*<ContractDeltasPanel/);
  assert.match(page, /<ImpactExplorer impacts=\{impacts\}/);
  assert.match(page, /dependencyDeltas=\{diff.dependency_deltas/);
  assert.match(page, /configDeltas=\{diff.config_deltas/);
});

test('report loader rejects stale results, incomplete reports and mismatched identities', () => {
  const panel = read('src/features/review/ReviewReportPanel.tsx');
  assert.match(panel, /current !== generation.current/);
  assert.match(panel, /value.analysis_id !== analysisId/);
  assert.match(panel, /value.status !== 'COMPLETED'/);
  assert.match(panel, /controller.abort\(\)/);
  assert.match(panel, /navigator.clipboard.writeText\(currentReport.markdown_report\)/);
  assert.match(panel, /URL.revokeObjectURL\(url\)/);
});

test('optional diagnostics are independent of the required evidence effect', () => {
  const page = read('src/app/changes/[id]/page.tsx');
  const optional = page.indexOf('const completedAnalysis');
  const required = page.indexOf('  useEffect(() => {\n    let cancelled = false;');
  const retry = page.indexOf('  const retryMissingArtifacts =', required);
  assert.ok(optional >= 0 && optional < required && retry > required);
  assert.doesNotMatch(page.slice(required, retry), /fetchChangeAnalysisTelemetry/);
});
