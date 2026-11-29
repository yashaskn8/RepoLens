import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');

test('authenticated PR detail uses the shared status and summary without a duplicate controller', () => {
  const page = read('src/app/changes/[id]/page.tsx');
  assert.match(page, /<ChangeDetailWorkspace key=\{/);
  assert.match(page, /<OwnedChangeAnalysisStatus key=\{analysisId\}/);
  assert.match(page, /<ChangeSummary analysis=\{analysis\} evidenceAvailable=\{assessmentAvailable\}/);
  const status = read('src/features/change-analysis/ChangeAnalysisStatus.tsx');
  assert.match(status, /useWorkflowStream\(null, true, analysis.id\)/);
  assert.match(status, /Event stream status not reported/);
  assert.match(read('src/features/change-analysis/ChangeSummary.tsx'), /analysis.status === 'COMPLETED' && evidenceAvailable/);
});
test('shared spinner is reachable and has actual CSS with reduced motion handling', () => {
  assert.match(read('src/components/ui/Button.tsx'), /<Spinner size="sm"\s*\/>/);
  assert.match(read('src/app/globals.css'), /\.repolens-spinner\s*\{/);
  assert.match(read('src/app/globals.css'), /prefers-reduced-motion: reduce\) \{ \.repolens-spinner/);
});

test('all nonterminal PR analysis stages are represented as in progress', () => {
  const status = read('src/features/change-analysis/ChangeAnalysisStatus.tsx');
  assert.match(status, /isRunning=\{analysis.status !== 'COMPLETED' && analysis.status !== 'FAILED'\}/);
});
