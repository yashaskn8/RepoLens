import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const overview = readFileSync(new URL('../src/features/scan/ScanOverview.tsx', import.meta.url), 'utf8');
const panel = readFileSync(new URL('../src/features/scan/AdaptiveAnalysisPanel.tsx', import.meta.url), 'utf8');

test('adaptive scan projection is wired into the shared overview', () => {
  assert.match(overview, /<AdaptiveAnalysisPanel analysis=\{details\.adaptive_analysis\}/);
});

test('adaptive hypotheses retain separate status, coverage and uncertainty', () => {
  assert.match(panel, /ADVISORY_ONLY/);
  assert.match(panel, /independent verification/);
  assert.match(panel, /Input coverage is not semantic completeness/);
  assert.match(panel, /not a guarantee that the repository is defect-free/);
  assert.match(panel, /Adaptive analysis is unavailable/);
  assert.doesNotMatch(panel, /dangerouslySetInnerHTML/);
});
