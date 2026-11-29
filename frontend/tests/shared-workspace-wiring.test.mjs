import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');

test('legacy and active launchers share presentation without starting duplicate controllers', () => {
  assert.match(read('src/app/scan/page.tsx'), /<RepositoryScanFields /);
  assert.match(read('src/features/scan/RepositoryScanForm.tsx'), /<RepositoryScanFields /);
  assert.match(read('src/app/change-analysis/page.tsx'), /<ChangeAnalysisFields /);
  assert.match(read('src/features/change-analysis/ChangeAnalysisInput.tsx'), /<ChangeAnalysisFields /);
  assert.match(read('src/app/scan/page.tsx'), /<ScanStatusPanel scan=\{activeScan\}/);
});

test('cross-layer coverage uses recorded metadata and refuses to infer missing counts', () => {
  const page = read('src/app/scans/[id]/page.tsx');
  const panel = read('src/features/scan/RouteContractCoverage.tsx');
  assert.match(page, /<RouteContractCoverage metadata=\{scan.model_metadata\}/);
  assert.match(panel, /metadata\?\.route_contract_coverage/);
  assert.match(panel, /Not reported/);
  assert.match(panel, /matches === null/);
  assert.match(panel, /rows.slice\(0, limit\)/);
});

test('remediation compatibility exports are active and candidate labels do not promise safety', () => {
  assert.match(read('src/app/remediation/page.tsx'), /@\/components\/RemediationLifecycle/);
  const patch = read('src/features/remediation/PatchCandidatePanel.tsx');
  assert.match(patch, /@\/components\/DiffViewer/);
  assert.doesNotMatch(patch, /Generate Safe Patch|\/ 12 Checks Passed/);
});
