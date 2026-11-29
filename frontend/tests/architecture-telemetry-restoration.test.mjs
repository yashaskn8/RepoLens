import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = path => readFileSync(join(root, path), 'utf8');

test('PR telemetry is optional, scoped to the active analysis and cancelled on navigation', () => {
  const source = read('src/app/changes/[id]/page.tsx');
  assert.match(source, /centerTab !== 'telemetry'/);
  assert.match(source, /fetchChangeAnalysisTelemetry\(analysisId, controller.signal\)/);
  assert.match(source, /value.analysis_id === analysisId/);
  assert.match(source, /cancelled = true; controller.abort\(\)/);
  assert.match(source, /<ChangeTelemetryPanel telemetry=\{telemetry\}/);
  assert.match(source, /Retry telemetry/);
});

test('unknown diagnostic values are not rendered as zero', () => {
  const panel = read('src/features/change-analysis/ChangeTelemetryPanel.tsx');
  assert.match(panel, /value \?\? 'Not reported'/);
  assert.match(panel, /telemetry.duration_ms == null/);
  assert.match(panel, /telemetry.is_truncated/);
});

test('architecture components are mounted by a navigable route with conceptual evidence labeling', () => {
  const page = read('src/app/architecture/page.tsx');
  for (const name of ['WorkspaceNav', 'ArchitecturePipeline', 'LandingFeatures', 'LandingHero']) {
    assert.ok(page.includes('<' + name + ' '));
  }
  assert.match(page, /not measured repository or scan evidence/);
  assert.match(page, /encodeURIComponent\(branch\)/);
  assert.match(read('src/components/layout/AppShell.tsx'), /href: '\/architecture'/);
  assert.match(read('src/components/layout/LandingNav.tsx'), /href="\/architecture"/);
});
