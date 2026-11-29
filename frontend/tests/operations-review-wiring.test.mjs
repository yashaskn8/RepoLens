import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');

test('operations are read-only and mounted only for an authenticated operator', () => {
  const page = read('src/app/operations/page.tsx');
  const api = read('src/lib/api.ts');
  assert.match(page, /!user \|\| !isOperator/);
  assert.match(page, /<OperationsWorkspace key=\{user.id\}/);
  assert.match(page, /controller.abort\(\)/);
  assert.match(api, /apiFetch\('\/api\/v1\/operations\/overview', \{ cache: 'no-store', signal \}\)/);
  assert.match(read('src/components/layout/AppShell.tsx'), /isOperator \? \[\.\.\.navItems/);
  assert.doesNotMatch(page, /JSON.stringify\(snapshot\)/);
});

test('review findings use the existing evidence panel without replacing publication authorization', () => {
  const page = read('src/app/changes/[id]/page.tsx');
  assert.match(page, /<ChangeReviewPanel reviewFindings=\{review.findings\}/);
  assert.match(page, /!isOperator \|\| !confirmedPublish/);
  assert.match(read('src/features/review/ChangeReviewPanel.tsx'), /No evidence references reported/);
});
