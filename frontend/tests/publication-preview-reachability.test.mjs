import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');

test('owned publication uses the exact persisted preview and digest-scoped confirmation', () => {
  const page = read('src/app/changes/[id]/page.tsx');
  assert.match(page, /<ReviewPublicationEvidence publication=\{publication\}/);
  assert.match(page, /confirmedDigest === publication.preview_digest/);
  assert.match(page, /handleGeneratePreview = async \(\) => \{\s*setConfirmedPublish\(false\)/);
  assert.match(page, /!isOperator \|\| !confirmedPublish \|\| publishingRef.current/);
  const preview = read('src/features/review/ReviewPublicationPanel.tsx');
  const evidence = preview.slice(preview.indexOf('export function ReviewPublicationEvidence('));
  assert.match(evidence, /publication.body_markdown/);
  assert.match(evidence, /publication.inline_comments/);
  assert.match(evidence, /publication.preview_digest/);
  assert.doesNotMatch(evidence, /approveReviewPublication\(|publishReviewPublication\(/);
});
