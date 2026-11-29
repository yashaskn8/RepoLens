import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import ts from 'typescript';
const source = readFileSync(new URL('../src/features/scan/ScanOverview.tsx', import.meta.url), 'utf8');
test('aggregate backend metadata takes precedence over legacy nested scan data', () => {
  const start = source.indexOf('export function scanOverviewMetadata(');
  const end = source.indexOf('\n}', start) + 2;
  const js = ts.transpileModule(source.slice(start, end).replace('export function', 'function'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const read = new Function(js + '\nreturn scanOverviewMetadata;')();
  assert.deepEqual(read({extra_metadata: { languages: { Python: 1 }, frameworks: ['FastAPI'] }, languages: { TypeScript: 4 }}).languages, {TypeScript: 4});
  assert.deepEqual(read({extra_metadata: { frameworks: ['FastAPI'] }}).frameworks, ['FastAPI']);
  assert.equal(read({architecture_overview: 'Recorded summary'}).architecture_overview, 'Recorded summary');
  assert.deepEqual(read(null), {});
});
