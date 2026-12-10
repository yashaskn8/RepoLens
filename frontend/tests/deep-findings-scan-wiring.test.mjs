import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import ts from 'typescript';
const read = path => readFileSync(new URL('../' + path, import.meta.url), 'utf8');

test('active finding views reuse shared list and evidence components', () => {
  assert.match(read('src/app/findings/page.tsx'), /<FindingsList findings=\{filteredFindings\}/);
  assert.match(read('src/app/scans/[id]/page.tsx'), /<FindingsList findings=\{filteredFindings\}/);
  const card = read('src/features/findings/FindingCard.tsx');
  assert.match(card, /<FindingEvidence evidence=\{primaryEvidence\}/);
  assert.match(card, /finding.evidences.slice\(1\).map/);
  assert.match(read('src/features/findings/FindingsToolbar.tsx'), /'INFO'/);
});

test('status and telemetry readers reject another scan identity', async () => {
  const api = read('src/lib/api.ts');
  for (const [name, field] of [['fetchScan','id'], ['fetchScanTelemetry','scan_id']]) {
    const start = api.indexOf('export async function ' + name + '(');
    const end = api.indexOf('\n}', start) + 2;
    const source = api.slice(start, end).replace('export async function', 'async function');
    const js = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
    let captured;
    const fn = new Function('apiFetch', 'ApiError', js + '\nreturn ' + name)(
      async (_path, init) => { captured = init; return { ok: true, json: async () => ({ [field]: 'other' }) }; }, Error);
    await assert.rejects(fn('expected'), /identity mismatch/);
    assert.ok(captured.signal instanceof AbortSignal);
  }
});

test('findings pagination has a total deadline and validates ownership identity', () => {
  const api = read('src/lib/api.ts');
  const body = api.slice(api.indexOf('export async function fetchScanFindings('), api.indexOf('export async function listScans('));
  assert.match(body, /fetchScanFindings\(scanId: string, signal = AbortSignal\.timeout\(60000\)\)/);
  assert.match(body, /finding.scan_id !== scanId/);
  assert.match(body, /cache: 'no-store', signal/);
});

test('scan progress cannot regress from running to pending', () => {
  const js = ts.transpileModule(read('src/lib/scanPolling.ts').replace('export function', 'function'), { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
  const fn = new Function(js + '\nreturn reconcilePolledScan;')();
  const running = { id: 'same', status: 'RUNNING' };
  assert.equal(fn(running, { id: 'same', status: 'PENDING' }, 'same'), running);
});
