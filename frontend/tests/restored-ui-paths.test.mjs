import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import ts from 'typescript';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const read = path => readFileSync(join(root, path), 'utf8');

test('scan details mount the richer reports, telemetry and timeline inside the authenticated workspace', () => {
  const source = read('src/app/scans/[id]/page.tsx');
  const workspace = source.slice(source.indexOf('function ScanDetailWorkspace('));
  assert.match(workspace, /<ScanOverview scan=\{scan\}/);
  assert.match(workspace, /<ScanTelemetryPanel telemetry=\{telemetry\}/);
  assert.match(workspace, /<WorkflowTimelineView events=\{events\} status=\{streamStatus\}/);
  assert.equal((workspace.match(/useWorkflowStream\(scanId, true\)/g) || []).length, 1);
  assert.match(workspace, /showPayload=\{false\}/);
});

test('owned scan report download rejects errors and unexpected media types', async () => {
  const source = read('src/lib/api.ts');
  const start = source.indexOf('export async function downloadScanDataReport(');
  const end = source.indexOf('export async function fetchScanFindings(', start);
  const code = ts.transpileModule(source.slice(start, end).replace('export async function', 'async function'), {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  let call;
  const blob = new Blob(['report']);
  const response = { ok: true, headers: { get: () => 'text/markdown; charset=utf-8' }, blob: async () => blob };
  const fn = new Function('apiFetch', 'apiErrorFromResponse', code + '\nreturn downloadScanDataReport;')(
    async (...args) => { call = args; return response; }, async () => new Error('denied'),
  );
  const controller = new AbortController();
  assert.equal(await fn('scan/1', 'markdown', controller.signal), blob);
  assert.equal(call[0], '/api/v1/scans/scan%2F1/report/markdown');
  assert.equal(call[1].cache, 'no-store');
  assert.equal(call[1].signal, controller.signal);
  await assert.rejects(fn('scan/1', 'json'), /unexpected report file type/);
  response.ok = false;
  await assert.rejects(fn('scan/1', 'markdown'), /denied/);
});

test('landing uses shared presets and carries the selected branch into the scan route', () => {
  const source = read('src/app/page.tsx');
  assert.match(source, /<PresetPicker onSelect=\{\(url, selectedBranch\)/);
  assert.match(source, /setBranch\(selectedBranch\)/);
  assert.match(source, /branch=\$\{encodeURIComponent\(branch\)\}/);
});

test('command palette actually supports arrow navigation, wraparound and Enter', () => {
  const source = read('src/components/ui/CommandPalette.tsx');
  const start = source.indexOf('  function handleResultKey(');
  const end = source.indexOf('  if (!isOpen)', start);
  const code = ts.transpileModule(source.slice(start, end), { compilerOptions: { target: ts.ScriptTarget.ES2022 } }).outputText;
  let selected = 0;
  let executed = 0;
  let prevented = 0;
  const items = [{ action: () => { executed = 1; } }, { action: () => { executed = 2; } }];
  const build = new Function('filteredItems', 'selectedIndex', 'setSelectedIndex', code + '\nreturn handleResultKey;');
  const press = key => build(items, selected, fn => { selected = fn(selected); })({ key, preventDefault: () => { prevented++; } });
  press('ArrowUp');
  assert.equal(selected, 1);
  press('Enter');
  assert.equal(executed, 2);
  press('ArrowDown');
  assert.equal(selected, 0);
  assert.equal(prevented, 3);
});
