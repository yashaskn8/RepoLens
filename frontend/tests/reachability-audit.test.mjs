import assert from 'node:assert/strict';
import test from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { auditFrontend } from '../scripts/reachability-audit.mjs';

test('entry graph, unused compiler diagnostics and CSS candidates are distinguished', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'repolens-reachability-'));
  const files = {
    'tsconfig.json': JSON.stringify({compilerOptions: {target: 'ES2022', module: 'esnext', moduleResolution: 'bundler', strict: true}, include: ['src/**/*.ts']}),
    'src/app/page.ts': "import { live } from '../live'; export default function Page() { const unusedLocal = 2; return live() + 'used-class'; } export const load = () => import('../dynamic');",
    'src/live.ts': 'export function live() { return 1; } export function orphan() { return 0; }',
    'src/dynamic.ts': 'export const value = 1;',
    'src/detached.ts': "export const detached = 'detached-class';",
    'src/styles.css': '.used-class { color: red; } .unused-class { color: blue; } .detached-class { color: green; }',
  };
  try {
    for (const [name, value] of Object.entries(files)) {
      const dest = path.join(root, name);
      fs.mkdirSync(path.dirname(dest), {recursive: true});
      fs.writeFileSync(dest, value);
    }
    const report = auditFrontend(root);
    assert.deepEqual(report.disconnected_modules, ['src/detached.ts']);
    assert.ok(report.compiler_diagnostics.some(d => d.message.includes('unusedLocal')));
    assert.ok(report.export_candidates.some(e => e.name === 'orphan'));
    assert.ok(!report.export_candidates.some(e => e.name === 'live'));
    assert.ok(report.css_candidates.some(c => c.name === 'unused-class' && c.category === 'no_literal_source_reference'));
    assert.ok(report.css_candidates.some(c => c.name === 'detached-class' && c.category === 'only_outside_static_entry_graph'));
    assert.ok(!report.css_candidates.some(c => c.name === 'used-class'));
  } finally { fs.rmSync(root, {recursive: true, force: true}); }
});
