import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import ts from 'typescript';

const source = readFileSync(new URL('../src/features/scan/AdaptiveAdvisorySummary.tsx', import.meta.url), 'utf8');
const js = ts.transpileModule(source, {
  compilerOptions: {module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022},
}).outputText;
const exports = {};
new Function('require', 'exports', js)(createRequire(import.meta.url), exports);

const revision = 'a'.repeat(40);
const payload = {
  classification: 'ADVISORY_ONLY', status: 'completed',
  report: {
    classification: 'ADVISORY_ONLY', revision, version: 8,
    coverage: {python_files: 4, analyzed: 2, complete: false, unknown_facts: 1},
    advisories: [{status: 'ADVISORY_ONLY', fact: 'f'.repeat(64), line: 1}],
  },
};
const render = (value, commit = revision) => renderToStaticMarkup(
  React.createElement(exports.AdaptiveAdvisorySummary, {value, commit}),
);

test('partial advisory output is separate and does not publish its internal payload', () => {
  const view = render(payload);
  assert.match(view, /Adaptive advisories/);
  assert.match(view, /1 advisory/);
  assert.match(view, /Rule version 8/);
  assert.match(view, /2 of 4 Python files analyzed/);
  assert.match(view, /Partial coverage/);
  assert.match(view, /1 unresolved fact/);
  assert.doesNotMatch(view, new RegExp('f'.repeat(64)));
});

test('wrong revisions and malformed reports are unavailable, and legacy scans stay quiet', () => {
  assert.match(render(payload, 'b'.repeat(40)), /Advisory results are unavailable/);
  assert.match(render({...payload, report: {...payload.report, coverage: {...payload.report.coverage, analyzed: 6}}}),
               /Advisory results are unavailable/);
  assert.match(render({classification: 'ADVISORY_ONLY', status: 'disabled'}), /Adaptive analysis was disabled/);
  assert.equal(render(undefined), '');
});
