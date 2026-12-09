import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import ts from 'typescript';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const source = readFileSync(join(root, 'src/lib/api.ts'), 'utf8');
const snippet = source.slice(source.indexOf('async function resolveRemediationResponse<T>'), source.indexOf('export interface RemediationCapability'));
const compiled = ts.transpileModule(snippet + '\nexports.resolve = resolveRemediationResponse;', {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;
function simulate({ response, job, result }) {
  const exports = {};
  let calls = 0;
  runInNewContext(compiled, {
    exports,
    isRemediationAccepted: value => value && typeof value.job_id === 'string',
    apiErrorFromResponse: async () => Error('request failed'),
    fetchJob: async () => job,
    fetchJobResult: async () => { calls += 1; return result; },
    REMEDIATION_POLL_ATTEMPTS: 1, REMEDIATION_POLL_INTERVAL_MS: 1,
    TERMINAL_JOB_STATES: new Set(['SUCCEEDED', 'FAILED', 'CANCELLED', 'TIMED_OUT']),
    setTimeout, Error, Promise,
  });
  return { resolve: () => exports.resolve({ok: true, json: async () => response}, 'Failed', 'finding-A', 'PATCH_GENERATION'),
    calls: () => calls };
}
const job = { id: 'job-A', resource_type: 'FINDING', resource_id: 'finding-A', work_kind: 'PATCH_GENERATION', state: 'SUCCEEDED' };
const result = { finding_id: 'finding-A', proposal: { id: 'patch-A', finding_id: 'finding-A' } };
test('remediation returns matching durable result', async () => {
  const app = simulate({response: {job_id: 'job-A'}, job, result});
  assert.equal((await app.resolve()).proposal.id, 'patch-A');
  assert.equal(app.calls(), 1);
});
for (const [key, value] of [['id', 'other-job'], ['resource_type', 'SCAN'], ['resource_id', 'other-finding'], ['work_kind', 'FIX_PLAN']]) {
  test('reject queued result with mismatched ' + key, async () => {
    const app = simulate({response: {job_id: 'job-A'}, job: {...job, [key]: value}, result});
    await assert.rejects(app.resolve(), /does not match/);
    assert.equal(app.calls(), 0);
  });
}
test('reject patch proposal bound to another finding', async () => {
  const app = simulate({response: {...result, proposal: {id: 'patch-B', finding_id: 'finding-B'}}});
  await assert.rejects(app.resolve(), /does not match/);
});
