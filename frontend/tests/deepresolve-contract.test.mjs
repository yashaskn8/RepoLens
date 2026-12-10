import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import ts from 'typescript';

const filename = new URL('../src/lib/deepResolve.ts', import.meta.url);
const source = fs.readFileSync(filename, 'utf8');
const code = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;
const exports = {};
runInNewContext(code, { exports, process: { env: {} } });
const { parseInvestigation, parseInvestigationEvidence, scheduleSteps, isFindingId } = exports;
const id = '21ec9870-7d7b-40ef-82b7-871c9c808cbb';
const revision = 'a'.repeat(40);
const base = {
  finding_id: id, revision, analysis_mode: 'DETERMINISTIC_PREVIEW',
  status: 'UNKNOWN', cause_code: null, root_cause: null, recommendation: null,
  candidates: [], limitations: ['STATIC_EVIDENCE_ONLY'], edges_examined: 0,
};
const confirmed = {
  ...base,
  status: 'RECORDED_STATIC_MISMATCH',
  root_cause: 'Recorded mismatch.',
  recommendation: 'Review the recorded contract.',
  cause_code: 'HTTP_METHOD_MISMATCH',
  cause_evidence: ['contract:match:0'],
};
const conditional = {
  ...base, conditional_failure: {
    kind: 'BOUNDED_PRIMITIVE_PATH_WITNESS', code: 'ASSERTION_FAILED', file_path: 'settings.py',
    line: 6, column: 2, inputs: [0], trace: [3, 6, 8], fault_index: 1,
    finalizer_entries: [2], dependency_lines: [3], candidate_solver: 'Z3_NATIVE',
    ref: 'finding:source_proof',
  },
};

test('accepts the exact route identity and keeps recorded causes distinct from unknown results', () => {
  assert.ok(isFindingId(id));
  assert.ok(!isFindingId('not-a-finding'));
  assert.equal(parseInvestigation(base, id).status, 'UNKNOWN');
  assert.equal(parseInvestigation(confirmed, id).cause_evidence[0], 'contract:match:0');
  assert.throws(() => parseInvestigation({ ...base, finding_id: id.replace('21ec','31ec') }, id), /identity/);
  assert.throws(() => parseInvestigation({ ...base, root_cause: 'unqualified cause' }, id), /inconsistent/);
  assert.throws(() => parseInvestigation({ ...confirmed, cause_evidence: [] }, id), /inconsistent/);
});

test('preserves ordered cleanup information and refuses contradictory or malformed paths', () => {
  const witness = parseInvestigation(conditional, id).conditional_failure;
  assert.equal(witness.trace[witness.fault_index], 6);
  assert.equal(witness.trace[witness.finalizer_entries[0]], 8);
  assert.equal(witness.candidate_solver, 'Z3_NATIVE');
  assert.throws(() => parseInvestigation({ ...conditional, conditional_failure: {
    ...conditional.conditional_failure, fault_index: 0,
  } }, id), /payload/);
  assert.throws(() => parseInvestigation({ ...base, candidates: [{ file_path: 'a.py', start_line: 8, end_line: 4 }] }, id), /payload/);
});

test('annotates two worker records without conflating them with the global cause', () => {
  const witness = {
    file_path: 'workers.py', line: 12, kind: 'BOUNDED_TWO_WORKER_SCHEDULE', code: 'TWO_WORKER_LOCK_CYCLE',
    launcher_lines: [30,31,32,33,34,35,36,37], blocked_lines: [12,22], schedule: [0, 1],
    workers: [
      [{op:'acquire',lock:0,line:11},{op:'acquire',lock:1,line:12},{op:'release',lock:1,line:13},{op:'release',lock:0,line:14}],
      [{op:'acquire',lock:1,line:21},{op:'acquire',lock:0,line:22},{op:'release',lock:0,line:23},{op:'release',lock:1,line:24}],
    ], ref:'finding:source_proof',
  };
  const parsed = parseInvestigation({ ...base, concurrency_witness: witness }, id);
  assert.equal(parsed.status, 'UNKNOWN');
  assert.equal(scheduleSteps(parsed.concurrency_witness).map(({line}) => line).join(','), '11,21');
  assert.throws(() => parseInvestigation({ ...base, concurrency_witness: { ...witness, blocked_lines: [13,22] } }, id), /payload/);
});

test('checks owned finding and completed scan binding before evidence may be displayed', () => {
  const evidence = { id: 'citation', file_path: 'app/main.py', start_line: 2, end_line: 2, code_snippet: 'return value' };
  const scan = { id, commit_hash: revision, status: 'COMPLETED' };
  const finding = { id, scan_id: id, title: 'Recorded condition', verification_verdict: 'CONFIRMED', evidences: [evidence] };
  assert.equal(parseInvestigationEvidence(finding, scan, id, revision).evidences[0].code_snippet, 'return value');
  assert.throws(() => parseInvestigationEvidence(finding, { ...scan, commit_hash: 'b'.repeat(40) }, id, revision), /identity/);
  assert.throws(() => parseInvestigationEvidence({ ...finding, verification_verdict: 'UNVERIFIED' }, scan, id, revision), /identity/);
});
