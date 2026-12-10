export const deepResolvePreviewEnabled = process.env.NEXT_PUBLIC_DEEPRESOLVE_PREVIEW_ENABLED === 'true';

export function isFindingId(value: string): boolean {
  return /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
}

export function investigationHref(id: string): string {
  return '/deepresolve/evidence?findingId=' + encodeURIComponent(id);
}

function invalid(): never {
  throw new Error('DeepResolve returned an unsupported or malformed payload.');
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return invalid();
  return value as Record<string, unknown>;
}

function text(value: unknown): string {
  return typeof value === 'string' && value.length > 0 ? value : invalid();
}

function nullableText(value: unknown): string | null {
  return value == null ? null : typeof value === 'string' ? value : invalid();
}

function whole(value: unknown, minimum = 0): number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= minimum ? value : invalid();
}

function list<T>(value: unknown, parse: (entry: unknown) => T): T[] {
  return Array.isArray(value) && value.length <= 1024 ? value.map(parse) : invalid();
}

function optional<T>(value: unknown, parse: (entry: unknown) => T): T | undefined {
  return value === undefined ? undefined : parse(value);
}

const lines = (value: unknown) => list(value, (entry) => whole(entry, 1));
const strings = (value: unknown) => list(value, text);

export interface SourceLocation {
  file_path: string;
  start_line: number;
  end_line: number;
}

function location(item: Record<string, unknown>): SourceLocation {
  const start_line = whole(item.start_line, 1);
  return { file_path: text(item.file_path), start_line, end_line: whole(item.end_line, start_line) };
}

function slice(value: unknown, crossModule: boolean) {
  const entry = object(value);
  const fixedFile = crossModule ? undefined : text(entry.file_path);
  return {
    kind: text(entry.kind), ref: text(entry.ref),
    control_flow: optional(entry.control_flow, text),
    sites: list(entry.sites, (value) => {
      const site = object(value);
      const file_path = fixedFile ?? text(site.file_path);
      const line = whole(site.line, 1);
      return { file_path, start_line: line, end_line: line, context: list(site.context, (call) => {
        if (!Array.isArray(call) || call.length !== (crossModule ? 3 : 2)) return invalid();
        return crossModule
          ? { file_path: text(call[0]), line: whole(call[1], 1), column: whole(call[2]) }
          : { file_path, line: whole(call[0], 1), column: whole(call[1]) };
      }) };
    }),
  };
}

function conditional(value: unknown) {
  const entry = object(value);
  const line = whole(entry.line, 1);
  const trace = lines(entry.trace);
  const fault_index = entry.fault_index === undefined ? trace.length - 1 : whole(entry.fault_index);
  const finalizer_entries = optional(entry.finalizer_entries, (entry) => list(entry, (item) => whole(item))) ?? [];
  const handled_faults = optional(entry.handled_faults, (value) => list(value, (item) => {
    const fault = object(item);
    const faultLine = whole(fault.line, 1);
    const handler_line = whole(fault.handler_line, 1);
    const fault_index = optional(fault.fault_index, (value) => whole(value));
    const handler_index = optional(fault.handler_index, (value) => whole(value));
    if ((fault_index === undefined) !== (handler_index === undefined) ||
        (fault_index !== undefined && (trace[fault_index] !== faultLine || trace[handler_index!] !== handler_line))) return invalid();
    return { code: text(fault.code), line: faultLine, handler_line, fault_index, handler_index };
  })) ?? [];
  const origin_line = optional(entry.origin_line, (value) => whole(value, 1));
  const state_line = optional(entry.state_line, (value) => whole(value, 1));
  const kind = text(entry.kind);
  if (trace[fault_index] !== line || finalizer_entries.some((index) => index >= trace.length) ||
      !['BOUNDED_PRIMITIVE_PATH_WITNESS', 'BOUNDED_RESOURCE_PROTOCOL_WITNESS'].includes(kind) ||
      (kind === 'BOUNDED_RESOURCE_PROTOCOL_WITNESS' && (!origin_line || !state_line || !trace.includes(origin_line) || !trace.includes(state_line)))) return invalid();

  return {
    kind, code: text(entry.code), ref: text(entry.ref), file_path: text(entry.file_path), line, trace,
    input_count: list(entry.inputs, (input) => typeof input === 'number' && Number.isSafeInteger(input) ? input : invalid()).length,
    column: whole(entry.column), fault_index, finalizer_entries, handled_faults, origin_line, state_line,
    loop_headers: optional(entry.loop_headers, lines) ?? [], dependency_lines: lines(entry.dependency_lines),
    candidate_solver: optional(entry.candidate_solver, text),
  };
}

function index(value: unknown): 0 | 1 {
  return value === 0 || value === 1 ? value : invalid();
}

function concurrency(value: unknown) {
  const entry = object(value);
  const workers = list(entry.workers, (worker) => list(worker, (item): LockAction => {
    const action = object(item);
    if (action.op !== 'acquire' && action.op !== 'release') return invalid();
    return { op: action.op, lock: index(action.lock), line: whole(action.line, 1) };
  }));
  const schedule = list(entry.schedule, index);
  const blocked_lines = lines(entry.blocked_lines);
  const line = whole(entry.line, 1);
  const kind = text(entry.kind);
  if (kind !== 'BOUNDED_TWO_WORKER_SCHEDULE' || workers.length !== 2 || blocked_lines.length !== 2 ||
      !schedule.length || !blocked_lines.includes(line)) return invalid();
  const result = {
    kind, code: text(entry.code), ref: text(entry.ref), file_path: text(entry.file_path), line,
    workers, schedule, blocked_lines, launcher_lines: lines(entry.launcher_lines),
  };
  scheduleSteps(result);
  return result;
}

type LockAction = { op: 'acquire' | 'release'; lock: number; line: number };
export function scheduleSteps(witness: { workers: LockAction[][]; schedule: (0 | 1)[]; blocked_lines: number[] }) {
  const positions = [0, 0];
  const completed = witness.schedule.map((worker) => {
    const action = witness.workers[worker][positions[worker]++];
    if (!action) return invalid();
    return { worker, ...action };
  });
  if (witness.workers.some((worker, i) => {
    const next = worker[positions[i]];
    return next?.op !== 'acquire' || next.line !== witness.blocked_lines[i];
  })) return invalid();
  return completed;
}

export function parseInvestigation(value: unknown, findingId: string) {
  const entry = object(value);
  const revision = text(entry.revision);
  if (entry.finding_id !== findingId || entry.analysis_mode !== 'DETERMINISTIC_PREVIEW' || !/^[0-9a-f]{40}$/.test(revision)) {
    throw new Error('Investigation identity or revision mismatch.');
  }
  const status = entry.status;
  if (status !== 'UNKNOWN' && status !== 'RECORDED_STATIC_MISMATCH' && status !== 'RECORDED_STATIC_WITNESS') return invalid();
  const root_cause = nullableText(entry.root_cause);
  const cause_code = nullableText(entry.cause_code);
  const cause_evidence = optional(entry.cause_evidence, strings) ?? [];
  const recommendation = nullableText(entry.recommendation);
  if (status === 'UNKNOWN' ? Boolean(root_cause || cause_code || recommendation || cause_evidence.length)
    : !root_cause || !cause_code || !cause_evidence.length) {
    throw new Error('Investigation cause and supporting evidence are inconsistent.');
  }

  return {
    revision, status, root_cause, cause_code, cause_evidence, recommendation,
    edges_examined: whole(entry.edges_examined), limitations: strings(entry.limitations),
    candidates: list(entry.candidates, (item) => {
      const candidate = object(item);
      return { ...location(candidate), kind: text(candidate.kind), trail: list(candidate.trail, (item) => {
        const edge = object(item);
        if (edge.direction !== 'FORWARD' && edge.direction !== 'REVERSE') return invalid();
        return { ref: text(edge.ref), relationship: text(edge.relationship), direction: edge.direction };
      }) };
    }),
    hybrid_candidates: optional(entry.hybrid_candidates, (value) => list(value, (item) => {
      const candidate = object(item);
      return { ...location(candidate), kind: text(candidate.kind), ref: text(candidate.node_ref), channels: strings(candidate.channels) };
    })) ?? [],
    source_candidates: optional(entry.source_candidates, (value) => list(value, (item) => {
      const candidate = object(item);
      return { ...location(candidate), ref: text(candidate.chunk_ref), channel: text(candidate.channel) };
    })) ?? [],
    source_index_status: optional(entry.source_index_status, text),
    source_index_limitations: optional(entry.source_index_limitations, strings) ?? [],
    source_slice: optional(entry.source_slice, (value) => slice(value, false)),
    cross_module_slice: optional(entry.cross_module_slice, (value) => slice(value, true)),
    conditional_failure: optional(entry.conditional_failure, conditional),
    concurrency_witness: optional(entry.concurrency_witness, concurrency),
  };
}

export type Investigation = ReturnType<typeof parseInvestigation>;

export function parseInvestigationEvidence(rawFinding: unknown, rawScan: unknown, id: string, revision: string) {
  const finding = object(rawFinding);
  const scan = object(rawScan);
  if (finding.id !== id || finding.verification_verdict !== 'CONFIRMED' ||
      !isFindingId(text(finding.scan_id)) || finding.scan_id !== scan.id ||
      scan.commit_hash !== revision || scan.status !== 'COMPLETED') {
    throw new Error('Investigation and saved evidence identity or revision mismatch.');
  }

  return {
    scanId: finding.scan_id as string,
    title: text(finding.title),
    description: nullableText(finding.description),
    repositoryUrl: nullableText(scan.repository_url),
    evidences: list(finding.evidences, (item) => {
      const evidence = object(item);
      return { ...location(evidence), id: text(evidence.id), code_snippet: nullableText(evidence.code_snippet),
        context_notes: nullableText(evidence.context_notes) };
    }),
  };
}

export type InvestigationEvidence = ReturnType<typeof parseInvestigationEvidence>;

export function formatFact(value: string): string {
  return value.toLowerCase().replaceAll('_', ' ').replace(/^./, (letter) => letter.toUpperCase());
}
