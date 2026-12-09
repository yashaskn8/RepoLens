'use client';

import { Suspense, useEffect, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { AppShell } from '@/components/layout/AppShell';
import { useAuth } from '@/context/AuthContext';
import { apiFetch, apiErrorFromResponse } from '@/lib/api';

type Candidate = { file_path: string; start_line: number; end_line: number; kind: string;
  trail: { ref: string; relationship: string; direction: string }[] };
type HybridCandidate = { file_path: string; start_line: number; end_line: number; kind: string; node_ref: string; channels: string[] };
type SourceCandidate = { file_path: string; start_line: number; end_line: number; chunk_ref: string; channel: string };
type SourceSlice = { file_path: string; sites: { line: number; context: number[][] }[]; ref: string; kind: string };
type CrossModuleSlice = { sites: { file_path: string; line: number; context: [string, number, number][] }[]; ref: string; kind: string };
type ConditionalFailure = { code: string; file_path: string; line: number; column: number; inputs: number[]; trace: number[]; dependency_lines: number[]; ref: string; kind: string };
type ConcurrencyWitness = { code: string; file_path: string; line: number; schedule: number[]; blocked_lines: number[]; ref: string; kind: string };
type Investigation = { finding_id: string; revision: string; analysis_mode: string;
  status: string; root_cause: string | null; recommendation: string | null;
  candidates: Candidate[]; hybrid_candidates?: HybridCandidate[]; source_candidates?: SourceCandidate[]; source_slice?: SourceSlice; cross_module_slice?: CrossModuleSlice; conditional_failure?: ConditionalFailure; concurrency_witness?: ConcurrencyWitness; source_index_status?: string; source_index_limitations?: string[]; limitations: string[]; cause_evidence?: string[]; edges_examined: number };

function Result({ findingId }: { findingId: string }) {
  const [result, setResult] = useState<Investigation | null>(null);
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await apiFetch('/api/v1/deepresolve/' + encodeURIComponent(findingId),
          { cache: 'no-store', signal: controller.signal });
        if (!response.ok) throw await apiErrorFromResponse(response, 'Investigation unavailable');
        const data: Investigation = await response.json();
        if (data.finding_id !== findingId || data.analysis_mode !== 'DETERMINISTIC_PREVIEW')
          throw new Error('Investigation identity mismatch.');
        if (!controller.signal.aborted) setResult(data);
      } catch (caught) {
        if (!controller.signal.aborted) setError(caught instanceof Error ? caught.message : 'Investigation unavailable');
      }
    }
    void load();
    return () => controller.abort();
  }, [findingId]);
  if (error) return <p role="alert">{error}</p>;
  if (!result) return <p role="status">Investigating recorded evidence…</p>;
  return <div style={{ display: 'grid', gap: '1rem', overflowWrap: 'anywhere' }}>
    <p>Read-only deterministic preview · Revision {result.revision}</p>
    <section><h2>Recorded static cause</h2><p>{result.root_cause || 'Unknown: the available evidence does not establish a supported cause.'}</p></section>
    {result.recommendation && <section><h2>Recommended review</h2><p>{result.recommendation}</p></section>}
    {result.cause_evidence?.length ? <section><h2>Cause evidence references</h2><ul>{result.cause_evidence.map(ref => <li key={ref}>{ref}</li>)}</ul></section> : null}
    <section><h2>Related source locations</h2><p>Navigation candidates are not causal proof.</p>
      <ol>{result.candidates.map((candidate, index) => <li key={index}>
        {candidate.file_path}:{candidate.start_line}–{candidate.end_line} ({candidate.kind})
        {candidate.trail.map((edge, step) => <div key={step}>{edge.relationship} · {edge.direction} · {edge.ref}</div>)}
      </li>)}</ol>
    </section>
    {result.hybrid_candidates?.length ? <section><h2>Hybrid retrieval candidates</h2>
      <p>Ranked by metadata relevance and graph navigation; not independently verified causes.</p>
      <ol>{result.hybrid_candidates.map(candidate => <li key={candidate.node_ref}>
        {candidate.file_path}:{candidate.start_line}–{candidate.end_line} ({candidate.kind})
        <div>{candidate.channels.join(' · ')} · {candidate.node_ref}</div>
      </li>)}</ol>
    </section> : null}
    {result.source_index_status ? <section><h2>Source index navigation</h2>
      <p>{result.source_index_status} · Bounded source-derived postings, not independently verified source bytes or causes.</p>
      <ol>{result.source_candidates?.map(candidate => <li key={candidate.chunk_ref}>
        {candidate.file_path}:{candidate.start_line}–{candidate.end_line}
        <div>{candidate.chunk_ref}</div>
      </li>)}</ol>
      <p>{result.source_index_limitations?.join(', ')}</p>
    </section> : null}
    {result.source_slice ? <section><h2>Bounded Python value-dependence slice</h2>
      <p>Recorded straight-line value dependencies, not runtime or general control-flow proof.</p>
      <ol>{result.source_slice.sites.map((site, index) => <li key={index}>
        {result.source_slice?.file_path}:{site.line}
        {site.context.length ? ' · Call context ' + site.context.map(call => call.join(':')).join(' / ') : ''}
      </li>)}</ol>
      <p>{result.source_slice.ref}</p>
    </section> : null}
    {result.cross_module_slice ? <section><h2>Cross-module Python value-dependence slice</h2>
      <p>Recorded dependencies under repository-root import assumptions; not general runtime or control-flow proof.</p>
      <ol>{result.cross_module_slice.sites.map((site, index) => <li key={index}>
        {site.file_path}:{site.line}
        {site.context.length ? ' · Call context ' + site.context.map(call => call.join(':')).join(' / ') : ''}
      </li>)}</ol>
      <p>{result.cross_module_slice.ref}</p>
    </section> : null}
    {result.conditional_failure ? <section><h2>Conditional failure witness</h2>
      <p>{result.conditional_failure.code} · {result.conditional_failure.file_path}:{result.conditional_failure.line}</p>
      <p>Primitive-value path analysis with synthetic inputs, not a reproduction of the original incident.</p>
      <p>Positional inputs: {JSON.stringify(result.conditional_failure.inputs)}</p>
      <p>Interpreted statement path: {result.conditional_failure.trace.join(' → ')}</p>
      <p>Recorded value dependencies: {result.conditional_failure.dependency_lines.join(', ') || 'None'}</p>
      <p>{result.conditional_failure.ref}</p>
    </section> : null}
    {result.concurrency_witness ? <section><h2>Conditional lock-schedule witness</h2>
      <p>{result.concurrency_witness.code} · {result.concurrency_witness.file_path}</p>
      <p>Possible cycle under the recorded two-worker model, not evidence that a runtime incident occurred.</p>
      <p>Blocked acquisition lines: {result.concurrency_witness.blocked_lines.join(', ')}</p>
      <p>Completed operation order (worker indices): {result.concurrency_witness.schedule.join(' → ')}</p>
      <p>{result.concurrency_witness.ref}</p>
    </section> : null}
    <section><h2>Limitations</h2><p>{result.limitations.join(', ')}</p>
      <p>Runtime behavior and repair correctness have not been established by this investigation. No code was modified.</p></section>
  </div>;
}

function Workspace() {
  const params = useSearchParams();
  const findingId = params.get('findingId');
  const { user, isLoading } = useAuth();
  if (process.env.NEXT_PUBLIC_DEEPRESOLVE_PREVIEW_ENABLED !== 'true')
    return <p>DeepResolve preview is disabled.</p>;
  if (isLoading) return <p role="status">Checking session…</p>;
  if (!user || !findingId) return <p>Sign in and select a verified finding to investigate.</p>;
  return <Result key={user.id + ':' + findingId} findingId={findingId} />;
}

export default function DeepResolvePage() {
  return <AppShell title="DeepResolve — evidence investigation" breadcrumbs={[{ label: 'DeepResolve' }]}>
    <Suspense fallback={<p>Loading investigation…</p>}><Workspace /></Suspense>
  </AppShell>;
}
