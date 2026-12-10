'use client';

import { useRef, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { Badge } from '@/components/ui/Badge';
import { FindingEvidence } from '@/features/findings/FindingEvidence';
import { formatFact, scheduleSteps, type Investigation, type InvestigationEvidence, type SourceLocation } from '@/lib/deepResolve';
import styles from './deepResolve.module.css';

type SourceSelection = SourceLocation & { via: string };
type SelectSource = (place: SourceSelection) => void;

function at(path: string, line: number, via: string): SourceSelection {
  return { file_path: path, start_line: line, end_line: line, via };
}

function printLocation(place: SourceLocation) {
  return place.file_path + ':' + place.start_line + (place.end_line === place.start_line ? '' : '–' + place.end_line);
}

function Location({ place, select, children }: { place: SourceSelection; select: SelectSource; children?: ReactNode }) {
  return <button className={styles.sourceLink} type="button" onClick={() => select(place)}>
    {children ?? printLocation(place)}
  </button>;
}

function Panel({ id, title, children }: { id?: string; title: string; children: ReactNode }) {
  return <section className={styles.panel} id={id}><h2>{title}</h2>{children}</section>;
}

function Reference({ children }: { children: string }) {
  return <p className={styles.reference}>Evidence reference <code>{children}</code></p>;
}

function SourceNavigation({ result, select }: { result: Investigation; select: SelectSource }) {
  const [query, setQuery] = useState('');
  const term = query.trim().toLowerCase();
  const graph = result.candidates.filter((item) => item.file_path.toLowerCase().includes(term));
  const hybrid = result.hybrid_candidates.filter((item) => item.file_path.toLowerCase().includes(term));
  const index = result.source_candidates.filter((item) => item.file_path.toLowerCase().includes(term));
  return <Panel id="locations" title="Related source">
    <p>These paths guide inspection. Each location opens its recorded coordinates and any matching excerpt.</p>
    <label className={styles.filter}>Filter paths
      <input className={styles.input} type="search" value={query} onChange={(event) => setQuery(event.target.value)} />
    </label>
    {![graph, hybrid, index].some((list) => list.length) && <p role="status">No matching navigation locations were returned.</p>}
    {graph.length > 0 && <details open={!term || undefined} className={styles.group}>
      <summary>Dependency trails <span>{graph.length}</span></summary>
      <ol className={styles.rows}>{graph.map((candidate, i) => <li key={printLocation(candidate) + i}>
        <Location place={{ ...candidate, via: 'Graph navigation candidate' }} select={select} />
        <p>{formatFact(candidate.kind)}</p>
        {candidate.trail.length > 0 && <ol className={styles.trail}>
          {candidate.trail.map((edge, step) => <li key={edge.ref + step}>
            <span>{formatFact(edge.direction)} · {formatFact(edge.relationship)}</span>
            <code>{edge.ref}</code>
          </li>)}
        </ol>}
      </li>)}</ol>
    </details>}
    {hybrid.length > 0 && <details open={term ? true : undefined} className={styles.group}>
      <summary>Hybrid retrieval <span>{hybrid.length}</span></summary>
      <ol className={styles.rows}>{hybrid.map((candidate) => <li key={candidate.ref}>
        <Location place={{ ...candidate, via: 'Hybrid retrieval candidate' }} select={select} />
        <p>{formatFact(candidate.kind)} · {candidate.channels.map(formatFact).join(' · ')}</p>
        <Reference>{candidate.ref}</Reference>
      </li>)}</ol>
    </details>}
    {result.source_index_status && <details open={term ? true : undefined} className={styles.group}>
      <summary>Source postings <span>{formatFact(result.source_index_status)}</span></summary>
      {index.length ? <ol className={styles.rows}>{index.map((candidate, i) => <li key={candidate.ref + i}>
        <Location place={{ ...candidate, via: 'Source posting navigation candidate' }} select={select} />
        <p>{formatFact(candidate.channel)}</p><Reference>{candidate.ref}</Reference>
      </li>)}</ol> : <p>No source postings match this view.</p>}
      {result.source_index_limitations.length > 0 && <ul className={styles.limitations}>
        {result.source_index_limitations.map((item) => <li key={item}>{formatFact(item)}</li>)}
      </ul>}
    </details>}
  </Panel>;
}

function ValueSlices({ result, select }: { result: Investigation; select: SelectSource }) {
  const slices = [result.source_slice, result.cross_module_slice].filter((entry) => entry !== undefined);
  if (slices.length === 0) return null;
  return <Panel title="Value dependencies">
    {slices.map((slice, i) => <details className={styles.group} key={slice.kind + i} open={i === 0 || undefined}>
      <summary>{slice.kind === 'CLOSED_WORLD_PYTHON_VALUE_DEPENDENCE' ? 'Cross-module slice' : 'Within-file slice'} <span>{slice.sites.length}</span></summary>
      <p>{slice.control_flow === 'BOUNDED_BRANCH_UNION'
        ? 'This slice combines dependencies across admitted branches. Branch feasibility is unknown.'
        : 'Dependencies are limited to the recorded Python value-dependence model.'}</p>
      <ol className={styles.rows}>{slice.sites.map((site, index) => <li key={index}>
        <Location place={{ ...site, via: 'Recorded value-dependence site' }} select={select} />
        {site.context.length > 0 && <ul className={styles.trail} aria-label="Call context">
          {site.context.map((call, index) => <li key={index}>
            <Location place={at(call.file_path, call.line, 'Recorded call context')} select={select}>
              {call.file_path}:{call.line} · column {call.column}
            </Location>
          </li>)}
        </ul>}
      </li>)}</ol>
      <Reference>{slice.ref}</Reference>
    </details>)}
  </Panel>;
}

function ConditionalPath({ witness, select }: { witness: NonNullable<Investigation['conditional_failure']>; select: SelectSource }) {
  const path = witness.file_path;
  const protocol = witness.kind === 'BOUNDED_RESOURCE_PROTOCOL_WITNESS';
  return <Panel id="reasoning" title={protocol ? 'Conditional resource or transaction witness' : 'Conditional failure witness'}>
    <p><strong>{formatFact(witness.code)}</strong> · <Location place={at(path, witness.line, 'Modeled failure point')} select={select}>{path}:{witness.line} · column {witness.column}</Location></p>
    <p>{protocol ? 'The witness assumes supported standard-library bindings and a locally tracked resource.'
      : 'The witness uses a bounded interpreter over primitive values. Original incident causality is unknown.'}</p>
    <dl className={styles.facts}>
      <div><dt>Synthetic positional inputs modeled</dt><dd>{witness.input_count}</dd></div>
      <div><dt>Candidate solver</dt><dd>{witness.candidate_solver === 'Z3_NATIVE' ? 'Native Z3 · candidate checked by concrete interpreter replay'
        : witness.candidate_solver ? formatFact(witness.candidate_solver) : 'Solver identity unavailable in this response'}</dd></div>
    </dl>
    {protocol && witness.origin_line && witness.state_line && <dl className={styles.facts}>
      <div><dt>Resource origin</dt><dd><Location place={at(path, witness.origin_line, 'Recorded resource origin')} select={select}>Line {witness.origin_line}</Location></dd></div>
      <div><dt>Relevant state transition</dt><dd><Location place={at(path, witness.state_line, 'Recorded resource state transition')} select={select}>Line {witness.state_line}</Location></dd></div>
    </dl>}
    <details className={styles.group} open>
      <summary>Ordered statement path <span>{witness.trace.length} visits</span></summary>
      <ol className={styles.timeline}>
        {witness.trace.map((line, i) => <li key={i} data-fault={i === witness.fault_index || undefined}>
          <Location place={at(path, line, 'Recorded statement visit')} select={select}>Line {line}</Location>
          {i === witness.fault_index && <Badge variant="warning" size="sm">Fault</Badge>}
          {witness.finalizer_entries.includes(i) && <Badge variant="info" size="sm">Finally entry</Badge>}
          {witness.loop_headers.includes(line) && <span>Loop header</span>}
        </li>)}
      </ol>
    </details>
    {witness.handled_faults.length > 0 && <details className={styles.group} open>
      <summary>Handled exceptions <span>{witness.handled_faults.length}</span></summary>
      <ul className={styles.rows}>{witness.handled_faults.map((fault, i) => <li key={i}>
        {formatFact(fault.code)} · <Location place={at(path, fault.line, 'Handled fault')} select={select}>Fault line {fault.line}</Location>
        {' → '}<Location place={at(path, fault.handler_line, 'Recorded exception handler')} select={select}>Handler line {fault.handler_line}</Location>
        {fault.handler_index !== undefined && <p>Handler reached at visit {fault.handler_index + 1}.</p>}
      </li>)}</ul>
    </details>}
    {witness.dependency_lines.length > 0 && <details className={styles.group}>
      <summary>Supporting dependency lines <span>{witness.dependency_lines.length}</span></summary>
      <ul className={styles.inlineList}>{witness.dependency_lines.map((line) => <li key={line}>
        <Location place={at(path, line, 'Recorded value dependency')} select={select}>Line {line}</Location>
      </li>)}</ul>
    </details>}
    <Reference>{witness.ref}</Reference>
  </Panel>;
}

function LockSchedule({ witness, select, id }: { witness: NonNullable<Investigation['concurrency_witness']>; select: SelectSource; id?: string }) {
  const path = witness.file_path;
  const completed = scheduleSteps(witness);
  return <Panel id={id} title="Conditional lock schedule">
    <p><strong>{formatFact(witness.code)}</strong> · <Location place={at(path, witness.line, 'Recorded lock-cycle anchor')} select={select} /></p>
    <p>The bounded model assumes two workers, standard-library lock bindings, and invocation of the recorded launcher. Runtime occurrence is unknown.</p>
    <div className={styles.workers}>
      {witness.workers.map((actions, i) => <section key={i}>
        <h3>Worker {i + 1}</h3>
        <Location place={at(path, witness.blocked_lines[i], 'Modeled blocked acquisition')} select={select}>
          Blocked acquisition · line {witness.blocked_lines[i]}
        </Location>
        <details className={styles.group}>
          <summary>Recorded worker body <span>{actions.length} operations</span></summary>
          <ol className={styles.rows}>{actions.map((action) => <li key={action.line}>
            <Location place={at(path, action.line, 'Recorded lock operation')} select={select}>
              {formatFact(action.op)} lock {action.lock + 1} · line {action.line}
            </Location>
          </li>)}</ol>
        </details>
      </section>)}
    </div>
    <details className={styles.group} open>
      <summary>Completed operations in recorded order <span>{completed.length}</span></summary>
      <ol className={styles.timeline}>{completed.map((action, i) => <li key={i}>
        <span>Worker {action.worker + 1}</span>
        <Location place={at(path, action.line, 'Completed modeled acquisition or release')} select={select}>
          {formatFact(action.op)} lock {action.lock + 1} · line {action.line}
        </Location>
      </li>)}</ol>
    </details>
    <details className={styles.group}>
      <summary>Launcher locations <span>{witness.launcher_lines.length}</span></summary>
      <ul className={styles.inlineList}>{witness.launcher_lines.map((line) => <li key={line}>
        <Location place={at(path, line, 'Recorded launcher statement')} select={select}>Line {line}</Location>
      </li>)}</ul>
    </details>
    <Reference>{witness.ref}</Reference>
  </Panel>;
}

export function InvestigationView({ result, evidence }: { result: Investigation; evidence: InvestigationEvidence }) {
  const [selected, setSelected] = useState<SourceSelection | null>(null);
  const sourceHeading = useRef<HTMLHeadingElement>(null);
  const select: SelectSource = (place) => {
    setSelected(place);
    sourceHeading.current?.focus();
  };
  const active = selected ?? (evidence.evidences[0] && { ...evidence.evidences[0], via: 'Saved finding evidence' });
  const excerpts = active ? evidence.evidences.filter((saved) =>
    saved.file_path === active.file_path && saved.start_line <= active.end_line && saved.end_line >= active.start_line) : [];
  const reasoning = result.conditional_failure || result.concurrency_witness;
  const outcome = result.status === 'UNKNOWN' ? 'Cause unknown' :
    result.status === 'RECORDED_STATIC_MISMATCH' ? 'Recorded static mismatch' : 'Recorded static witness';

  return <>
    <div className={styles.resultHeading}>
      <Link className={styles.textLink} href="/deepresolve/evidence">All investigations</Link>
      <h2>{evidence.title}</h2>
      {evidence.repositoryUrl && <p className={styles.muted}>{evidence.repositoryUrl}</p>}
      <nav aria-label="Investigation sections" className={styles.sectionNav}>
        <a href="#cause">Cause</a><a href="#locations">Source navigation</a>
        {reasoning && <a href="#reasoning">Reasoning</a>}<a href="#provenance">Provenance</a>
      </nav>
    </div>
    <div className={styles.columns}>
      <div className={styles.primary}>
        <Panel id="cause" title="Cause assessment">
          <Badge variant={result.status === 'UNKNOWN' ? 'warning' : 'info'}>{outcome}</Badge>
          <p>{result.root_cause ?? 'The recorded evidence cannot establish a supported cause.'}</p>
          {result.cause_code && <code className={styles.reference}>{result.cause_code}</code>}
          {result.recommendation && <p><strong>Recommended review</strong> · {result.recommendation}</p>}
          {result.cause_evidence.length > 0 && <ul className={styles.rows}>{result.cause_evidence.map((ref) => <li key={ref}><Reference>{ref}</Reference></li>)}</ul>}
        </Panel>
        <SourceNavigation result={result} select={select} />
        <ValueSlices result={result} select={select} />
        {result.conditional_failure && <ConditionalPath witness={result.conditional_failure} select={select} />}
        {result.concurrency_witness && <LockSchedule witness={result.concurrency_witness} select={select} id={!result.conditional_failure ? 'reasoning' : undefined} />}
        {!reasoning && <Panel title="Bounded reasoning"><p>No conditional failure or lock schedule was returned for this finding. Runtime behavior and repair correctness remain unknown.</p></Panel>}
        <Panel id="provenance" title="Evidence provenance and limits">
          <dl className={styles.facts}>
            <div><dt>Saved revision</dt><dd><code>{result.revision}</code></dd></div>
            <div><dt>Graph edges examined</dt><dd>{result.edges_examined}</dd></div>
          </dl>
          <p>The server validates artifact identity, lineage and integrity against the saved finding. The interpretation is read-only and uses no LLM or embeddings.</p>
          <ul className={styles.limitations}>{result.limitations.map((item) => <li key={item}><code>{item}</code></li>)}</ul>
        </Panel>
      </div>
      <aside className={styles.inspector} aria-labelledby="source-inspector">
        <h2 id="source-inspector" tabIndex={-1} ref={sourceHeading}>Source inspector</h2>
        <div aria-live="polite">
          {active ? <><p className={styles.muted}>{active.via}</p><code className={styles.coordinates}>{printLocation(active)}</code></>
            : <p>Choose a source location to inspect its recorded coordinates.</p>}
        </div>
        {excerpts.length ? excerpts.map((saved) => <div key={saved.id} className={styles.excerpt}>
          <FindingEvidence evidence={saved} />
          {saved.context_notes && <p>{saved.context_notes}</p>}
        </div>) : active && <p>The saved finding has no excerpt at this location.</p>}
        {evidence.evidences.length ? <details className={styles.group}>
          <summary>Saved finding citations <span>{evidence.evidences.length}</span></summary>
          <ul className={styles.rows}>{evidence.evidences.map((item) => <li key={item.id}>
            <Location place={{ ...item, via: 'Saved finding evidence' }} select={select} />
          </li>)}</ul>
        </details> : <p>Saved source excerpts are unavailable.</p>}
        <Link className={styles.textLink} href={'/scans/' + encodeURIComponent(evidence.scanId)}>Open original scan</Link>
      </aside>
    </div>
  </>;
}
