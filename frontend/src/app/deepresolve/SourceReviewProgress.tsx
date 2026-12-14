'use client';

import { useEffect, useState } from 'react';
import { apiFetch } from '@/lib/api';
import type { JobResource } from '@/types/domain';
import styles from './chat.module.css';

type SourceEvidence = { path: string; start: number; end: number; blob: string };
const TERMINAL = new Set(['SUCCEEDED', 'FAILED', 'CANCELLED', 'TIMED_OUT']);

function isEvidence(value: unknown): value is SourceEvidence {
  if (!value || typeof value !== 'object') return false;
  const row = value as Partial<SourceEvidence>;
  return typeof row.path === 'string' && typeof row.start === 'number' && typeof row.end === 'number'
    && typeof row.blob === 'string';
}

export function SourceReviewProgress({ jobId, revision, onInvestigationSettled }: {
  jobId: string;
  revision: string;
  onInvestigationSettled?: (signal: AbortSignal) => Promise<void>;
}) {
  const [job, setJob] = useState<JobResource>();
  const [error, setError] = useState('');
  const [cancelling, setCancelling] = useState(false);
  const [reload, setReload] = useState(0);
  const url = `/api/v1/jobs/${encodeURIComponent(jobId)}`;
  const action = onInvestigationSettled ? 'Investigation' : 'Source verification';
  const kind = onInvestigationSettled ? 'CAUSAL_INVESTIGATION' : 'SOURCE_REVIEW';

  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function poll() {
      try {
        const response = await apiFetch(url, { signal: controller.signal, cache: 'no-store' });
        if (!response.ok) throw new Error();
        const value: JobResource = await response.json();
        if (value.id !== jobId || value.work_kind !== kind) throw new Error();
        if (controller.signal.aborted) return;
        setJob(value);
        if (!TERMINAL.has(value.state)) timer = setTimeout(poll, 2500);
        else if (onInvestigationSettled) await onInvestigationSettled(controller.signal);
      } catch {
        if (!controller.signal.aborted) setError(`${action} status is unavailable.`);
      }
    }
    void poll();
    return () => { controller.abort(); clearTimeout(timer); };
  }, [jobId, url, reload, action, kind, onInvestigationSettled]);

  async function cancel() {
    setCancelling(true);
    try {
      const response = await apiFetch(`${url}/cancel`, { method: 'POST' });
      if (!response.ok) throw new Error();
    } catch {
      setError(`Could not cancel ${action.toLowerCase()}.`);
      setCancelling(false);
    }
  }

  if (error) return <p role="status">{error} <button type="button" onClick={() => { setError(''); setReload(value => value + 1); }}>Check status</button></p>;
  if (!job || !TERMINAL.has(job.state)) return <p className={styles.progress} role="status">
    {cancelling || job?.cancel_requested ? 'Cancellation requested' : job?.state === 'RUNNING' ?
      (onInvestigationSettled ? 'Evaluating source and failure conditions' : 'Verifying the saved Git revision') : `${action} queued`}
    {job?.cancel_url && !cancelling && !job.cancel_requested && <> · <button type="button" onClick={() => void cancel()}>Cancel {action.toLowerCase()}</button></>}
  </p>;
  if (onInvestigationSettled) return <p role="status">Loading investigation result…</p>;
  if (job.state === 'CANCELLED') return <p role="status">Source verification cancelled.</p>;
  if (job.state !== 'SUCCEEDED') return <p role="status">Source verification ended before evidence was available.</p>;
  const report = job.outcome_detail;
  if (report.revision !== revision) return <p role="status">Source verification returned a different revision.</p>;
  const evidence = Array.isArray(report.evidence) ? report.evidence.filter(isEvidence) : [];
  const limitations = Array.isArray(report.limitations) ? report.limitations.filter(item => typeof item === 'string') : [];
  const operations = Array.isArray(report.operations) ? report.operations.filter(item => typeof item === 'string') : [];
  return <details open className={styles.evidence}>
    <summary>{evidence.length ? 'Verified source locations' : 'Source location remains unverified'}</summary>
    {evidence.map(({path, start, end, blob}) => <div className={styles.citationItem} key={`${path}:${start}:${end}`}>
      <span className={styles.citationLabel}>{path}:{start}{end > start ? `–${end}` : ''}</span>
      <code>Git blob {blob}</code>
    </div>)}
    {!!operations.length && <p className={styles.progress}>Operations · {operations.map(operation => operation.toLowerCase().replaceAll('_', ' ')).join(' · ')}</p>}
    {!!limitations.length && <ul className={styles.reasoning}>{limitations.map((item, index) => <li key={index}>{item.toLowerCase().replaceAll('_', ' ')}</li>)}</ul>}
  </details>;
}
