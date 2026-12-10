'use client';

import { Suspense, useEffect, useState } from 'react';
import Link from 'next/link';
import { useSearchParams } from 'next/navigation';
import { AppShell } from '@/components/layout/AppShell';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { useAuth } from '@/context/AuthContext';
import { ApiError, apiFetch, apiErrorFromResponse, fetchFinding, fetchScan, fetchScanFindings, listScans } from '@/lib/api';
import {
  deepResolvePreviewEnabled, investigationHref, isFindingId, parseInvestigation, parseInvestigationEvidence,
  type Investigation, type InvestigationEvidence,
} from '@/lib/deepResolve';
import type { Finding } from '@/types/domain';
import { InvestigationView } from '../InvestigationView';
import styles from '../deepResolve.module.css';

function Notice({ title, children }: { title: string; children?: React.ReactNode }) {
  return <section className={styles.panel}><h2>{title}</h2>{children}</section>;
}

function SignIn() {
  return <Button onClick={() => window.dispatchEvent(new Event('repolens:open-auth'))}>Sign in</Button>;
}

type DashboardState =
  | { status: 'loading' | 'error' }
  | { status: 'ready'; findings: Finding[]; scanned: number; failed: number; capped: boolean };

function Dashboard() {
  const [state, setState] = useState<DashboardState>({ status: 'loading' });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    const timeout = window.setTimeout(() => controller.abort(), 20_000);
    async function load() {
      try {
        const scanLimit = 8;
        const latest = await listScans(scanLimit, 0, controller.signal);
        if (!active) return;
        const scans = latest.filter((scan) => scan.status === 'COMPLETED' && isFindingId(scan.id));
        const pages = await Promise.allSettled(scans.map(async (scan) => {
          const findings = await fetchScanFindings(scan.id, controller.signal);
          if (!Array.isArray(findings) || findings.some((finding) => finding.scan_id !== scan.id)) {
            throw new Error('Finding list identity mismatch.');
          }
          return findings.filter((finding) => finding.verification_verdict === 'CONFIRMED' && isFindingId(finding.id));
        }));
        if (!active) return;
        const findings = pages.flatMap((page) => page.status === 'fulfilled' ? page.value : []);
        setState({
          status: 'ready', findings: findings.slice(0, 18), scanned: scans.length,
          failed: pages.filter((page) => page.status === 'rejected').length,
          capped: latest.length >= scanLimit || findings.length > 18,
        });
      } catch {
        if (active) setState({ status: 'error' });
      } finally {
        window.clearTimeout(timeout);
      }
    }
    void load();
    return () => { active = false; controller.abort(); window.clearTimeout(timeout); };
  }, [attempt]);

  return <Notice title="Recent confirmed findings">
    <p>Choose a finding from an owned, completed scan. DeepResolve checks its saved revision and evidence when you open it.</p>
    {state.status === 'loading' && <p role="status">Loading recent scans…</p>}
    {state.status === 'error' && <>
      <p role="alert">Recent scans could not be loaded.</p>
      <Button variant="secondary" onClick={() => { setState({ status: 'loading' }); setAttempt((value) => value + 1); }}>Retry</Button>
    </>}
    {state.status === 'ready' && <>
      <p className={styles.muted}>
        {state.scanned} completed {state.scanned === 1 ? 'scan' : 'scans'} checked.
        {state.capped ? ' This list is limited to recent activity.' : ''}
      </p>
      {state.failed > 0 && <p role="status">{state.failed} {state.failed === 1 ? 'scan could' : 'scans could'} not be read. The list is incomplete.</p>}
      {!state.findings.length ? <p>No confirmed findings could be listed from the completed scans checked.</p> :
        <ul className={styles.findingList}>
          {state.findings.map((finding) => <li key={finding.id}>
            <Link href={investigationHref(finding.id)} prefetch={false}>
              <strong>{finding.title}</strong>
              <Badge severity={finding.severity} size="sm">{finding.severity}</Badge>
            </Link>
          </li>)}
        </ul>}
    </>}
    <Link className={styles.textLink} href="/findings">Browse all findings</Link>
  </Notice>;
}

type RequestState =
  | { kind: 'loading' }
  | { kind: 'error'; title: string; message: string; retry: boolean; signIn?: boolean }
  | { kind: 'ready'; result: Investigation; evidence: InvestigationEvidence };

function requestError(error: unknown): RequestState {
  if (error instanceof ApiError) {
    if (error.status === 401) return { kind: 'error', title: 'Sign in again', message: 'Your session is required to investigate a finding.', retry: false, signIn: true };
    if (error.status === 404 || error.status === 403) return {
      kind: 'error', title: 'Investigation unavailable',
      message: 'This finding is unavailable to the current account or DeepResolve is disabled on this server.', retry: false,
    };
    if (error.status === 409) return {
      kind: 'error', title: 'Canonical evidence unavailable',
      message: 'This finding lacks the complete, supported evidence required for a DeepResolve investigation.', retry: false,
    };
  }
  return { kind: 'error', title: 'Could not load investigation', message: error instanceof Error && !(error instanceof ApiError) && error.name === 'Error'
    ? error.message : 'Check the connection and try again.', retry: true };
}

function InvestigationRequest({ findingId }: { findingId: string }) {
  const [state, setState] = useState<RequestState>({ kind: 'loading' });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    const timeout = window.setTimeout(() => controller.abort(), 20_000);
    async function load() {
      try {
        const response = await apiFetch('/api/v1/deepresolve/' + encodeURIComponent(findingId), {
          cache: 'no-store', signal: controller.signal,
        });
        if (!response.ok) throw await apiErrorFromResponse(response, 'Investigation unavailable');
        const result = parseInvestigation(await response.json(), findingId);
        const finding = await fetchFinding(findingId, controller.signal);
        if (finding.id !== findingId || !isFindingId(finding.scan_id)) throw new Error('Saved finding identity mismatch.');
        if (!active) return;
        const scan = await fetchScan(finding.scan_id, controller.signal);
        const evidence = parseInvestigationEvidence(finding, scan, findingId, result.revision);
        if (active) setState({ kind: 'ready', result, evidence });
      } catch (error) {
        if (active) setState(requestError(error));
      } finally {
        window.clearTimeout(timeout);
      }
    }
    void load();
    return () => {
      active = false;
      controller.abort();
      window.clearTimeout(timeout);
    };
  }, [attempt, findingId]);

  if (state.kind === 'loading') return <Notice title="Loading investigation"><p role="status">Checking the finding against its saved revision…</p></Notice>;
  if (state.kind === 'error') return <Notice title={state.title}>
    <p role="alert">{state.message}</p>
    <div className={styles.actions}>
      {state.signIn && <SignIn />}
      {state.retry && <Button variant="secondary" onClick={() => { setState({ kind: 'loading' }); setAttempt((value) => value + 1); }}>Retry</Button>}
      <Link className={styles.textLink} href="/deepresolve/evidence">Choose another finding</Link>
    </div>
  </Notice>;
  return <InvestigationView result={state.result} evidence={state.evidence} />;
}

function Workspace() {
  const params = useSearchParams();
  const rawId = params.get('findingId');
  const { user, isLoading } = useAuth();
  if (!deepResolvePreviewEnabled) return <Notice title="Preview disabled">
    <p>DeepResolve is available in opted-in development environments. Use Findings to inspect saved evidence here.</p>
    <Link className={styles.textLink} href="/findings">Open findings</Link>
  </Notice>;
  if (isLoading) return <Notice title="Checking session"><p role="status">Loading account…</p></Notice>;
  if (!user) return <Notice title="Sign in to investigate">
    <p>Your account is required to access saved findings and scan evidence.</p><SignIn />
  </Notice>;
  if (rawId === null) return <Dashboard key={user.id} />;
  if (!isFindingId(rawId)) return <Notice title="Invalid finding link">
    <p>Choose a saved finding to start an investigation.</p>
    <Link className={styles.textLink} href="/deepresolve/evidence">Open evidence inspector</Link>
  </Notice>;
  const id = rawId.toLowerCase();
  return <InvestigationRequest key={user.id + ':' + id} findingId={id} />;
}

export default function DeepResolvePage() {
  return <AppShell title="Evidence inspector" breadcrumbs={[{ label: 'DeepResolve', href: '/deepresolve' }]}>
    <div className={styles.workspace}>
      <header className={styles.heading}>
        <div><h1>Evidence inspector</h1><p>Inspect recorded source evidence, dependency paths, and bounded reasoning for a saved finding.</p><Link className={styles.textLink} href="/deepresolve">Back to DeepResolve chat</Link></div>
        <Badge variant="info">Read-only development preview</Badge>
      </header>
      <Suspense fallback={<p role="status">Loading DeepResolve…</p>}><Workspace /></Suspense>
    </div>
  </AppShell>;
}
