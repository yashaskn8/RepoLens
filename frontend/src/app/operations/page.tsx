'use client';

import { useEffect, useState } from 'react';
import { AppShell } from '@/components/layout/AppShell';
import { useAuth } from '@/context/AuthContext';
import { fetchOperationsOverview, getErrorMessage } from '@/lib/api';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';
import { OperationsDiagnostics } from './OperationsDiagnostics';

function asRecord(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}
function count(value: unknown) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? String(value) : 'Not reported';
}
function ready(value: unknown) {
  return value === true ? 'Ready' : value === false ? 'Not ready' : 'Not reported';
}

function OperationsWorkspace() {
  const [snapshot, setSnapshot] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    let cancelled = false;
    const controller = new AbortController();
    setSnapshot(null);
    setError(null);
    setLoading(true);
    const timeout = setTimeout(() => {
      if (cancelled) return;
      cancelled = true;
      controller.abort();
      setError('The operations request timed out.');
      setLoading(false);
    }, 15000);
    void fetchOperationsOverview(controller.signal).then(value => {
      if (!cancelled) setSnapshot(value);
    }, err => {
      if (!cancelled) setError(getErrorMessage(err, 'Operations overview unavailable.'));
    }).finally(() => {
      clearTimeout(timeout);
      if (!cancelled) setLoading(false);
    });
    return () => { cancelled = true; controller.abort(); clearTimeout(timeout); };
  }, [revision]);

  const schema = asRecord(snapshot?.schema);
  const checkpointer = asRecord(snapshot?.checkpointer);
  const work = asRecord(snapshot?.durable_work);
  const providers = asRecord(asRecord(snapshot?.providers).usage_last_24h);
  const tools = asRecord(snapshot?.tools);
  const metrics = [
    ['Database schema', ready(schema.ready)],
    ['Current migration', ready(schema.migration_current)],
    ['Checkpoint storage', ready(checkpointer.ready)],
    ['Expired work leases', count(work.expired_active_lease_count)],
    ['Oldest runnable queue age (seconds)', count(work.oldest_runnable_queue_age_seconds)],
    ['Registered agent tools', count(tools.registered_count)],
    ['Read-only tools', count(tools.read_only_count)],
    ['Provider attempts (24h)', count(providers.provider_attempts)],
    ['Failed provider attempts (24h)', count(providers.failed_provider_attempts)],
  ];
  return (
    <div style={{ display: 'grid', gap: '1rem' }}>
      <Card title="Operational overview" action={<Button size="sm" variant="secondary" disabled={loading} onClick={() => setRevision(v => v + 1)}>Refresh</Button>}>
        <p style={{ color: 'var(--text-secondary)' }}>Read-only aggregate diagnostics from existing durable runtime records. Readiness indicators are not production certification.</p>
      </Card>
      {loading ? <Skeleton height="10rem" /> : error || !snapshot ?
        <EmptyState title="Operations unavailable" description={error || 'No diagnostic snapshot was returned.'} actionLabel="Retry" onAction={() => setRevision(v => v + 1)} /> :
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: '1rem' }}>
          {metrics.map(([label, value]) => <Card key={label}><div className="metric-label">{label}</div><div className="metric-value">{value}</div></Card>)}
        </div>}
      <OperationsDiagnostics />
    </div>
  );
}

export default function OperationsPage() {
  const { user, isOperator, isLoading } = useAuth();
  return (
    <AppShell breadcrumbs={[{ label: 'Operations' }]} title="Operations">
      {isLoading ? <Skeleton height="8rem" /> : !user || !isOperator ?
        <EmptyState title="Operator access required" description="Operational diagnostics are restricted to authorized operators." /> :
        <OperationsWorkspace key={user.id} />}
    </AppShell>
  );
}
