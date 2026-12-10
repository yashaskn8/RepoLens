'use client';

import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { apiFetch, apiErrorFromResponse, getErrorMessage } from '@/lib/api';
import styles from './operations.module.css';

const panels = [
  { id: 'slo', name: 'Service objectives' },
  { id: 'telemetry', name: 'Runtime telemetry' },
  { id: 'artifacts/lifecycle', name: 'Artifact lifecycle' },
] as const;
type Panel = (typeof panels)[number]['id'];
const windows = ['5m', '1h', '6h', '24h', '7d'] as const;
type Window = (typeof windows)[number];

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function label(value: string) {
  const text = value.toLowerCase().replaceAll('_', ' ');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function metric(value: unknown) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? String(value) : 'Not reported';
}

function percent(value: unknown) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 1
    ? new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 2 }).format(value) : 'Not reported';
}

function Metrics({ title, values }: { title: string; values: [string, unknown][] }) {
  return <section className={styles.metrics}>
    <h3>{title}</h3>
    {values.length > 0 ? <dl>
      {values.map(([key, value]) => <div key={key}>
        <dt>{key}</dt><dd>{metric(value)}</dd>
      </div>)}
    </dl> : <p>No values reported.</p>}
  </section>;
}

function Objectives({ data, window }: { data: Record<string, unknown>; window: Window }) {
  const indicators = Object.entries(record(record(data.windows)[window]));
  const policy = record(data.policy);
  const latency = Object.entries(record(data.latency));
  const burnPairs = Array.isArray(data.burn_rate_pairs) ? data.burn_rate_pairs.map(record) : [];
  const lowTraffic = Array.isArray(data.low_traffic_signals) ? data.low_traffic_signals.filter((value): value is string => typeof value === 'string') : [];
  return <div style={{ display: 'grid', gap: '1rem' }}>
    <p>Policy {typeof policy.mode === 'string' ? label(policy.mode) : 'not reported'} · minimum sample {metric(policy.minimum_samples)}</p>
    {indicators.length > 0 ? <div className={styles.tableScroll} tabIndex={0} role="region" aria-label="Reliability indicators">
      <table className={styles.table}>
        <thead><tr>{['Indicator', 'Status', 'Eligible', 'Good', 'Bad', 'Excluded', 'Reliability', 'Objective', 'Burn rate'].map((heading) =>
          <th key={heading} scope="col">{heading}</th>)}</tr></thead>
        <tbody>{indicators.map(([name, raw]) => {
          const value = record(raw);
          return <tr key={name}><th scope="row">{label(name)}</th>
            <td>{typeof value.status === 'string' ? label(value.status) : 'Not reported'}</td>
            <td>{metric(value.eligible_events)}</td><td>{metric(value.good_events)}</td><td>{metric(value.bad_events)}</td>
            <td>{metric(value.excluded_events)}</td><td>{percent(value.reliability)}</td><td>{percent(value.objective)}</td>
            <td>{metric(value.error_budget_burn_rate)}</td></tr>;
        })}</tbody>
      </table>
    </div> : <p>No reliability indicators were returned for this window.</p>}
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 15rem), 1fr))', gap: '1rem' }}>
      {latency.map(([key, raw]) => {
        const value = record(raw);
        return <Metrics key={key} title={label(key) + (value.truncated === true ? ' · bounded sample' : '')} values={[
          ['Eligible samples', value.eligible_samples], ['Sampled values', value.sampled_values],
          ['p50 (seconds)', value.p50_seconds], ['p95 (seconds)', value.p95_seconds],
        ]} />;
      })}
    </div>
    {(burnPairs.length > 0 || lowTraffic.length > 0) && <details>
      <summary>Burn rate and low-traffic observations</summary>
      {burnPairs.length > 0 && <ul>{burnPairs.map((entry, i) => <li key={i}>
        {typeof entry.sli === 'string' ? label(entry.sli) : 'Indicator'} · short {metric(entry.short_burn_rate)} / long {metric(entry.long_burn_rate)}
        {' · threshold '}{metric(entry.threshold)}{' · '}
        {entry.threshold_exceeded === true ? 'Threshold exceeded' : entry.threshold_exceeded === false ? 'Within threshold' : 'Status not reported'}
      </li>)}</ul>}
      {lowTraffic.length > 0 && <ul>{lowTraffic.map((item) => <li key={item}>{item}</li>)}</ul>}
    </details>}
    <Metrics title="Invariant observations" values={Object.entries(record(data.invariant_observations)).map(([key, value]) => [label(key), value])} />
    {typeof data.report_digest === 'string' && <details><summary>Report provenance</summary>
      {typeof data.generated_at === 'string' && <p>Generated {data.generated_at}</p>}
      <p style={{ overflowWrap: 'anywhere' }}>Report digest <code>{data.report_digest}</code></p>
      {typeof data.policy_digest === 'string' && <p style={{ overflowWrap: 'anywhere' }}>Policy digest <code>{data.policy_digest}</code></p>}
    </details>}
  </div>;
}

function DiagnosticsResult({ panel, window }: { panel: Panel; window: Window }) {
  const [snapshot, setSnapshot] = useState<Record<string, unknown> | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  useEffect(() => {
    const abort = new AbortController();
    let active = true;
    const timeout = setTimeout(() => abort.abort(), 15_000);
    async function load() {
      try {
        const response = await apiFetch('/api/v1/operations/' + panel + (panel === 'slo' ? '?window=' + window : ''), { signal: abort.signal, cache: 'no-store' });
        if (!response.ok) throw await apiErrorFromResponse(response, 'Diagnostics unavailable');
        const data = record(await response.json());
        if (!Object.keys(data).length || (panel === 'slo' && data.primary_window !== window)) {
          throw new Error('Diagnostics response does not match the request.');
        }
        if (active) setSnapshot(data);
      } catch (error) {
        if (active) setFailure(getErrorMessage(error, 'Diagnostics unavailable.'));
      } finally {
        clearTimeout(timeout);
      }
    }
    void load();
    return () => { active = false; clearTimeout(timeout); abort.abort(); };
  }, [panel, window]);

  if (failure) return <p role="alert">{failure}</p>;
  if (!snapshot) return <p role="status">Loading diagnostics…</p>;
  if (panel === 'slo') return <Objectives data={snapshot} window={window} />;
  const statuses = (value: unknown): [string, unknown][] => Object.entries(record(value)).map(([name, count]) => [label(name), count]);
  return <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 15rem), 1fr))', gap: '1rem' }}>
    {panel === 'artifacts/lifecycle' ? <>
      <Metrics title="Artifact totals" values={ [['Artifacts', snapshot.artifacts], ['Tombstones', snapshot.tombstones]] } />
      <Metrics title="By retention class" values={statuses(snapshot.by_retention_class)} />
      <Metrics title="Deletion attempts by outcome" values={statuses(snapshot.deletion_attempts)} />
    </> : <>
      <Metrics title="Recorded activity" values={ [['Audit events', snapshot.audit_events], ['Telemetry metrics', snapshot.telemetry_metrics]] } />
      <Metrics title="Outbox by status" values={statuses(snapshot.outbox)} />
      <Metrics title="Reconciliation" values={[
        ...statuses(record(snapshot.reconciliation).by_status),
        ['Expired running leases', record(snapshot.reconciliation).expired_running_leases],
      ]} />
      <Metrics title="AI quota reservations" values={[
        ...statuses(record(snapshot.ai_quota_reservations).by_state),
        ['Expired reservations', record(snapshot.ai_quota_reservations).expired_reserved],
      ]} />
    </>}
  </div>;
}

export function OperationsDiagnostics() {
  const [panel, setPanel] = useState<Panel | null>(null);
  const [window, setWindow] = useState<Window>('24h');
  const [refresh, setRefresh] = useState(0);
  return <Card title="Recorded diagnostics">
    <div className={styles.controls} role="group" aria-label="Diagnostic views">
      {panels.map(({ id, name }) => <Button key={id} type="button" variant={panel === id ? 'primary' : 'secondary'}
        aria-pressed={panel === id} onClick={() => setPanel(id)}>{name}</Button>)}
    </div>
    {panel ? <>
      <div className={styles.controls}>
        {panel === 'slo' && <>
          <label htmlFor="service-objective-window">Window</label>
          <select id="service-objective-window" className={`glass-input ${styles.window}`} value={window} onChange={(event) => {
            const requested = windows.find((entry) => entry === event.target.value);
            if (requested) setWindow(requested);
          }}>{windows.map((value) => <option key={value}>{value}</option>)}</select>
        </>}
        <Button type="button" variant="outline" onClick={() => setRefresh((value) => value + 1)}>Reload diagnostics</Button>
      </div>
      <DiagnosticsResult key={panel + ':' + window + ':' + refresh} panel={panel} window={window} />
    </> : <p>Open a view to retrieve its current server snapshot.</p>}
  </Card>;
}
