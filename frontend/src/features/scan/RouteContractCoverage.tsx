'use client';

import React, { useState } from 'react';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { EmptyState } from '@/components/ui/EmptyState';
import { Button } from '@/components/ui/Button';

function record(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null;
}
function count(value: unknown): number | string {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : 'Not reported';
}
function display(value: unknown): string {
  return typeof value === 'string' && value.trim() ? value : 'Not reported';
}
export function RouteContractCoverage({ metadata }: { metadata?: Record<string, unknown> | null }) {
  const [onlyUnresolved, setOnlyUnresolved] = useState(false);
  const [limit, setLimit] = useState(25);
  const report = record(metadata?.route_contract_coverage);
  if (!report) return <EmptyState title="Route contract evidence unavailable" description="This scan did not report cross-layer API contract matching." />;
  const matches = Array.isArray(report.matches) ? report.matches.map(record).filter((item): item is Record<string, unknown> => item !== null) : null;
  const rows = (matches ?? []).filter(item => !onlyUnresolved || item.status !== 'MATCHED');
  const metrics = [
    ['Frontend requests', report.total_frontend_requests], ['Backend routes', report.total_backend_routes],
    ['Matched', report.matched_count], ['Unmatched', report.unmatched_count],
    ['Method mismatches', report.method_mismatch_count], ['Ambiguous', report.ambiguous_count],
    ['Payload mismatches', report.payload_mismatch_count],
  ] as const;
  return (
    <Card title="Recorded frontend–backend route contracts" style={{ marginBottom: '1rem' }}>
      <p style={{ color: 'var(--text-secondary)', marginBottom: '0.75rem' }}>Static matching evidence from this scan only. A match does not prove runtime compatibility. Unresolved or omitted scope remains unknown.</p>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(135px, 1fr))', gap: '0.75rem' }}>
        {metrics.map(([label, value]) => <div key={label} className="metric-item"><div className="metric-label">{label}</div><div className="metric-value">{count(value)}</div></div>)}
      </div>
      {matches === null ? <EmptyState title="Individual route records unavailable" description="The scan reported aggregate counts but did not provide individual route records." /> :
        <>
          <label style={{ display: 'flex', gap: '0.5rem', margin: '1rem 0' }}><input type="checkbox" checked={onlyUnresolved} onChange={e => { setOnlyUnresolved(e.target.checked); setLimit(25); }} /> Show unresolved contracts only</label>
          {rows.length === 0 && <p style={{ color: 'var(--text-muted)' }}>No recorded rows match this filter. This does not establish complete coverage.</p>}
          {rows.slice(0, limit).map((item, index) => (
            <div key={index} className="glass-panel" style={{ padding: '0.75rem', marginBottom: '0.5rem', overflowWrap: 'anywhere' }}>
              <Badge variant="tag">{display(item.status)}</Badge>
              <p>{display(item.frontend_method)} · {display(item.frontend_file)}{typeof item.frontend_line === 'number' ? ':' + item.frontend_line : ''}</p>
              {typeof item.backend_file === 'string' && <p style={{ color: 'var(--text-secondary)' }}>Backend: {item.backend_file}{typeof item.backend_line === 'number' ? ':' + item.backend_line : ''}</p>}
            </div>
          ))}
          {rows.length > limit && <Button size="sm" variant="secondary" onClick={() => setLimit(value => value + 25)}>Show more ({Math.min(limit, rows.length)} / {rows.length})</Button>}
        </>}
    </Card>
  );
}
