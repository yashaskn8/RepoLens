import React from 'react';
import { ChangeAnalysisTelemetry } from '@/types/domain';
import { Card } from '@/components/ui/Card';
import { Alert } from '@/components/ui/Alert';
import { EmptyState } from '@/components/ui/EmptyState';

export interface ChangeTelemetryPanelProps {
  telemetry: ChangeAnalysisTelemetry | null;
}

export const ChangeTelemetryPanel: React.FC<ChangeTelemetryPanelProps> = ({ telemetry }) => {
  if (!telemetry) return <EmptyState title="No telemetry reported" description="Missing diagnostics are not zero activity or zero risk." />;
  const metrics = [
    ['Execution time', telemetry.duration_ms == null ? null : (telemetry.duration_ms / 1000).toFixed(2) + 's'],
    ['Total tokens', telemetry.total_tokens],
    ['Changed files', telemetry.files_changed],
    ['Changed symbols', telemetry.symbols_changed],
    ['Direct impacts', telemetry.direct_impacts],
    ['Transitive impacts', telemetry.transitive_impacts],
    ['Contract breaks', telemetry.contract_breaks],
    ['Confirmed findings', telemetry.confirmed_findings],
  ] as const;

  return (
    <div>
      {telemetry.is_truncated && <Alert variant="warning" title="Partial analysis coverage">{telemetry.truncation_reason || 'Analysis was truncated; omitted scope remains unknown.'}</Alert>}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(145px, 1fr))', gap: '0.75rem', margin: '0.75rem 0' }}>
        {metrics.map(([label, value]) => (
          <Card key={label} style={{ padding: '1rem' }}>
            <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{label}</div>
            <div style={{ fontSize: '1.2rem', fontWeight: 700 }}>{value ?? 'Not reported'}</div>
          </Card>
        ))}
      </div>
      <details>
        <summary style={{ cursor: 'pointer', color: 'var(--text-secondary)' }}>Additional diagnostic counts</summary>
        <pre style={{ overflowX: 'auto', whiteSpace: 'pre-wrap', padding: '0.75rem', background: 'var(--bg-code)' }}>{JSON.stringify({
          impacts_by_type: telemetry.impacts_by_type,
          impacts_by_severity: telemetry.impacts_by_severity,
          impacts_by_verification_status: telemetry.impacts_by_verification_status,
          review_findings_count: telemetry.review_findings_count,
          supported_inferences: telemetry.supported_inferences,
          rejected_findings: telemetry.rejected_findings,
        }, null, 2)}</pre>
      </details>
    </div>
  );
};
