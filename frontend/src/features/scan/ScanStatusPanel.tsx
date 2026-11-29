import React from 'react';
import { Scan } from '@/types/domain';
import { Card } from '@/components/ui/Card';

export interface ScanStatusPanelProps {
  scan: Scan;
}

export const ScanStatusPanel: React.FC<ScanStatusPanelProps> = ({ scan }) => {
  const isRunning = scan.status === 'PENDING' || scan.status === 'RUNNING';

  const getStatusBadgeStyle = (): React.CSSProperties => {
    if (scan.status === 'COMPLETED') {
      return { background: 'rgba(34, 197, 94, 0.2)', color: '#4ade80' };
    }
    if (scan.status === 'FAILED') {
      return { background: 'rgba(239, 68, 68, 0.2)', color: '#fca5a5' };
    }
    return { background: 'rgba(59, 130, 246, 0.2)', color: '#93c5fd' };
  };

  return (
    <Card
      title="Scan Lifecycle Progress"
      badge={
        <span className="badge-tag" style={getStatusBadgeStyle()}>
          {scan.status}
        </span>
      }
      style={{ marginBottom: '0' }}
    >
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(125px, 1fr))', gap: '0.75rem' }}>
        <div className="metric-item">
          <div className="metric-label">SCAN ID</div>
          <div className="metric-value-mono" style={{ overflowWrap: 'anywhere' }}>{scan.id}</div>
        </div>
        <div className="metric-item">
          <div className="metric-label">REPOSITORY</div>
          <div className="metric-value text-sm" style={{ overflowWrap: 'anywhere' }}>{scan.repository_url}</div>
        </div>
        <div className="metric-item">
          <div className="metric-label">BRANCH</div>
          <div className="metric-value-mono">{scan.branch || scan.requested_branch || 'Not reported'}</div>
        </div>
        <div className="metric-item">
          <div className="metric-label">COMMIT SHA</div>
          <div className="metric-value-mono">{scan.commit_hash || 'Not reported'}</div>
        </div>
        <div className="metric-item">
          <div className="metric-label">REPORTED FINDINGS</div>
          <div className="metric-value text-sky-400 font-bold">
            {scan.status === 'COMPLETED' ? (scan.findings_count ?? 'Not reported') : 'Not available'}
          </div>
        </div>
      </div>

      {isRunning && (
        <div className="mt-5">
          <div className="progress-bar-container" role="progressbar" aria-label="Scan in progress">
            <div className="progress-bar-animated" />
          </div>
          <div className="text-xs text-slate-400 mt-2 text-center">
            Analysis is pending or running. Individual scanner availability is reported in the results.
          </div>
        </div>
      )}
    </Card>
  );
};
