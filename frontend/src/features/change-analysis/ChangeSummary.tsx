import React from 'react';
import { ChangeAnalysisResponse } from '@/types/domain';
import { Card } from '@/components/ui/Card';

export interface ChangeSummaryProps {
  analysis: ChangeAnalysisResponse;
  evidenceAvailable?: boolean;
}

export const ChangeSummary: React.FC<ChangeSummaryProps> = ({ analysis, evidenceAvailable = true }) => {
  const getRiskBadgeColor = (risk?: string | null) => {
    switch (risk) {
      case 'CRITICAL':
        return { bg: 'rgba(239, 68, 68, 0.2)', border: '#ef4444', text: '#f87171' };
      case 'HIGH':
        return { bg: 'rgba(249, 115, 22, 0.2)', border: '#f97316', text: '#fb923c' };
      case 'MEDIUM':
        return { bg: 'rgba(234, 179, 8, 0.2)', border: '#eab308', text: '#fde047' };
      case 'LOW':
        return { bg: 'rgba(59, 130, 246, 0.2)', border: '#3b82f6', text: '#60a5fa' };
      default:
        return { bg: 'var(--bg-card)', border: 'var(--border-subtle)', text: 'var(--text-muted)' };
    }
  };

  const complete = analysis.status === 'COMPLETED' && evidenceAvailable;
  const risk = complete && analysis.risk_level && analysis.risk_level !== 'NONE' ? analysis.risk_level : 'UNKNOWN';
  const riskStyle = getRiskBadgeColor(risk);
  const count = (value: number | null | undefined) =>
    complete && typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 'Not evaluated';

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(130px, 1fr))', gap: '0.75rem' }}>
      <Card className="!p-5">
        <div className="metric-label">FILES CHANGED</div>
        <div className="text-2xl font-extrabold text-slate-100 mt-1">
          {count(analysis.changed_files_count)}
        </div>
      </Card>

      <Card className="!p-5">
        <div className="metric-label">SYMBOLS CHANGED</div>
        <div className="text-2xl font-extrabold text-sky-400 mt-1">
          {count(analysis.changed_symbols_count)}
        </div>
      </Card>

      <Card className="!p-5">
        <div className="metric-label">AFFECTED CALLERS</div>
        <div className="text-2xl font-extrabold text-orange-400 mt-1">
          {count(analysis.impacted_symbols_count)}
        </div>
      </Card>

      <Card
        className="!p-5"
        style={{
          border: `1px solid ${riskStyle.border}`,
          background: riskStyle.bg,
        }}
      >
        <div className="metric-label">RECORDED RISK</div>
        <div
          className="text-2xl font-extrabold mt-1"
          style={{ color: riskStyle.text }}
        >
          {risk}
        </div>
      </Card>
    </div>
  );
};
