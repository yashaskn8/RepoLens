import React from 'react';
import { Button } from '@/components/ui/Button';

export interface FindingsToolbarProps {
  totalCount: number;
  filteredCount: number;
  severityFilter: string;
  onSeverityFilterChange: (sev: string) => void;
}

export const FindingsToolbar: React.FC<FindingsToolbarProps> = ({
  totalCount,
  filteredCount,
  severityFilter,
  onSeverityFilterChange,
}) => {
  const severities = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

  return (
    <div className="flex justify-between items-center flex-wrap gap-4 mb-6">
      <div>
        <h2 className="text-xl font-bold text-slate-100 m-0">
          Recorded findings ({filteredCount} of {totalCount})
        </h2>
        <p className="text-xs text-slate-400 mt-0.5">
          Only the loaded findings are represented; omitted coverage remains unknown.
        </p>
      </div>

      {/* Severity Filter Pills */}
      <div className="flex gap-2 flex-wrap" role="group" aria-label="Filter findings by severity">
        {severities.map((sev) => (
          <Button
            key={sev}
            variant={severityFilter === sev ? 'filter-active' : 'filter'}
            size="sm"
            onClick={() => onSeverityFilterChange(sev)}
            aria-pressed={severityFilter === sev}
          >
            {sev}
          </Button>
        ))}
      </div>
    </div>
  );
};
