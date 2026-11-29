import React from 'react';
import { HealthResponse } from '@/types/domain';

export interface ServiceStatusProps {
  health: HealthResponse | null;
  isLoading?: boolean;
}

export const ServiceStatus: React.FC<ServiceStatusProps> = ({ health, isLoading = false }) => {
  if (isLoading) {
    return (
      <span className="status-badge" role="status" aria-label="Connecting to backend">
        <span className="w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
        Connecting...
      </span>
    );
  }

  if (health) {
    return (
      <span className="status-badge" role="status" aria-label={`Backend service ${health.service} version ${health.version} ${health.status}, database ${health.database}`}>
        <span aria-hidden="true" style={{ color: health.status === 'healthy' ? 'var(--success-text)' : 'var(--warning-text)' }}>●</span>
        {health.status === 'healthy' ? 'Healthy' : 'Degraded'} · {health.database}
      </span>
    );
  }

  return (
    <span className="status-badge status-badge-offline" role="status" aria-label="Backend status unavailable">
      <span className="w-2 h-2 rounded-full bg-red-400" aria-hidden="true" />
      Status unavailable
    </span>
  );
};
