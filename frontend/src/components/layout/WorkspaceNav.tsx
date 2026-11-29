import React from 'react';

export type WorkspaceMode = 'LANDING' | 'SCAN' | 'CHANGE_ANALYSIS' | 'ARCHITECTURE';

export interface WorkspaceNavProps {
  currentMode: WorkspaceMode;
  onModeChange: (mode: WorkspaceMode) => void;
}

export const WorkspaceNav: React.FC<WorkspaceNavProps> = ({ currentMode, onModeChange }) => {
  return (
    <nav className="workspace-nav" aria-label="Workspace Mode Navigation">
      <button
        suppressHydrationWarning
        type="button"
        aria-current={currentMode === 'LANDING' ? 'page' : undefined}
        className={`filter-btn workspace-nav-btn ${currentMode === 'LANDING' ? 'filter-btn-active' : ''}`}
        onClick={() => onModeChange('LANDING')}
      >
        <span aria-hidden="true">🏠</span> Overview
      </button>
      <button
        suppressHydrationWarning
        type="button"
        aria-current={currentMode === 'SCAN' ? 'page' : undefined}
        className={`filter-btn workspace-nav-btn ${currentMode === 'SCAN' ? 'filter-btn-active' : ''}`}
        onClick={() => onModeChange('SCAN')}
      >
        <span aria-hidden="true">🛡️</span> Scan Repository
      </button>
      <button
        suppressHydrationWarning
        type="button"
        aria-current={currentMode === 'CHANGE_ANALYSIS' ? 'page' : undefined}
        className={`filter-btn workspace-nav-btn ${currentMode === 'CHANGE_ANALYSIS' ? 'filter-btn-active' : ''}`}
        onClick={() => onModeChange('CHANGE_ANALYSIS')}
      >
        <span aria-hidden="true">🔍</span> PR Analysis
      </button>
      <button
        suppressHydrationWarning
        type="button"
        aria-current={currentMode === 'ARCHITECTURE' ? 'page' : undefined}
        className={`filter-btn workspace-nav-btn ${currentMode === 'ARCHITECTURE' ? 'filter-btn-active' : ''}`}
        onClick={() => onModeChange('ARCHITECTURE')}
      >
        <span aria-hidden="true">🏗️</span> Code Relationships
      </button>
    </nav>
  );
};
