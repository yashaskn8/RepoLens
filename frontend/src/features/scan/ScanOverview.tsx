'use client';

import React, { useEffect, useRef, useState } from 'react';
import { Scan } from '@/types/domain';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { downloadScanDataReport } from '@/lib/api';
import { AdaptiveAnalysisPanel } from './AdaptiveAnalysisPanel';

export interface ScanOverviewProps {
  scan: Scan;
}

interface ArchModuleRow {
  module: string;
  files: number;
  symbols: number;
}

interface ArchHubRow {
  file_path: string;
  imported_by_count: number;
  imports_count: number;
}

interface ArchCycleRow {
  files: string[];
  size: number;
}

interface ArchIntelligence {
  code_files?: number;
  total_symbols?: number;
  internal_import_edges?: number;
  top_modules?: ArchModuleRow[];
  dependency_hubs?: ArchHubRow[];
  dependency_cycles?: ArchCycleRow[];
  dependency_cycle_count?: number;
  entrypoints?: { path: string; kind: string }[];
}

function asArchIntelligence(value: unknown): ArchIntelligence | null {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  return value as ArchIntelligence;
}

/** Current backend persists aggregate scan metadata at the top level. */
export function scanOverviewMetadata(metadata?: Record<string, unknown> | null): Record<string, unknown> {
  const extra = metadata?.extra_metadata;
  const legacy = extra && typeof extra === 'object' && !Array.isArray(extra)
    ? extra as Record<string, unknown> : {};
  return { ...legacy, ...metadata };
}

export const ScanOverview: React.FC<ScanOverviewProps> = ({ scan }) => {
  const details = scanOverviewMetadata(scan.model_metadata);
  const archOverview = typeof details.architecture_overview === 'string'
    ? details.architecture_overview
    : undefined;
  const archIntel = asArchIntelligence(details.architecture_intelligence);
  const topModules = Array.isArray(archIntel?.top_modules) ? archIntel.top_modules.slice(0, 6) : [];
  const dependencyHubs = Array.isArray(archIntel?.dependency_hubs) ? archIntel.dependency_hubs.slice(0, 5) : [];
  const dependencyCycles = Array.isArray(archIntel?.dependency_cycles) ? archIntel.dependency_cycles.slice(0, 3) : [];
  const entrypoints = Array.isArray(archIntel?.entrypoints) ? archIntel.entrypoints.slice(0, 5) : [];
  const frameworks = Array.isArray(details.frameworks)
    ? details.frameworks.filter((value): value is string => typeof value === 'string')
    : [];
  const languages = details.languages && typeof details.languages === 'object' && !Array.isArray(details.languages)
    ? Object.entries(details.languages).filter((entry): entry is [string, number] =>
        typeof entry[1] === 'number' && Number.isFinite(entry[1]) && entry[1] >= 0)
    : [];
  const [busy, setBusy] = useState<'markdown' | 'json' | null>(null);
  const [error, setError] = useState<string | null>(null);
  const request = useRef<AbortController | null>(null);

  useEffect(() => {
    setBusy(null);
    setError(null);
    return () => {
      request.current?.abort();
      request.current = null;
    };
  }, [scan.id]);

  async function download(format: 'markdown' | 'json') {
    if (scan.status !== 'COMPLETED' || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(format);
    setError(null);
    try {
      const blob = await downloadScanDataReport(scan.id, format, controller.signal);
      if (controller.signal.aborted || request.current !== controller) return;
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = 'repolens-report-' + scan.id + (format === 'markdown' ? '.md' : '.json');
      document.body.appendChild(anchor);
      try { anchor.click(); } finally {
        anchor.remove();
        window.setTimeout(() => URL.revokeObjectURL(url), 0);
      }
    } catch (err) {
      if (!controller.signal.aborted) setError(err instanceof Error ? err.message : 'Report download failed.');
    } finally {
      if (request.current === controller) {
        request.current = null;
        if (!controller.signal.aborted) setBusy(null);
      }
    }
  }

  return (
    <>
    <AdaptiveAnalysisPanel analysis={details.adaptive_analysis} />
    <Card title="Repository Intelligence & Architecture" badge={<Badge variant="tag">Mapper Analysis</Badge>} style={{ marginBottom: '1rem' }}>
      {archOverview && <p style={{ color: 'var(--text-secondary)' }}>{archOverview}</p>}
      {!archOverview && !languages.length && !frameworks.length && (
        <p style={{ color: 'var(--text-muted)' }}>Architecture summary was not reported for this scan.</p>
      )}
      <div className="flex gap-2 flex-wrap mt-3">
        {languages.map(([lang, count]) => <Badge key={lang} variant="tag">{lang}: {count} files</Badge>)}
        {frameworks.map((fw, index) => <Badge key={fw + index} variant="tag">Framework: {fw}</Badge>)}
        {typeof archIntel?.internal_import_edges === 'number' && (
          <Badge variant="tag">Internal links: {archIntel.internal_import_edges}</Badge>
        )}
        {typeof archIntel?.dependency_cycle_count === 'number' && archIntel.dependency_cycle_count > 0 && (
          <Badge variant="warning">Dependency cycles: {archIntel.dependency_cycle_count}</Badge>
        )}
      </div>
      {(topModules.length > 0 || dependencyHubs.length > 0 || entrypoints.length > 0 || dependencyCycles.length > 0) && (
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
            gap: '0.75rem',
            marginTop: '0.9rem',
            paddingTop: '0.75rem',
            borderTop: '1px solid var(--border-subtle)',
          }}
        >
          {topModules.length > 0 && (
            <div>
              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-muted)', marginBottom: '0.35rem', textTransform: 'uppercase' }}>
                Core Modules
              </div>
              <ul style={{ margin: 0, paddingLeft: '1rem', fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                {topModules.map((mod) => (
                  <li key={mod.module}>
                    <code>{mod.module}</code> — {mod.files} files, {mod.symbols} symbols
                  </li>
                ))}
              </ul>
            </div>
          )}
          {dependencyHubs.length > 0 && (
            <div>
              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-muted)', marginBottom: '0.35rem', textTransform: 'uppercase' }}>
                Dependency Hubs (Blast Radius)
              </div>
              <ul style={{ margin: 0, paddingLeft: '1rem', fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                {dependencyHubs.map((hub) => (
                  <li key={hub.file_path}>
                    <code>{hub.file_path}</code> — {hub.imported_by_count} dependents
                  </li>
                ))}
              </ul>
            </div>
          )}
          {entrypoints.length > 0 && (
            <div>
              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-muted)', marginBottom: '0.35rem', textTransform: 'uppercase' }}>
                Entrypoints
              </div>
              <ul style={{ margin: 0, paddingLeft: '1rem', fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                {entrypoints.map((ep) => (
                  <li key={ep.path}>
                    <code>{ep.path}</code> ({ep.kind === 'http_routes' ? 'HTTP routes' : 'module'})
                  </li>
                ))}
              </ul>
            </div>
          )}
          {dependencyCycles.length > 0 && (
            <div>
              <div style={{ fontSize: '0.75rem', fontWeight: 600, color: 'var(--text-muted)', marginBottom: '0.35rem', textTransform: 'uppercase' }}>
                Internal Dependency Cycles
              </div>
              <ul style={{ margin: 0, paddingLeft: '1rem', fontSize: '0.84rem', color: 'var(--text-secondary)' }}>
                {dependencyCycles.map((cycle, idx) => (
                  <li key={idx}>
                    {cycle.size} files: <code>{cycle.files.slice(0, 3).join(' ↔ ')}</code>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
      <div className="flex gap-2 flex-wrap mt-3">
        <Button variant="secondary" size="sm" disabled={busy !== null || scan.status !== 'COMPLETED'} isLoading={busy === 'markdown'} onClick={() => void download('markdown')}>Export Markdown Report</Button>
        <Button variant="secondary" size="sm" disabled={busy !== null || scan.status !== 'COMPLETED'} isLoading={busy === 'json'} onClick={() => void download('json')}>Export JSON Report</Button>
      </div>
      {error && <p role="alert" style={{ color: 'var(--error-text)', marginTop: '0.75rem' }}>{error}</p>}
    </Card>
    </>
  );
};
