'use client';

import React, { useEffect, useRef, useState } from 'react';
import { Scan } from '@/types/domain';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { downloadScanDataReport } from '@/lib/api';
import { AdaptiveAdvisorySummary } from './AdaptiveAdvisorySummary';

export interface ScanOverviewProps {
  scan: Scan;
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
    <Card title="Repository Intelligence & Architecture" badge={<Badge variant="tag">Mapper Analysis</Badge>} style={{ marginBottom: '1rem' }}>
      {archOverview && <p style={{ color: 'var(--text-secondary)' }}>{archOverview}</p>}
      {!archOverview && !languages.length && !frameworks.length && (
        <p style={{ color: 'var(--text-muted)' }}>Architecture summary was not reported for this scan.</p>
      )}
      <div className="flex gap-2 flex-wrap mt-3">
        {languages.map(([lang, count]) => <Badge key={lang} variant="tag">{lang}: {count} files</Badge>)}
        {frameworks.map((fw, index) => <Badge key={fw + index} variant="tag">Framework: {fw}</Badge>)}
      </div>
      <AdaptiveAdvisorySummary value={details.adaptive_analysis} commit={scan.commit_sha ?? scan.commit_hash} />
      <div className="flex gap-2 flex-wrap mt-3">
        <Button variant="secondary" size="sm" disabled={busy !== null || scan.status !== 'COMPLETED'} isLoading={busy === 'markdown'} onClick={() => void download('markdown')}>Export Markdown Report</Button>
        <Button variant="secondary" size="sm" disabled={busy !== null || scan.status !== 'COMPLETED'} isLoading={busy === 'json'} onClick={() => void download('json')}>Export JSON Report</Button>
      </div>
      {error && <p role="alert" style={{ color: 'var(--error-text)', marginTop: '0.75rem' }}>{error}</p>}
    </Card>
  );
};
