'use client';

import React, { useEffect, useRef, useState } from 'react';
import { fetchChangeAnalysisReport, getErrorMessage } from '@/lib/api';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';
import { ChangeAnalysisReportResponse } from '@/types/domain';
import { Button } from '@/components/ui/Button';
import { Alert } from '@/components/ui/Alert';

export interface ReviewReportPanelProps {
  report: ChangeAnalysisReportResponse | null;
  copiedReport: boolean;
  copyError: string | null;
  onCopyMarkdown: () => void;
  onDownloadMarkdown: () => void;
}

export const ReviewReportPanel: React.FC<ReviewReportPanelProps> = ({
  report,
  copiedReport,
  copyError,
  onCopyMarkdown,
  onDownloadMarkdown,
}) => {
  return (
    <div>
      <div className="flex justify-between items-center mb-4 flex-wrap gap-3">
        <span className="text-xs text-slate-400">
          Deterministic Markdown Report with full provenance and limitations.
        </span>
        <div className="flex gap-2">
          <Button
            variant="filter"
            size="sm"
            disabled={!report?.markdown_report}
            onClick={onCopyMarkdown}
          >
            {copiedReport ? '✓ Copied!' : '📋 Copy Markdown'}
          </Button>
          <Button
            variant="primary"
            size="sm"
            disabled={!report?.markdown_report}
            onClick={onDownloadMarkdown}
          >
            📥 Download (.md)
          </Button>
        </div>
      </div>

      {copyError && <Alert variant="warning" title="Clipboard unavailable">{copyError}</Alert>}

      {/* Epistemic Guarantee Banner */}
      <div className="p-3 bg-blue-950/20 border border-blue-800/40 rounded-lg mb-4 text-xs text-sky-300">
        🛡️ <strong>Analysis boundary:</strong> The report includes structural evidence, verification status, and disclosed limitations. Repository test suites and CI pipelines were <strong>not executed</strong>.
      </div>

      <pre className="bg-slate-950 border border-white/10 rounded-lg p-5 text-xs font-mono text-slate-200 max-h-[500px] overflow-y-auto whitespace-pre-wrap leading-relaxed">
        {report?.markdown_report || 'No report content was returned.'}
      </pre>
    </div>
  );
};


/** Mounted only inside the authenticated, account-and-analysis-keyed detail workspace. */
export function OwnedReviewReport({ analysisId }: { analysisId: string }) {
  const [report, setReport] = useState<ChangeAnalysisReportResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [retry, setRetry] = useState(0);
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);
  const generation = useRef(0);

  useEffect(() => {
    const current = ++generation.current;
    const controller = new AbortController();
    setReport(null);
    setError(null);
    setLoading(true);
    setCopied(false);
    setCopyError(null);
    const timer = setTimeout(() => {
      if (current !== generation.current) return;
      generation.current += 1;
      controller.abort();
      setError('Report request timed out.');
      setLoading(false);
    }, 15000);
    void fetchChangeAnalysisReport(analysisId, controller.signal).then(value => {
      if (current !== generation.current) return;
      if (value.analysis_id !== analysisId || value.status !== 'COMPLETED' || !value.markdown_report?.trim()) {
        setError('The server did not return a completed report for this analysis.');
        return;
      }
      setReport(value);
    }, err => {
      if (current === generation.current) setError(getErrorMessage(err, 'Unable to load the report.'));
    }).finally(() => {
      clearTimeout(timer);
      if (current === generation.current) setLoading(false);
    });
    return () => {
      generation.current += 1;
      controller.abort();
      clearTimeout(timer);
    };
  }, [analysisId, retry]);

  const currentReport = report?.analysis_id === analysisId ? report : null;

  async function copy() {
    if (!currentReport) return;
    const current = generation.current;
    setCopyError(null);
    setCopied(false);
    try {
      await navigator.clipboard.writeText(currentReport.markdown_report);
      if (current === generation.current) setCopied(true);
    } catch {
      if (current === generation.current) setCopyError('Clipboard access failed. Select the report text or download it instead.');
    }
  }

  function download() {
    if (!currentReport) return;
    const blob = new Blob([currentReport.markdown_report], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = 'repolens-change-' + analysisId.slice(0, 8) + '.md';
    document.body.appendChild(anchor);
    try { anchor.click(); } finally {
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 0);
    }
  }

  if (loading) return <Skeleton height="8rem" />;
  if (error || !currentReport) return <EmptyState title="Change report unavailable" description={error || 'No report was returned.'} actionLabel="Retry report" onAction={() => setRetry(value => value + 1)} />;
  return <ReviewReportPanel report={currentReport} copiedReport={copied} copyError={copyError}
    onCopyMarkdown={() => void copy()} onDownloadMarkdown={download} />;
}
