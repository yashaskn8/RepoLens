'use client';

import React, { useState, useEffect, use, useMemo } from 'react';
import { useRouter } from 'next/navigation';
import { AppShell } from '@/components/layout/AppShell';
import { Card } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';
import { Badge } from '@/components/ui/Badge';
import { Tabs } from '@/components/ui/Tabs';
import { SearchInput, Select } from '@/components/ui/Input';
import { Skeleton } from '@/components/ui/Skeleton';
import { EmptyState } from '@/components/ui/EmptyState';
import { fetchScan, fetchScanFindings, fetchScanTelemetry, explainChainBrainSignal } from '@/lib/api';
import { useAuth } from '@/context/AuthContext';
import { useWorkflowStream } from '@/lib/useWorkflowStream';
import { ScanReportAction } from '@/features/scan/ScanReportAction';
import { ScanOverview } from '@/features/scan/ScanOverview';
import { RouteContractCoverage } from '@/features/scan/RouteContractCoverage';
import { ScanTelemetryPanel } from '@/features/scan/ScanTelemetryPanel';
import { WorkflowTimelineView } from '@/components/WorkflowTimeline';
import { FindingCard } from '@/features/findings/FindingCard';
import { FindingsList } from '@/features/findings/FindingsList';
import { Finding, Scan, ScanTelemetry } from '@/types/domain';
import {
  Scan as ScanIcon,
  ShieldAlert,
  FileCode,
  Activity,
  GitBranch,
  CheckCircle2,
  AlertTriangle,
  Package,
} from 'lucide-react';

interface ScanDetailPageProps {
  params: Promise<{ id: string }>;
}

type JsonRecord = Record<string, unknown>;

function asRecord(value: unknown): JsonRecord {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value as JsonRecord
    : {};
}

function asCount(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? value
    : null;
}

export default function ScanDetailPage({ params }: ScanDetailPageProps) {
  const { id: scanId } = use(params);
  const { user, isLoading: authLoading } = useAuth();
  const accountId = user?.id ?? null;

  // Never mount the private workspace or its credentialed SSE connection
  // without a known account. The key remounts every stateful child when
  // either the tenant or the selected scan changes, even before effects run.
  if (authLoading || !accountId) {
    return (
      <AppShell breadcrumbs={[{ label: 'Scans', href: '/scan' }]} title="Scan Results">
        <EmptyState
          icon={<ShieldAlert size={28} />}
          title={authLoading ? 'Checking session' : 'Sign in to view scan results'}
          description={authLoading
            ? 'Waiting for authentication before loading private scan evidence.'
            : 'Authenticate to view scan evidence and live workflow events.'}
        />
      </AppShell>
    );
  }

  return <ScanDetailWorkspace key={`${accountId}:${scanId}`} scanId={scanId} />;
}

function ScanDetailWorkspace({ scanId }: { scanId: string }) {
  const router = useRouter();

  const [scan, setScan] = useState<Scan | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [telemetry, setTelemetry] = useState<ScanTelemetry | null>(null);
  const [activeTab, setActiveTab] = useState<string>('findings');
  const [expandedFindingId, setExpandedFindingId] = useState<string | null>(null);
  const [chainbrainAiNotes, setChainbrainAiNotes] = useState<Record<number, Record<string, unknown>>>({});
  const [chainbrainAiBusy, setChainbrainAiBusy] = useState<number | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [findingsLoaded, setFindingsLoaded] = useState(false);
  const [findingsRetryKey, setFindingsRetryKey] = useState(0);

  // Filters for findings tab
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');

  // Streaming events for workflow
  const { events, status: streamStatus, error: streamError } = useWorkflowStream(scanId, true);

  useEffect(() => {
    let cancelled = false;
    let findingsRetries = 0;
    let retryTimer: ReturnType<typeof setTimeout> | undefined;

    // A route can open before the durable worker finishes. Poll until terminal
    // status, then fetch artifacts; never install a result from a previous id.
    setScan(null);
    setFindings([]);
    setTelemetry(null);
    setFindingsLoaded(false);
    setChainbrainAiNotes({});
    setChainbrainAiBusy(null);
    setIsLoading(true);

    async function loadData() {
      let terminal = false;
      try {
        const current = await fetchScan(scanId);
        if (cancelled) return;
        setScan(current);
        terminal = current.status === 'COMPLETED' || current.status === 'FAILED';
        if (terminal) {
          const [findingsRes, telemetryRes] = await Promise.allSettled([
            fetchScanFindings(scanId),
            fetchScanTelemetry(scanId),
          ]);
          if (cancelled) return;
          if (findingsRes.status === 'fulfilled') {
            setFindings(findingsRes.value || []);
            setFindingsLoaded(true);
          } else if (current.status === 'COMPLETED' && ++findingsRetries < 4) {
            // A completed worker can still have temporarily unavailable artifacts.
            // Do not render an unavailable response as a clean empty finding list.
            terminal = false;
          }
          if (telemetryRes.status === 'fulfilled') setTelemetry(telemetryRes.value);
        }
      } catch {
        // Retry transient API failures rather than freezing a pending detail page.
      } finally {
        if (!cancelled) {
          setIsLoading(false);
          if (!terminal) retryTimer = setTimeout(loadData, 2000);
        }
      }
    }

    void loadData();
    return () => {
      cancelled = true;
      if (retryTimer) clearTimeout(retryTimer);
    };
  }, [scanId, findingsRetryKey]);

  // Live telemetry is supplementary; never block the authoritative status poll.
  const scanStatus = scan?.status;
  useEffect(() => {
    if (activeTab !== 'raw_details' || !scanStatus || scanStatus === 'COMPLETED' || scanStatus === 'FAILED') return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    async function pollTelemetry() {
      try {
        const current = await fetchScanTelemetry(scanId);
        if (!cancelled) setTelemetry(current);
      } catch {
        // Keep last reported telemetry; status polling remains independent.
      } finally {
        if (!cancelled) timer = setTimeout(pollTelemetry, 15000);
      }
    }
    void pollTelemetry();
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, [scanId, activeTab, scanStatus]);

  // Tab definitions conforming to task requirements
  const tabs = [
    { id: 'findings', label: 'Findings', count: findings.length, icon: <ShieldAlert size={15} /> },
    { id: 'relationships', label: 'Code Relationships', icon: <FileCode size={15} /> },
    { id: 'dependencies', label: 'Dependencies', icon: <Package size={15} /> },
    { id: 'raw_details', label: 'Raw Details', icon: <Activity size={15} /> },
  ];

  // Calculate severity breakdown
  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const mediumCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const lowCount = findings.filter((f) => f.severity === 'LOW' || f.severity === 'INFO').length;

  // Filter findings
  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      const matchesSearch =
        !searchQuery ||
        f.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
        f.description.toLowerCase().includes(searchQuery.toLowerCase()) ||
        f.rule_id?.toLowerCase().includes(searchQuery.toLowerCase()) ||
        f.evidences.some((e) => e.file_path.toLowerCase().includes(searchQuery.toLowerCase()));

      const matchesSeverity = severityFilter === 'ALL' || f.severity === severityFilter;
      return matchesSearch && matchesSeverity;
    });
  }, [findings, searchQuery, severityFilter]);

  // Dependency findings (e.g. from OSV or package manifests)
  const dependencyFindings = useMemo(() => {
    return findings.filter((f) =>
      (f.category && ['dependency', 'osv', 'package', 'cve'].some((k) => f.category?.toLowerCase().includes(k))) ||
      (f.rule_id && f.rule_id.toLowerCase().includes('osv')) ||
      f.evidences.some((e) => ['package.json', 'requirements.txt', 'poetry.lock', 'go.mod', 'cargo.toml'].some((m) => e.file_path.toLowerCase().includes(m)))
    );
  }, [findings]);

  const metadata = asRecord(scan?.model_metadata);
  const scanFailureDescription = metadata.failure_code === 'REPOSITORY_LIMIT_EXCEEDED'
    ? 'The repository exceeds configured acquisition resource limits. Review repository size and the operator resource profile. Findings are unverified.'
    : metadata.failure_code === 'REPOSITORY_UNAVAILABLE'
      ? 'The requested repository revision could not be acquired. Check repository availability and backend diagnostics. Findings are unverified.'
      : 'This scan did not complete; no conclusion about findings can be made.';
  const indexCoverage = asRecord(metadata.index_coverage);
  const analysisScope = asRecord(metadata.analysis_scope);
  const graphCoverage = asRecord(metadata.graph_coverage);
  const analysisCoverage = asRecord(metadata.analysis_coverage);
  const scannerCoverage = Array.isArray(metadata.scanner_coverage)
    ? metadata.scanner_coverage.map(asRecord)
    : [];
  const indexedFiles = asCount(indexCoverage.indexed_files);
  const discoveredFiles = asCount(indexCoverage.discovered_files);
  const reasoningFiles = asCount(analysisScope.files_processed);
  const partialFiles = asCount(indexCoverage.partial_files);
  const excludedByReason = asRecord(indexCoverage.excluded_by_reason);
  const excludedFiles = Object.values(excludedByReason).reduce<number>(
    (total, value) => total + (asCount(value) ?? 0),
    0,
  );
  const graphNodes = asCount(graphCoverage.total_nodes);
  const graphEdges = asCount(graphCoverage.total_edges);
  const unavailableScanners = scannerCoverage.filter(
    (tool) => String(tool.status || '').toUpperCase() !== 'COMPLETED'
  );
  const analysisStatus = String(analysisCoverage.status || '').toUpperCase();
  const unresolvedVerification = asRecord(metadata.unresolved_verification);
  const unresolvedCount = asCount(unresolvedVerification.count) ?? 0;
  const unresolvedObservations = Array.isArray(unresolvedVerification.observations)
    ? unresolvedVerification.observations.map(asRecord) : [];
  const causalIntelligence = asRecord(metadata.causal_intelligence);
  const semanticCoverage = asRecord(causalIntelligence.semantic_coverage);
  const semanticCompletenessStatus = String(semanticCoverage.semantic_completeness_status || '').toUpperCase();
  const causalEngineStatuses = asRecord(causalIntelligence.engine_statuses);
  const causalConclusions = Array.isArray(causalIntelligence.admitted_conclusions)
    ? causalIntelligence.admitted_conclusions.map(asRecord)
    : [];
  const causalProofs = Array.isArray(causalIntelligence.verified_contract_proofs)
    ? causalIntelligence.verified_contract_proofs.map(asRecord)
    : [];
  const causalFlows = Array.isArray(causalIntelligence.semantic_flows)
    ? causalIntelligence.semantic_flows.map(asRecord)
    : [];
  const coverageLimited = Boolean(
    unresolvedCount > 0 || analysisStatus && analysisStatus !== 'COMPLETE'
    || indexCoverage.manifest_truncated === true
    || graphCoverage.complete === false
    || (semanticCompletenessStatus && semanticCompletenessStatus !== 'COMPLETE' && semanticCompletenessStatus !== 'NOT_APPLICABLE')
  );
  const dependencyScanner = scannerCoverage.find(
    (tool) => String(tool.tool || '').toLowerCase().includes('osv')
  );
  const dependencyCoverageComplete = String(dependencyScanner?.status || '').toUpperCase() === 'COMPLETED';
  const chainbrain = asRecord(metadata.supply_chain);
  const chainbrainSignals = Array.isArray(chainbrain.signals)
    ? chainbrain.signals.map(asRecord)
    : [];
  const chainbrainStatus = String(chainbrain.status || 'NOT_RUN').toUpperCase();
  const hasActiveFindingFilters = Boolean(searchQuery.trim() || severityFilter !== 'ALL');

  const repoName = scan
    ? scan.repository_url.replace('https://github.com/', '').replace(/\/$/, '')
    : `Scan ${scanId}`;

  return (
    <AppShell
      breadcrumbs={[
        { label: 'Scans', href: '/scan' },
        { label: repoName },
      ]}
      title="Scan Results"
    >
      <div style={{ display: 'flex', flexDirection: 'column', gap: '1.5rem' }}>
        {/* Workspace Top Action Bar */}
        <div
          className="glass-panel"
          style={{
            padding: '1.25rem 1.75rem',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: '1rem',
            border: '1px solid var(--border-glass-hover)',
          }}
        >
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.25rem' }}>
              <h1
                style={{
                  fontSize: '1.35rem',
                  fontWeight: 800,
                  fontFamily: 'var(--font-display)',
                  color: '#ffffff',
                }}
              >
                {repoName}
              </h1>
              {scan && (
                <Badge
                  variant={
                    scan.status === 'COMPLETED'
                      ? coverageLimited ? 'warning' : 'success'
                      : scan.status === 'FAILED'
                      ? 'error'
                      : 'cyan'
                  }
                  size="sm"
                >
                  {scan.status === 'COMPLETED'
                    ? coverageLimited ? 'Completed — scoped coverage' : 'Analysis Complete'
                    : scan.status}
                </Badge>
              )}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', fontSize: '0.75rem', color: 'var(--text-muted)' }}>
              <span>Branch: {scan?.resolved_branch_or_ref || scan?.branch || 'main'}</span>
              <span>•</span>
              <span style={{ fontFamily: 'var(--font-mono)' }}>Commit: {scan?.commit_hash?.slice(0, 8) || scan?.commit_sha?.slice(0, 8) || 'HEAD'}</span>
            </div>
          </div>

          <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
            {scan && <ScanReportAction scanId={scan.id} scanStatus={scan.status} />}
            <Button
              variant="secondary"
              size="sm"
              onClick={() => router.push(`/deepresolve?scanId=${encodeURIComponent(scan?.id || scanId)}`)}
              leftIcon={<Activity size={14} />}
            >
              DeepResolve &amp; Chat
            </Button>
            <Button
              variant="secondary"
              size="sm"
              onClick={() => router.push(`/change-analysis?repo=${encodeURIComponent(scan?.repository_url || '')}`)}
              leftIcon={<GitBranch size={14} />}
            >
              Analyze Pull Request
            </Button>
            <Button
              variant="glow"
              size="sm"
              onClick={() => router.push(`/scan?repo=${encodeURIComponent(scan?.repository_url || '')}`)}
              leftIcon={<ScanIcon size={14} />}
            >
              Re-Scan
            </Button>
          </div>
        </div>

        {/* ========================================================================= */}
        {/* CLEAR SUMMARY CARD (MANDATORY TASK COMPONENT)                              */}
        {/* ========================================================================= */}
        <div
          className="glass-panel"
          style={{
            padding: '1.5rem',
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
            gap: '1.25rem',
            background: 'linear-gradient(135deg, rgba(99, 102, 241, 0.08) 0%, rgba(56, 189, 248, 0.04) 50%, rgba(8, 12, 28, 0.9) 100%)',
            border: '1px solid var(--border-glass-hover)',
          }}
        >
          {/* Card 1: Repository Name & Branch */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', textTransform: 'uppercase', fontWeight: 600, letterSpacing: '0.04em' }}>
              Repository
            </span>
            <span style={{ fontSize: '1.125rem', fontWeight: 700, color: '#ffffff' }}>
              {repoName}
            </span>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              Branch: <code style={{ fontFamily: 'var(--font-mono)' }}>{scan?.branch || 'main'}</code>
            </span>
          </div>

          {/* Card 2: Files Analyzed */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', textTransform: 'uppercase', fontWeight: 600, letterSpacing: '0.04em' }}>
              Files Analyzed
            </span>
            <span style={{ fontSize: '1.125rem', fontWeight: 700, color: '#ffffff' }}>
              {indexedFiles !== null
                ? discoveredFiles !== null ? `${indexedFiles.toLocaleString()} of ${discoveredFiles.toLocaleString()}` : indexedFiles.toLocaleString()
                : 'Not reported'}
            </span>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              {reasoningFiles !== null
                ? `${reasoningFiles.toLocaleString()} analyzable files inspected${partialFiles ? `; ${partialFiles.toLocaleString()} had bounded fact extraction` : ''}${excludedFiles ? `; ${excludedFiles.toLocaleString()} non-analyzable files inventoried` : ''}`
                : 'Passive source parsing; excluded scope is reported separately'}
            </span>
          </div>

          {/* Card 3: Relationships Discovered */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem' }}>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', textTransform: 'uppercase', fontWeight: 600, letterSpacing: '0.04em' }}>
              Relationships Discovered
            </span>
            <span style={{ fontSize: '1.125rem', fontWeight: 700, color: 'var(--accent-cyan)' }}>
              {graphNodes !== null && graphEdges !== null
                ? `${graphNodes.toLocaleString()} nodes · ${graphEdges.toLocaleString()} links`
                : 'Not reported'}
            </span>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>
              {graphCoverage.complete === true ? 'Complete deterministic graph' : 'Partial deterministic graph; unknown links remain'}
            </span>
          </div>

          {/* Card 4: Findings by Severity */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.45rem' }}>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-muted)', textTransform: 'uppercase', fontWeight: 600, letterSpacing: '0.04em' }}>
              Findings by Severity
            </span>
            {findingsLoaded && scan?.status === 'COMPLETED' ? (
              <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap', alignItems: 'center' }}>
                <Badge variant="critical" size="sm">
                  Critical: {criticalCount}
                </Badge>
                <Badge variant="high" size="sm">
                  High: {highCount}
                </Badge>
                <Badge variant="medium" size="sm">
                  Medium: {mediumCount}
                </Badge>
                <Badge variant="default" size="sm">
                  Low: {lowCount}
                </Badge>
              </div>
            ) : (
              <span role="status" style={{ color: 'var(--warning-text)', fontSize: '0.8125rem' }}>
                Findings not verified — severity counts unknown
              </span>
            )}
          </div>
        </div>

        {/* Causal Intelligence & Semantic Completeness Summary (Functional Exposure) */}
        {scan?.status === 'COMPLETED' && Object.keys(causalIntelligence).length > 0 && (
          <Card
            title="Deterministic Causal Intelligence & Semantic Completeness"
            badge={
              <Badge
                variant={semanticCompletenessStatus === 'COMPLETE' ? 'success' : 'warning'}
                size="sm"
              >
                Semantic: {semanticCompletenessStatus || 'RECORDED'}
              </Badge>
            }
          >
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.85rem', fontSize: '0.8125rem' }}>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: '1rem', color: 'var(--text-secondary)' }}>
                <span>
                  Deeply analyzed:{' '}
                  <strong>
                    {asCount(semanticCoverage.deeply_analyzed_files) ?? asCount(causalIntelligence.files_analyzed) ?? 0}
                    {' / '}
                    {asCount(semanticCoverage.eligible_source_files) ?? asCount(causalIntelligence.files_screened) ?? 0}
                  </strong>{' '}
                  eligible files
                </span>
                <span>•</span>
                <span>Verified-witness files: <strong>{asCount(semanticCoverage.verified_files) ?? 0}</strong></span>
                <span>•</span>
                <span>Pending: <strong>{asCount(semanticCoverage.pending_files) ?? 0}</strong></span>
                <span>•</span>
                <span>Admitted causal conclusions: <strong>{causalConclusions.length}</strong></span>
                <span>•</span>
                <span>Scoped proofs: <strong>{causalProofs.length}</strong></span>
                <span>•</span>
                <span>Semantic flows: <strong>{causalFlows.length}</strong></span>
              </div>

              {Object.keys(causalEngineStatuses).length > 0 && (
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
                  {Object.entries(causalEngineStatuses).map(([eng, rawInfo]) => {
                    const info = asRecord(rawInfo);
                    const st = String(info.status || 'UNKNOWN');
                    const obs = asCount(info.observations) ?? 0;
                    return (
                      <Badge
                        key={eng}
                        variant={st === 'FAILED' ? 'error' : st === 'COMPLETED' ? 'cyan' : 'default'}
                        size="sm"
                      >
                        {eng}: {st} ({obs})
                      </Badge>
                    );
                  })}
                </div>
              )}

              {causalConclusions.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
                  {causalConclusions.slice(0, 6).map((c, idx) => (
                    <div
                      key={`${String(c.code)}-${String(c.path)}-${String(c.line)}-${idx}`}
                      style={{
                        padding: '0.6rem 0.75rem',
                        borderRadius: 'var(--radius-sm)',
                        background: 'rgba(255,255,255,0.03)',
                        border: '1px solid var(--border-subtle)',
                      }}
                    >
                      <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', alignItems: 'center', marginBottom: '0.2rem' }}>
                        <strong style={{ color: '#ffffff' }}>{String(c.code || 'CAUSAL_FINDING')}</strong>
                        <Badge variant="default" size="sm">{String(c.evidence_class || 'CONDITIONAL')}</Badge>
                        <code style={{ fontFamily: 'var(--font-mono)', fontSize: '0.75rem', color: 'var(--accent-cyan)' }}>
                          {String(c.root_cause_path || c.path || '')}:{String(c.root_cause_line || c.line || '')}
                        </code>
                      </div>
                      <div style={{ color: 'var(--text-secondary)' }}>
                        {String(c.violated_invariant || c.symptom || '')}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </Card>
        )}

        {/* Segmented Workspace Navigation Tabs */}
        <div style={{ borderBottom: '1px solid var(--border-subtle)', paddingBottom: '0.5rem' }}>
          <Tabs tabs={tabs} activeTab={activeTab} onChange={setActiveTab} />
        </div>

        {/* Tab 1: Findings (Primary View) */}
        {activeTab === 'findings' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
            {/* Filters Toolbar */}
            <div style={{ display: 'flex', gap: '1rem', flexWrap: 'wrap', alignItems: 'center' }}>
              <div style={{ flex: '1 1 18rem' }}>
                <SearchInput
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onClear={() => setSearchQuery('')}
                  placeholder="Filter by title, file, or rule..."
                />
              </div>

              <div style={{ width: '12rem' }}>
                <Select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value)}
                  options={[
                    { label: 'All Severities', value: 'ALL' },
                    { label: `Critical (${criticalCount})`, value: 'CRITICAL' },
                    { label: `High (${highCount})`, value: 'HIGH' },
                    { label: `Medium (${mediumCount})`, value: 'MEDIUM' },
                    { label: `Low (${findings.filter(f => f.severity === 'LOW').length})`, value: 'LOW' },
                    { label: `Info (${findings.filter(f => f.severity === 'INFO').length})`, value: 'INFO' },
                  ]}
                />
              </div>
            </div>

            {/* Findings List in 4-Question Format */}
            {isLoading ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                <Skeleton height="8rem" />
                <Skeleton height="8rem" />
              </div>
            ) : scan?.status !== 'COMPLETED' || !findingsLoaded ? (
              <EmptyState
                icon={<AlertTriangle size={28} style={{ color: 'var(--warning-text)' }} />}
                title={scan?.status === 'FAILED'
                  ? 'Scan failed — findings unverified'
                  : scan?.status === 'COMPLETED'
                    ? 'Findings unavailable'
                    : 'Waiting for scan results'}
                description={scan?.status === 'FAILED'
                  ? scanFailureDescription
                  : scan?.status === 'COMPLETED'
                    ? 'The analysis reached completion, but the findings endpoint did not return usable results. Check service health and retry.'
                    : 'Analysis is still pending, or its status could not be retrieved. No findings conclusion is available.'}
                actionLabel={scan?.status === 'COMPLETED' ? 'Retry loading findings' : undefined}
                onAction={scan?.status === 'COMPLETED'
                  ? () => setFindingsRetryKey((current) => current + 1)
                  : undefined}
              />
            ) : filteredFindings.length === 0 ? (
              <EmptyState
                icon={coverageLimited
                  ? <AlertTriangle size={28} style={{ color: 'var(--warning-text)' }} />
                  : <CheckCircle2 size={28} style={{ color: 'var(--success-text)' }} />}
                title={hasActiveFindingFilters
                  ? 'No findings match these filters'
                  : coverageLimited ? 'No verified findings in available coverage' : 'No verified findings'}
                description={hasActiveFindingFilters
                  ? 'Clear the filters to review all confirmed findings from this scan.'
                  : coverageLimited
                    ? `This is not a clean bill of health. ${unavailableScanners.length} configured scanner${unavailableScanners.length === 1 ? ' was' : 's were'} unavailable or incomplete, and omitted scope remains unknown.`
                    : 'RepoLens completed the recorded analysis and did not confirm a finding. This does not prove that no defect exists.'}
                actionLabel={hasActiveFindingFilters ? 'Clear Filters' : undefined}
                onAction={hasActiveFindingFilters ? () => {
                    setSearchQuery('');
                    setSeverityFilter('ALL');
                  } : undefined}
              />
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '1rem' }}>
                <div style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>
                  Showing {filteredFindings.length} of {findings.length} findings. Each finding explains what happened, why it matters, where it is, and what to do.
                </div>
                <FindingsList findings={filteredFindings} severityFilter="ALL" onSeverityFilterChange={setSeverityFilter}
                  expandedFindingId={expandedFindingId} onToggleExpand={id => setExpandedFindingId(current => current === id ? null : id)} showToolbar={false} />
              </div>
            )}
          </div>
        )}

        {/* A static example must never appear as scan-specific evidence. */}
        {activeTab === 'relationships' && (
          <div>
            {scan?.status === 'COMPLETED' && <><ScanOverview scan={scan} /><RouteContractCoverage metadata={scan.model_metadata} /></>}
            <EmptyState
              title="Scan-specific relationship graph unavailable"
              description="This screen does not yet expose verified symbol nodes and dependency edges for this scan. No illustrative graph is presented as measured scan evidence."
            />
          </div>
        )}

        {/* Tab 3: Dependencies */}
        {activeTab === 'dependencies' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
            <Card title="ChainBrain · Supply-Chain Risk Signals">
              <p className="text-sm text-slate-300">
                Offline, evidence-backed heuristic assessment of npm and Python dependency declarations,
                install hooks and lockfile integrity. A signal is not proof of malicious code.
                Maintainer reputation, registry telemetry and AI enrichment have not been verified.
              </p>
              <p className="text-xs text-slate-400 mt-2" role="status">
                Assessment: {chainbrainStatus}
                {chainbrainStatus === 'COMPLETED'
                  ? ` · ${String(chainbrain.total_signals ?? chainbrainSignals.length)} risk signals`
                  : ' · risk level unknown until a successful assessment'}
              </p>
              {chainbrainStatus !== 'COMPLETED' && (
                <p className="text-sm text-amber-300 mt-3">
                  ChainBrain did not complete. Do not interpret missing signals as a clean package inventory.
                </p>
              )}
              {chainbrainSignals.length > 0 && (
                <ul className="mt-4 space-y-3">
                  {chainbrainSignals.map((signal, index) => (
                    <li key={String(signal.rule_id) + String(signal.file_path) + index}
                      className="rounded-md border border-white/10 p-3">
                      <div className="font-semibold text-sm text-white">
                        {String(signal.title ?? 'Package risk signal')}
                      </div>
                      <div className="text-xs text-slate-400 mt-1">
                        {String(signal.severity ?? 'UNKNOWN')} · {String(signal.rule_id ?? 'rule unavailable')}
                        {' · '}{String(signal.file_path ?? 'unknown file')}
                        {typeof signal.line_number === 'number' ? `:${signal.line_number}` : ''}
                      </div>
                      <p className="text-sm text-slate-300 mt-2">{String(signal.description ?? '')}</p>
                      <p className="text-xs text-slate-400 mt-1">
                        Heuristic risk score: {typeof signal.risk_score === 'number' ? signal.risk_score : 'unknown'}/100
                        {' · Not a maliciousness probability'}
                      </p>
                      <button
                        type="button"
                        className="filter-btn mt-2"
                        disabled={chainbrainAiBusy !== null || scan?.status !== 'COMPLETED'}
                        onClick={async () => {
                          if (!scan) return;
                          setChainbrainAiBusy(index);
                          try {
                            const note = await explainChainBrainSignal(scan.id, index);
                            setChainbrainAiNotes((previous) => ({ ...previous, [index]: note }));
                          } catch {
                            setChainbrainAiNotes((previous) => ({
                              ...previous, [index]: { ai_status: 'unavailable', explanation: String(signal.description ?? '') },
                            }));
                          } finally {
                            setChainbrainAiBusy(null);
                          }
                        }}
                      >
                        {chainbrainAiBusy === index ? 'Explaining…' : 'Ask AI to explain (if enabled)'}
                      </button>
                      {chainbrainAiNotes[index] && (
                        <div className="text-xs text-slate-300 mt-2" role="status">
                          {String(chainbrainAiNotes[index].ai_status) === 'model_generated_unverified' ? (
                            <>
                              <p>{String(chainbrainAiNotes[index].ai_explanation ?? '')}</p>
                              <p className="mt-1">{String(chainbrainAiNotes[index].ai_review_step ?? '')}</p>
                              <p className="text-amber-300 mt-1">AI narrative is unverified; risk scores and evidence remain deterministic.</p>
                            </>
                          ) : (
                            <p>AI explanation unavailable. The evidence-backed description above remains authoritative.</p>
                          )}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {chainbrain.items_truncated === true && (
                <p className="text-xs text-amber-300 mt-3">
                  Only the first 60 signals are shown. Do not treat this panel as complete.
                </p>
              )}
              {chainbrainStatus === 'COMPLETED' && chainbrainSignals.length === 0 && (
                <p className="text-sm text-slate-300 mt-3">
                  No ChainBrain heuristic signals were detected in the inspected metadata;
                  this does not certify package safety.
                </p>
              )}
            </Card>
            <div
              className="glass-panel"
              style={{
                padding: '1.5rem',
                display: 'flex',
                flexDirection: 'column',
                gap: '1rem',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                <Package size={18} style={{ color: 'var(--accent-cyan)' }} />
                <h3 style={{ fontSize: '1.0625rem', fontWeight: 700, fontFamily: 'var(--font-display)', color: '#ffffff' }}>
                  Dependency Vulnerability Status
                </h3>
              </div>

              {scan?.status !== 'COMPLETED' || !findingsLoaded ? (
                <EmptyState
                  icon={<AlertTriangle size={24} style={{ color: 'var(--warning-text)' }} />}
                  title="Dependency evidence unavailable"
                  description="Waiting for completed scan findings. A missing response cannot establish zero dependency vulnerabilities."
                />
              ) : dependencyFindings.length === 0 ? (
                <EmptyState
                  icon={dependencyCoverageComplete
                    ? <CheckCircle2 size={24} style={{ color: 'var(--success-text)' }} />
                    : <AlertTriangle size={24} style={{ color: 'var(--warning-text)' }} />}
                  title={dependencyCoverageComplete ? 'No verified vulnerable dependencies' : 'Dependency scan unavailable'}
                  description={dependencyCoverageComplete
                    ? 'The configured dependency scanner completed and did not produce a confirmed dependency finding.'
                    : 'RepoLens could not complete its configured dependency-vulnerability scanner. Dependency risk remains unknown for this scan.'}
                />
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
                  <span style={{ fontSize: '0.8125rem', color: 'var(--text-secondary)' }}>
                    Found {dependencyFindings.length} package dependency vulnerabilities:
                  </span>
                  {dependencyFindings.map((finding) => (
                    <FindingCard
                      key={finding.id}
                      finding={finding}
                      isExpanded={expandedFindingId === finding.id}
                      onToggleExpand={() =>
                        setExpandedFindingId(expandedFindingId === finding.id ? null : finding.id)
                      }
                    />
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {unresolvedCount > 0 && (
          <div className="glass-panel" style={{ padding: '1rem 1.25rem' }}>
            <h3>Unresolved verification — {unresolvedCount} candidate(s)</h3>
            <p>These observations are not verified vulnerabilities and are excluded from confirmed severity totals. Scanner-reported severity is not an independently justified risk rating.</p>
            <details>
              <summary>Review available unresolved observations</summary>
              {unresolvedObservations.map((observation, index) => (
                <div key={index} style={{ marginTop: '0.75rem' }}>
                  <strong>{String(observation.title || 'Unresolved candidate')}</strong>
                  <div>{String(observation.file_path || '')} · {String(observation.detector_id || '')}</div>
                  {Boolean(observation.package_identity) && <div>Reported package: {String(observation.package_identity)} @ {String(observation.package_version || 'Unknown')}</div>}
                  <div>Reported severity: {String(observation.reported_severity || 'Unknown')}</div>
                  {Boolean(observation.advisory_range_state) && <div>Independent advisory range: {String(observation.advisory_range_state)}</div>}
                  {Boolean(observation.contextual_priority) && <div>Configuration review priority: {String(observation.contextual_priority)} (not verified vulnerability severity)</div>}
                  <div>{String(observation.reason || 'Insufficient evidence')}</div>
                </div>
              ))}
              {unresolvedVerification.truncated === true && <p>Only the first 100 observations are shown.</p>}
            </details>
          </div>
        )}

        {/* Tab 4: Raw Details (Collapsible & Organized) */}
        {activeTab === 'raw_details' && (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
            {telemetry ? <ScanTelemetryPanel telemetry={telemetry} /> : (
              <EmptyState title="Execution telemetry unavailable" description={scan?.status === 'RUNNING' ? 'Waiting for reported metrics; the scan may still be running.' : 'No telemetry was reported for this scan.'} />
            )}
            <WorkflowTimelineView events={events} status={streamStatus} error={streamError} autoScroll={false} showPayload={false} />
          </div>
        )}
      </div>
    </AppShell>
  );
}
