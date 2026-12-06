'use client';

import React from 'react';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { apiFetch } from '@/lib/api';

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : {};
}

function count(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

export function AdaptiveAnalysisPanel({ analysis }: { analysis: unknown }) {
  const view = record(analysis);
  const additional = Array.isArray(view.additional_profiles) ? view.additional_profiles.slice(0, 2).map(record) : [];
  return (
    <>
      <AdaptiveProfile analysis={view} />
      {additional.map((profile, index) => <AdaptiveProfile key={index} analysis={profile} />)}
      <RegistryStatusPanel />
    </>
  );
}

function AdaptiveProfile({ analysis }: { analysis: unknown }) {
  const view = record(analysis);
  const available = view.status === 'completed' && view.classification === 'ADVISORY_ONLY';
  const coverage = record(view.coverage);
  const advisories = Array.isArray(view.advisories) ? view.advisories.map(record) : [];
  const facts = count(view.facts);
  return (
    <Card title="Adaptive deterministic analysis" badge={<Badge variant="tag">Advisory only</Badge>} style={{ marginBottom: '1rem' }}>
      {!available ? (
        <p style={{ color: 'var(--text-secondary)' }}>
          {view.status === 'disabled' ? 'Adaptive analysis was disabled.' : 'Adaptive analysis is unavailable or was not reported.'}
          {' '}This does not establish repository correctness.
        </p>
      ) : (
        <>
          <p style={{ color: 'var(--text-secondary)' }}>
            Learned hypotheses are separate from confirmed findings and require independent verification.
          </p>
          <div className="flex gap-2 flex-wrap mt-3">
            <Badge variant="tag">{typeof view.vocabulary === 'string' ? view.vocabulary : 'Unknown profile'}</Badge>
            <Badge variant="tag">Knowledge version: {count(view.version) ?? 'none'}</Badge>
            <Badge variant="tag">{view.active === true ? 'Qualified rule active' : 'No active learned rule'}</Badge>
          </div>
          <p className="mt-3">
            Admitted files analyzed: {count(coverage.analyzed) ?? 'unknown'} / {count(coverage.admitted_files) ?? 'unknown'}.
            {' '}Coverage: {coverage.complete === true ? 'admitted inputs processed' : 'partial or unavailable'}.
            {' '}Facts: {facts ?? 'unknown'}.
          </p>
          <p style={{ color: 'var(--text-secondary)' }}>
            Unknown facts: {count(coverage.unknown_facts) ?? 'not measured'}.
            {' '}Unsupported functions: {count(coverage.unsupported_functions) ?? 'not measured'}.
            {' '}Input coverage is not semantic completeness.
          </p>
          {advisories.length ? (
            <ul className="mt-3 space-y-2">
              {advisories.slice(0, 128).map((item, index) => (
                <li key={typeof item.fact === 'string' ? item.fact : index} style={{ borderTop: '1px solid var(--border-color)', paddingTop: '0.5rem' }}>
                  <strong>Advisory hypothesis — line {count(item.line) ?? 'unknown'}</strong>
                  <p>Declared: {typeof item.declared_type === 'string' ? item.declared_type : 'unknown'}.
                    {' '}{view.vocabulary === 'default-argument/1' ? 'Default value type' : 'Observed'}: {typeof item.returned_type === 'string' ? item.returned_type : 'unknown'}.</p>
                  <p style={{ color: 'var(--text-muted)', overflowWrap: 'anywhere' }}>
                    Source path identity: {typeof item.path_digest === 'string' ? item.path_digest : 'unknown'}
                    {' '}· Supporting files: {count(item.supporting_files) ?? 'unknown'}
                  </p>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-3">No adaptive advisories were reported. This is not a guarantee that the repository is defect-free.</p>
          )}
          {typeof view.report_digest === 'string' && <p className="mt-3" style={{ color: 'var(--text-muted)', overflowWrap: 'anywhere' }}>Report identity: {view.report_digest}</p>}
        </>
      )}
    </Card>
  );
}


function RegistryStatusPanel() {
  const [status, setStatus] = React.useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState(false);
  async function inspect() {
    if (loading) return;
    setLoading(true);
    setError(false);
    try {
      const response = await apiFetch('/api/v1/adaptive/registry', { cache: 'no-store' });
      if (!response.ok) throw new Error('Registry status unavailable');
      setStatus(record(await response.json()));
    } catch {
      setStatus(null);
      setError(true);
    } finally {
      setLoading(false);
    }
  }
  const experiments = Array.isArray(status?.experiments) ? status.experiments.slice(0, 128).map(record) : [];
  return (
    <Card title="Learning registry" style={{ marginBottom: '1rem' }}>
      <p style={{ color: 'var(--text-secondary)' }}>
        Inspect your current knowledge authority and recorded experiment progress. Signed administrative changes are performed through the operator CLI, not the scan interface.
      </p>
      <div className="mt-3">
        <Button onClick={inspect} disabled={loading}>{loading ? 'Inspecting…' : 'Inspect learning registry'}</Button>
      </div>
      {error && <p role="alert">Registry status unavailable.</p>}
      {status && status.status !== 'available' && <p className="mt-3">Registry: {status.status === 'revoked' ? 'revoked' : status.status === 'disabled' ? 'disabled' : 'unavailable'}.</p>}
      {status?.status === 'available' && (
        <>
          <p className="mt-3">Version: {count(status.version) ?? 'none'} · Key epoch: {count(status.key_epoch) ?? 'unknown'}</p>
          <p>Authority: {status.current_authority_verified === true ? 'verified current version' : 'no approved version'}; {status.externally_anchored === true ? 'externally anchored' : 'not externally anchored'}.</p>
          {experiments.length ? <ul className="mt-3 space-y-2">
            {experiments.map((experiment, index) => <li key={typeof experiment.experiment === 'string' ? experiment.experiment : index}>
              <strong style={{ overflowWrap: 'anywhere' }}>Experiment {typeof experiment.experiment === 'string' ? experiment.experiment : 'unknown'}</strong>
              <p>Development reviews: {count(experiment.development_count) ?? 'unknown'} · Validation reviews: {count(experiment.validation_count) ?? 'unknown'}</p>
              <p>{experiment.current === true ? 'Current approved experiment' : experiment.recorded_qualification_passed === true ? 'Recorded passing qualification (not activation)' : experiment.sealed === true ? 'Sealed, awaiting passing qualification' : 'Development / review'}</p>
            </li>)}
          </ul> : <p>No registered experiments.</p>}
        </>
      )}
    </Card>
  );
}
