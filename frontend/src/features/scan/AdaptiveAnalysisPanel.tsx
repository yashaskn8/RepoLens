'use client';

import React from 'react';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';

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
                    {' '}Observed: {typeof item.returned_type === 'string' ? item.returned_type : 'unknown'}.</p>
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
