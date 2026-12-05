type AdvisoryProps = { value?: unknown; commit?: string | null };

function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function count(value: unknown): number | null {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 ? value : null;
}

export function AdaptiveAdvisorySummary({ value, commit }: AdvisoryProps) {
  if (value == null) return null;
  const result = record(value);
  const report = record(result.report);
  const coverage = record(report.coverage);
  const version = count(report.version);
  const total = count(coverage.python_files);
  const analyzed = count(coverage.analyzed);
  const unknown = count(coverage.unknown_facts);
  const advisories = Array.isArray(report.advisories) ? report.advisories : null;
  const validCoverage = typeof coverage.complete === 'boolean' &&
    total !== null && analyzed !== null && analyzed <= total;
  const trustedShape = result.classification === 'ADVISORY_ONLY';
  const completed = trustedShape && result.status === 'completed' &&
    report.classification === 'ADVISORY_ONLY' && !!commit && report.revision === commit &&
    validCoverage && version !== null && version > 0 &&
    advisories !== null && advisories.every(item => record(item).status === 'ADVISORY_ONLY');

  return (
    <section aria-label="Adaptive advisories" className="mt-4">
      <h3 className="text-sm font-semibold">Adaptive advisories</h3>
      {completed ? (
        <>
          <p>{advisories.length} {advisories.length === 1 ? 'advisory' : 'advisories'} · Rule version {version}</p>
          <p>{analyzed} of {total} Python files analyzed{coverage.complete ? '' : ' · Partial coverage'}</p>
          {unknown !== null && unknown > 0 && <p>{unknown} unresolved {unknown === 1 ? 'fact' : 'facts'}</p>}
        </>
      ) : (
        <p>{trustedShape && result.status === 'disabled'
          ? 'Adaptive analysis was disabled for this scan.'
          : 'Advisory results are unavailable for this scan.'}</p>
      )}
    </section>
  );
}
