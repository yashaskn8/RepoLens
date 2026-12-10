import Link from 'next/link';

export function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <Link href="/" className="brand-link" aria-label="RepoLens home">
      <span className="brand-mark" aria-hidden="true">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="m12 3 8 4.5-8 4.5-8-4.5L12 3Z" stroke="currentColor" strokeWidth="1.4" />
          <path d="m4 11.5 8 4.5 8-4.5M4 15.5l8 4.5 8-4.5M12 12v8" stroke="currentColor" strokeWidth="1.4" />
        </svg>
      </span>
      {!compact && <span>RepoLens</span>}
    </Link>
  );
}
