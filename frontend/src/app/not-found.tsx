import Link from 'next/link';
import { Brand } from '@/components/layout/Brand';

export default function NotFound() {
  return (
    <main className="missing-page">
      <Brand />
      <div>
        <p className="technical-label">404</p>
        <h1>Page unavailable</h1>
        <p>This address may have changed. Return to the workspace or start a repository scan.</p>
        <div className="workspace-heading-actions">
          <Link href="/dashboard" className="prism-button" data-variant="secondary">Open workspace</Link>
          <Link href="/scan" className="prism-button" data-variant="primary">Start a scan</Link>
        </div>
      </div>
    </main>
  );
}
