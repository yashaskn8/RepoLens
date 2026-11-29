'use client';

import { useRouter } from 'next/navigation';
import { AppShell } from '@/components/layout/AppShell';
import { WorkspaceNav, type WorkspaceMode } from '@/components/layout/WorkspaceNav';
import { ArchitecturePipeline } from '@/features/landing/ArchitecturePipeline';
import { LandingFeatures } from '@/features/landing/LandingFeatures';
import { LandingHero } from '@/features/landing/LandingHero';

const routes: Record<WorkspaceMode, string> = {
  LANDING: '/',
  SCAN: '/scan',
  CHANGE_ANALYSIS: '/change-analysis',
  ARCHITECTURE: '/architecture',
};

export default function ArchitecturePage() {
  const router = useRouter();
  const navigate = (mode: WorkspaceMode) => {
    if (mode === 'ARCHITECTURE') {
      document.getElementById('engine-pipeline')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    } else router.push(routes[mode]);
  };
  const selectPreset = (url: string, branch: string) => {
    router.push('/scan?repo=' + encodeURIComponent(url) + '&branch=' + encodeURIComponent(branch));
  };

  return (
    <AppShell breadcrumbs={[{ label: 'Architecture' }]} title="Engine Architecture">
      <div className="architecture-explorer">
        <WorkspaceNav currentMode="ARCHITECTURE" onModeChange={navigate} />
        <p style={{ color: 'var(--text-muted)', marginBottom: '1rem' }}>Architecture documentation and conceptual workflow only — not measured repository or scan evidence.</p>
        <LandingHero onNavigate={navigate} onSelectPreset={selectPreset} />
        <section id="engine-pipeline" aria-label="Analysis pipeline" style={{ scrollMarginTop: '5rem' }}>
          <ArchitecturePipeline onNavigate={navigate} />
        </section>
        <LandingFeatures onNavigate={navigate} />
      </div>
    </AppShell>
  );
}
