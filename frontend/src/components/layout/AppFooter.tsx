'use client';

import React from 'react';
import { HealthResponse } from '@/types/domain';
import { ServiceStatus } from './ServiceStatus';
import styles from './WorkspaceChrome.module.css';

export interface AppFooterProps {
  health?: HealthResponse | null;
}

export const AppFooter: React.FC<AppFooterProps> = ({ health }) => {

  return (
    <footer className={'footer-glass ' + styles.footer} style={{ padding: '1.25rem', borderTop: '1px solid var(--border-subtle)' }} role="contentinfo">
      <div className={styles.footerTop}>
        {/* Brand */}
        <div className="flex items-center gap-3">
          <div className="brand-icon w-8 h-8 text-sm" aria-hidden="true">
            RL
          </div>
          <div>
            <div className="text-sm font-bold text-white font-display">RepoLens</div>
            <div className="text-xs text-slate-400">Deterministic Software Intelligence &amp; Verification</div>
          </div>
        </div>

        {/* Tech Stack Pills */}
        <div className={styles.footerTools}>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-900/60 border border-slate-800 text-slate-400">
            Tree-sitter AST
          </span>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-900/60 border border-slate-800 text-slate-400">
            Semgrep
          </span>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-900/60 border border-slate-800 text-slate-400">
            Trivy &amp; OSV
          </span>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-900/60 border border-slate-800 text-slate-400">
            Next.js App Router
          </span>
          <span className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-900/60 border border-slate-800 text-slate-400">
            FastAPI Engine
          </span>
        </div>

        {/* Status Indicator */}
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <ServiceStatus health={health ?? null} />
        </div>
      </div>

      <div className={styles.footerBottom}>
        <p>© {new Date().getFullYear()} RepoLens. Deterministic, LLM-Independent Software Intelligence.</p>
        <p className="font-mono">Evidence-first analysis • Verification has limits</p>
      </div>
    </footer>
  );
};
