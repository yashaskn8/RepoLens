'use client';

import React from 'react';
import Link from 'next/link';
import { WorkspaceMode } from '@/components/layout/WorkspaceNav';

export interface FeatureItem {
  icon: string;
  title: string;
  badge: string;
  description: string;
  tags: string[];
  targetMode: WorkspaceMode;
  actionText: string;
  href?: string;
}

export const FEATURES_DATA: FeatureItem[] = [
  {
    icon: '🌳',
    title: 'Tree-sitter Syntax Parsing',
    badge: 'Deterministic',
    description:
      'Extracts syntax trees, symbols, routes and relationships for supported languages, with explicit partial-coverage reporting.',
    tags: ['AST Parser', 'Symbol Graph', 'Cross-Language'],
    targetMode: 'SCAN',
    actionText: 'Launch AST Scan →',
  },
  {
    icon: '🤖',
    title: 'Specialist Reasoning and Verification',
    badge: 'Evidence Verification',
    description:
      'Specialist workflows analyze source-derived evidence and separate verification checks limit unsupported claims.',
    tags: ['Source Analysis', 'Independent Checks', 'Coverage Limits'],
    targetMode: 'ARCHITECTURE',
    actionText: 'View Verification Workflow →',
  },
  {
    icon: '📊',
    title: 'PR Impact & Contract Deltas',
    badge: 'PR Analysis',
    description:
      'Compares pinned base and head snapshots for supported structural contract changes and recorded downstream impacts. Coverage is bounded; this may differ from GitHub’s merge-base diff.',
    tags: ['Structural Diff', 'Contract Checks', 'Recorded Impacts'],
    targetMode: 'CHANGE_ANALYSIS',
    actionText: 'Analyze PR Impact →',
  },
  {
    icon: '🛠️',
    title: 'Evidence-Gated Remediation',
    badge: 'Automated Patches',
    description:
      'Confirmed findings can receive recorded guidance and supported patch candidates. Static checks and human review do not establish universal behavioral correctness.',
    tags: ['Patch Diff', 'Deterministic Checks', 'Human-in-the-Loop'],
    targetMode: 'SCAN',
    actionText: 'Browse Suggested Fixes →',
    href: '/findings',
  },
  {
    icon: '🛡️',
    title: 'Static Scanner Coverage',
    badge: 'Static Triangulation',
    description:
      'Records available Semgrep, Trivy and OSV-Scanner observations and coverage; missing tools and incomplete analysis are not clean results.',
    tags: ['Semgrep', 'Trivy', 'OSV-Scanner'],
    targetMode: 'ARCHITECTURE',
    actionText: 'Inspect Static Pipeline →',
  },
  {
    icon: '🚀',
    title: 'GitHub Operator PR Integration',
    badge: 'CI/CD Delivery',
    description:
      'Supports authorized, approval-gated GitHub review comments and remediation delivery when configured.',
    tags: ['PR Review', 'Approval-Gated Delivery', 'Operator Authorization'],
    targetMode: 'CHANGE_ANALYSIS',
    actionText: 'Review Change Analyses →',
  },
];

export interface LandingFeaturesProps {
  onNavigate?: (mode: WorkspaceMode) => void;
}

export function LandingFeatures({ onNavigate }: LandingFeaturesProps) {
  return (
    <section className="mt-12" aria-labelledby="features-section-title">
      <div className="text-center max-w-2xl mx-auto mb-8">
        <div className="hero-pill mb-3">
          <span className="hero-pill-dot" aria-hidden="true" />
          <span>Next-Gen Architecture</span>
        </div>
        <h2 id="features-section-title" className="text-2xl md:text-3xl font-extrabold text-white tracking-tight mb-2">
          Explore RepoLens capabilities
        </h2>
        <p className="text-sm text-slate-400">
          This is a capability overview, not a live readiness certificate. Results and remediation availability depend on the repository, configuration and recorded evidence.
        </p>
      </div>

      <div className="feature-grid">
        {FEATURES_DATA.map((feature, idx) => (
          <div key={idx} className="feature-glass-card">
            <div className="flex items-center justify-between">
              <div className="feature-icon-box" aria-hidden="true">
                {feature.icon}
              </div>
              <span className="badge-tag text-[11px] text-cyan-300 border-cyan-500/30 bg-cyan-950/40">
                {feature.badge}
              </span>
            </div>

            <h3 className="feature-title text-lg font-bold text-white mt-1">
              {feature.title}
            </h3>

            <p className="feature-desc text-xs text-slate-400 leading-relaxed">
              {feature.description}
            </p>

            <div className="flex flex-wrap gap-1.5 pt-2 border-t border-white/5">
              {feature.tags.map((tag, tIdx) => (
                <span
                  key={tIdx}
                  className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-slate-900/60 border border-slate-800 text-slate-400"
                >
                  {tag}
                </span>
              ))}
            </div>

            {feature.href ? (
              <Link className="feature-action-btn" href={feature.href}>{feature.actionText}</Link>
            ) : onNavigate && (
              <button
                type="button"
                className="feature-action-btn"
                onClick={() => onNavigate(feature.targetMode)}
                aria-label={`${feature.actionText} for ${feature.title}`}
              >
                <span>{feature.actionText}</span>
              </button>
            )}
          </div>
        ))}
      </div>

      {/* Architecture Deep-Dive Callout Banner */}
      {onNavigate && (
        <div className="mt-8 p-6 rounded-2xl bg-gradient-to-r from-indigo-950/40 via-purple-950/30 to-slate-900/50 border border-indigo-500/30 flex flex-col md:flex-row items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="text-xs font-bold text-indigo-400 font-mono">4-STAGE VERIFICATION PIPELINE</span>
              <span className="badge-tag text-[10px] text-cyan-300 border-cyan-500/30">Deep Dive</span>
            </div>
            <h3 className="text-lg font-bold text-white">
              Want to see how Tree-sitter and independent verification reduce unsupported findings?
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Explore the deterministic AST parsing, static toolchain triangulation, and bounded patch verification.
            </p>
          </div>
          <button
            type="button"
            className="btn-hero-secondary text-xs shrink-0 whitespace-nowrap"
            onClick={() => onNavigate('ARCHITECTURE')}
          >
            Explore Engine Architecture →
          </button>
        </div>
      )}
    </section>
  );
}

