'use client';

import React, { useState } from 'react';
import Link from 'next/link';
import { useAuth } from '@/context/AuthContext';
import { HealthResponse } from '@/types/domain';
import { ServiceStatus } from './ServiceStatus';
import { RoleBadge } from './RoleBadge';
import { Button } from '@/components/ui/Button';
import styles from './WorkspaceChrome.module.css';
import {
  Search,
  User,
  LogOut,
  LogIn,
  Menu,
} from 'lucide-react';

export interface AppHeaderProps {
  health?: HealthResponse | null;
  onOpenAuthModal: () => void;
  onToggleSidebar?: () => void;
  title?: string;
  hideTitle?: boolean;
  breadcrumbs?: { label: string; href?: string }[];
}

export function AppHeader({
  health,
  onOpenAuthModal,
  onToggleSidebar,
  title,
  hideTitle = false,
  breadcrumbs = [],
}: AppHeaderProps) {
  const { user, isAuthenticated, isOperator, logout } = useAuth();
  const [logoutError, setLogoutError] = useState<string | null>(null);

  return (
    <header className={'glass-header ' + styles.header}>
      {/* Left: Mobile Toggle & Title/Breadcrumbs */}
      <div className={styles.location}>
        {onToggleSidebar && (
          <button
            suppressHydrationWarning
            type="button"
            onClick={onToggleSidebar}
            style={{
              background: 'transparent',
              border: 'none',
              color: 'var(--text-secondary)',
              cursor: 'pointer',
              padding: '0.4rem',
            }}
            className={styles.toggle}
            aria-label="Toggle navigation"
          >
            <Menu size={20} aria-hidden="true" />
          </button>
        )}

        {!hideTitle && (breadcrumbs.length > 0 ? (
          <nav aria-label="Breadcrumb" style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', fontSize: '0.875rem' }}>
            {breadcrumbs.map((crumb, idx) => (
              <React.Fragment key={idx}>
                {idx > 0 && <span style={{ color: 'var(--text-muted)' }}>/</span>}
                {crumb.href ? (
                  <Link
                    href={crumb.href}
                    style={{ color: 'var(--text-secondary)', transition: 'color var(--transition-fast)' }}
                    onMouseEnter={(e) => (e.currentTarget.style.color = 'var(--text-primary)')}
                    onMouseLeave={(e) => (e.currentTarget.style.color = 'var(--text-secondary)')}
                  >
                    {crumb.label}
                  </Link>
                ) : (
                  <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{crumb.label}</span>
                )}
              </React.Fragment>
            ))}
          </nav>
        ) : (
          <h1
            style={{
              fontSize: '1rem',
              fontWeight: 600,
              fontFamily: 'var(--font-display)',
              color: 'var(--text-primary)',
            }}
          >
            {title || 'RepoLens Workspace'}
          </h1>
        ))}
      </div>

      {/* Right: Quick Search + Health Status + User / Operator Pill */}
      <div className={styles.actions}>
        {/* Quick Command Trigger Button */}
        <button
          suppressHydrationWarning
          type="button"
          onClick={() => {
            const event = new KeyboardEvent('keydown', { key: 'k', metaKey: true, bubbles: true });
            window.dispatchEvent(event);
          }}
          style={{
            gap: '0.5rem',
            padding: '0.35rem 0.75rem',
            background: 'rgba(255, 255, 255, 0.04)',
            border: '1px solid var(--border-glass)',
            borderRadius: 'var(--radius-md)',
            color: 'var(--text-muted)',
            fontSize: '0.75rem',
            fontFamily: 'var(--font-sans)',
            cursor: 'pointer',
            transition: 'all var(--transition-fast)',
          }}
          className={styles.quick}
          aria-label="Quick Find"
          aria-keyshortcuts="Control+K Meta+K"
        >
          <Search size={16} aria-hidden="true" />
          <span className={styles.quickLabel}>Quick Find</span>
          <span className={styles.shortcut} aria-hidden="true"
            style={{
              fontFamily: 'var(--font-mono)',
              fontSize: '0.65rem',
              padding: '0.1rem 0.35rem',
              borderRadius: 'var(--radius-xs)',
              background: 'rgba(255, 255, 255, 0.08)',
            }}
          >
            Ctrl / ⌘ K
          </span>
        </button>

        {/* Backend Health Pill */}
        <div
          style={{
            padding: '0.25rem 0.65rem',
            borderRadius: 'var(--radius-full)',
            background: 'rgba(255, 255, 255, 0.03)',
            border: '1px solid var(--border-subtle)',
            gap: '0.4rem',
          }}
          className={styles.health}
        >
          <span style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontFamily: 'var(--font-mono)' }}>
            <ServiceStatus health={health ?? null} />
          </span>
        </div>

        {/* Auth / Role Indicator */}
        {isAuthenticated && user ? (
          <div className={styles.profileGroup}>
            <Link
              href="/account"
              aria-label="Account"
              title={user.email}
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: '0.5rem',
                padding: '0.3rem 0.65rem',
                borderRadius: 'var(--radius-md)',
                background: 'rgba(255, 255, 255, 0.04)',
                border: '1px solid var(--border-glass)',
                transition: 'border-color var(--transition-fast)',
              }}
            >
              <User size={14} style={{ color: isOperator ? 'var(--operator-text)' : 'var(--user-text)' }} />
              <span className={styles.profileName} style={{ fontSize: '0.8125rem', fontWeight: 500, color: 'var(--text-primary)' }}>
                {user.email.split('@')[0]}
              </span>
              <span className={styles.role}><RoleBadge role={user.role} /></span>
            </Link>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => {
                setLogoutError(null);
                void logout().catch(() => setLogoutError('Sign-out failed; your session may still be active.'));
              }}
              title="Sign out"
              aria-label="Sign out"
              style={{ padding: '0.4rem' }}
            >
              <LogOut size={15} />
            </Button>
            {logoutError && <span role="alert" className={styles.authError}>{logoutError}</span>}
          </div>
        ) : (
          <Button
            variant="secondary"
            size="sm"
            onClick={onOpenAuthModal}
            leftIcon={<LogIn size={14} />}
          >
            Sign In
          </Button>
        )}
      </div>
    </header>
  );
}
