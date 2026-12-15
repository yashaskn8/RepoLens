import React from 'react';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { Badge } from '@/components/ui/Badge';
import { Alert } from '@/components/ui/Alert';
import { PresetPicker } from '@/features/landing/PresetPicker';
import { Input } from '@/components/ui/Input';

export interface RepositoryScanFormProps {
  repoUrl: string;
  onRepoUrlChange: (url: string) => void;
  branch: string;
  onBranchChange: (branch: string) => void;
  onSubmit: (e: React.FormEvent) => void;
  isSubmitting: boolean;
  isScanRunning: boolean;
  errorMsg: string | null;
}

export type RepositoryScanFieldsProps = Pick<RepositoryScanFormProps, 'repoUrl' | 'onRepoUrlChange' | 'branch' | 'onBranchChange'> & {
  commitSha?: string;
  onCommitShaChange?: (sha: string) => void;
  disabled?: boolean;
};

export function RepositoryScanFields({ repoUrl, onRepoUrlChange, branch, onBranchChange, commitSha, onCommitShaChange, disabled }: RepositoryScanFieldsProps) {
  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(145px, 1fr))', gap: '1rem' }}>
      <Input label="Repository URL" aria-label="GitHub repository URL" required value={repoUrl}
        onChange={e => onRepoUrlChange(e.target.value)} disabled={disabled}
        placeholder="https://github.com/owner/repository" />
      <Input label="Branch (optional)" aria-label="Repository branch" value={branch}
        onChange={e => onBranchChange(e.target.value)} disabled={disabled} placeholder="main" />
      {onCommitShaChange && (
        <Input label="Commit SHA (optional)" aria-label="Pinned commit SHA" value={commitSha || ''}
          onChange={e => onCommitShaChange(e.target.value)} disabled={disabled}
          placeholder="40-hex SHA (optional)" />
      )}
    </div>
  );
}

export const RepositoryScanForm: React.FC<RepositoryScanFormProps> = ({
  repoUrl,
  onRepoUrlChange,
  branch,
  onBranchChange,
  onSubmit,
  isSubmitting,
  isScanRunning,
  errorMsg,
}) => {
  const isBusy = isSubmitting || isScanRunning;

  const handleSelectPreset = (url: string, b: string) => {
    onRepoUrlChange(url);
    onBranchChange(b);
  };

  return (
    <Card
      title="Analyze Public GitHub Repository"
      badge={<Badge variant="tag">AST &amp; Multi-Agent</Badge>}
      style={{ marginBottom: '2rem' }}
    >
      <form onSubmit={onSubmit} className="flex flex-col gap-3">
        <div className="flex gap-3 flex-wrap items-center">
          <RepositoryScanFields repoUrl={repoUrl} onRepoUrlChange={onRepoUrlChange} branch={branch} onBranchChange={onBranchChange} disabled={isBusy} />
          <Button
            type="submit"
            variant="primary"
            disabled={isBusy}
            isLoading={isBusy}
          >
            {isBusy ? 'Analyzing...' : 'Analyze Repository'}
          </Button>
        </div>

        {/* Quick Presets */}
        <PresetPicker onSelect={handleSelectPreset} disabled={isBusy} />

        {errorMsg && <Alert variant="error">{errorMsg}</Alert>}
      </form>
    </Card>
  );
};

