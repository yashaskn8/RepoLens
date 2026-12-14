'use client';

import { useId, useRef, useState } from 'react';
import Link from 'next/link';
import { Check, Copy, FileCode2, RotateCcw } from 'lucide-react';
import type { ChatAnswer, Citation } from '@/lib/repositoryChat';
import styles from './chat.module.css';
import { SourceReviewProgress } from './SourceReviewProgress';

const verdict = {
  VERIFIED_STATIC_DEFECT: 'Verified static defect',
  RECORDED: 'Recorded evidence', CONDITIONAL: 'Conditional witness', HYPOTHESIS: 'Hypothesis',
  NAVIGATION: 'Source navigation', UNKNOWN: 'Unknown',
} as const;

function inline(value: string) {
  return value.split(/(`[^`\n]+`|\*\*[^*\n]+\*\*)/g).map((part, index) => part.startsWith('`') && part.endsWith('`')
    ? <code key={index}>{part.slice(1, -1)}</code>
    : part.startsWith('**') && part.endsWith('**') ? <strong key={index}>{part.slice(2, -2)}</strong> : part);
}

function CodeBlock({ code }: { code: string }) {
  const tokens = code.split(/(#[^\n]*|\/\/[^\n]*|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\b(?:async|await|class|const|def|else|except|finally|for|from|function|if|import|let|null|return|throw|try|while|with)\b|\b\d+(?:\.\d+)?\b)/g);
  return <pre className={styles.codeBlock}><code>{tokens.map((token, index) => index % 2
    ? <span className={styles.token} key={index}>{token}</span> : token)}</code></pre>;
}

function Markdown({ text }: { text: string }) {
  const blocks = text.split(/(```[\w-]*\n[\s\S]*?```)/g);
  return <div className={styles.markdown}>
    {blocks.map((block, index) => {
      if (index % 2) return <CodeBlock key={index} code={block.replace(/^```[\w-]*\n|```$/g, '')} />;
      return block.trim().split(/\n\s*\n/).filter(Boolean).map((paragraph, row) => {
        const key = `${index}-${row}`;
        const lines = paragraph.split('\n');
        if (lines.every(line => /^[-*] /.test(line))) return <ul key={key}>{lines.map((line, i) => <li key={i}>{inline(line.slice(2))}</li>)}</ul>;
        if (lines.length === 1 && /^#{1,4} /.test(paragraph)) return <h4 key={key}>{inline(paragraph.replace(/^#{1,4} /, ''))}</h4>;
        return <p key={key}>{inline(paragraph)}</p>;
      });
    })}
  </div>;
}

function citeLabel(cite: Citation) {
  const lines = cite.start ? `:${cite.start}${cite.end && cite.end > cite.start ? `–${cite.end}` : ''}` : '';
  return cite.path ? cite.path + lines : cite.label || cite.ref || 'Recorded evidence';
}

function Cite({ citation, index, id }: { citation: Citation; index: number; id: string }) {
  const href = citation.href && /^\/(?:deepresolve\/evidence\?findingId=[\da-f-]{36}|scans\/[\da-f-]{36}|changes\/[\da-f-]{36}|remediation\?findingId=[\da-f-]{36})$/i.test(citation.href)
    ? citation.href : null;
  const label = `[${index + 1}] ${citeLabel(citation)}`;
  return <div className={styles.citationItem} id={id} tabIndex={-1}>
    <span className={styles.citationLabel}><FileCode2 size={15} aria-hidden="true" />
      {href ? <Link href={href}>{label}</Link> : <span>{label}</span>}
    </span>
    {citation.path && citation.label && <span className={styles.citationKind}>{citation.label}</span>}
    {citation.ref && <code>{citation.ref}</code>}
    {citation.snippet && <CodeBlock code={citation.snippet} />}
  </div>;
}

export function ChatMessage({ result, revision, regenerate, onInvestigationSettled }: {
  result: ChatAnswer; revision: string; regenerate?: () => void;
  onInvestigationSettled: (signal: AbortSignal) => Promise<void>;
}) {
  const [copy, setCopy] = useState('');
  const evidenceId = useId();
  const evidence = useRef<HTMLDetailsElement>(null);
  async function copyAnswer() {
    const references = result.citations.map((cite, index) => `[${index + 1}] ${citeLabel(cite)}${cite.ref ? ` · ${cite.ref}` : ''}`);
    try {
      await navigator.clipboard.writeText([`## ${result.title}`, result.markdown, ...references].join('\n\n'));
      setCopy('Copied');
    } catch {
      setCopy('Clipboard unavailable');
    }
  }
  return <article className={styles.assistant}>
    <div className={styles.answerMeta}><span>DeepResolve</span>
      {!result.source_review_job_id && !result.investigation_job_id && <span data-verdict={result.status}>{verdict[result.status] ?? 'Unknown'}</span>}
    </div>
    <h2>{result.title}</h2>
    <Markdown text={result.markdown} />
    {result.source_review_job_id && <SourceReviewProgress jobId={result.source_review_job_id} revision={revision} />}
    {result.investigation_job_id && <SourceReviewProgress jobId={result.investigation_job_id} revision={revision} onInvestigationSettled={onInvestigationSettled} />}
    {result.citations.length > 0 && <div className={styles.inlineCitations} aria-label="Source citations">
      {result.citations.slice(0, 5).map((cite, index) => cite.path &&
        <button key={index} type="button" aria-controls={evidenceId} onClick={() => {
          if (evidence.current) evidence.current.open = true;
          document.getElementById(`${evidenceId}-${index}`)?.focus();
        }}>[{index + 1}] {citeLabel(cite)}</button>)}
    </div>}
    {(result.citations.length > 0 || result.details.length > 0) && <details className={styles.evidence} id={evidenceId} ref={evidence}>
      <summary>Evidence and reasoning{result.citations.length > 0 ? ` · ${result.citations.length}` : ''}</summary>
      {result.citations.map((citation, index) => <Cite key={index} citation={citation} index={index} id={`${evidenceId}-${index}`} />)}
      {result.details.length > 0 && <ul className={styles.reasoning}>{result.details.map((detail, index) =>
        <li key={index}>{/^[A-Z][A-Z0-9_]+$/.test(detail) ? detail.toLowerCase().replaceAll('_', ' ') : detail}</li>)}</ul>}
    </details>}
    <div className={styles.messageActions}>
      <button type="button" onClick={() => void copyAnswer()} aria-label="Copy answer" title="Copy answer">{copy === 'Copied' ? <Check size={16} /> : <Copy size={16} />}</button>
      {regenerate && <button type="button" onClick={regenerate} aria-label="Regenerate latest answer" title="Regenerate latest answer"><RotateCcw size={16} /></button>}
      <span role="status">{copy}</span>
    </div>
  </article>;
}
