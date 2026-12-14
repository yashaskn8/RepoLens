'use client';

import { Fragment, useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import Link from 'next/link';
import { ArrowUp, GitBranch, Layers, Moon, PanelLeftClose, PanelLeftOpen, Pencil, Plus, Search, Square, Sun, Trash2 } from 'lucide-react';
import { AppShell } from '@/components/layout/AppShell';
import { useAuth } from '@/context/AuthContext';
import { ApiError, getErrorMessage, listScans } from '@/lib/api';
import { deepResolvePreviewEnabled, isFindingId } from '@/lib/deepResolve';
import {
  createConversation, deleteConversation, fetchConversation, fetchConversations, postTurn, renameConversation,
  type Chat, type ChatSummary,
} from '@/lib/repositoryChat';
import type { Scan } from '@/types/domain';
import { ChatMessage } from './ChatMessage';
import styles from './chat.module.css';

type Snapshot = Scan & { commit_hash: string };
const branchName = (scan: Scan) => scan.resolved_branch_or_ref || scan.branch || scan.requested_branch || 'Unspecified ref';
const shortRepo = (url: string) => url.replace(/^https:\/\/(?:www\.)?github\.com\//i, '').replace(/\.git$/, '');
const suggestions = [
  ...(deepResolvePreviewEnabled ? ['Investigate possible critical errors'] : []),
  'Explain the repository architecture', 'What changed in this commit?', 'Summarize ChainBrain signals',
];

function ChatSession() {
  const [history, setHistory] = useState<ChatSummary[]>([]);
  const [snapshots, setSnapshots] = useState<Snapshot[]>([]);
  const [indexing, setIndexing] = useState(false);
  const [ready, setReady] = useState(false);
  const [retryLoad, setRetryLoad] = useState(0);
  const [filter, setFilter] = useState('');
  const [active, setActive] = useState('');
  const [chat, setChat] = useState<Chat | null>(null);
  const [selected, setSelected] = useState('');
  const [draft, setDraft] = useState('');
  const [problem, setProblem] = useState('');
  const [pending, setPending] = useState<{ text: string; replacing: boolean } | null>(null);
  const [collapsed, setCollapsed] = useState(false);
  const [mobileHistory, setMobileHistory] = useState(false);
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [manage, setManage] = useState<'rename' | 'delete' | null>(null);
  const [title, setTitle] = useState('');
  const [saving, setSaving] = useState(false);
  const request = useRef<AbortController | null>(null);
  const list = useRef<HTMLDivElement>(null);
  const composer = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    const id = new URLSearchParams(window.location.search).get('chat');
    if (id && isFindingId(id)) setActive(id);
    try { if (window.localStorage.getItem('repolens-chat-theme') === 'light') setTheme('light'); } catch { /* optional preference */ }
    return () => {
      const running = request.current;
      request.current = null;
      running?.abort();
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;

    function acceptScans(scans: Scan[]) {
      if (controller.signal.aborted) return;
      const available = scans.filter((scan): scan is Snapshot => scan.status === 'COMPLETED' && /^[0-9a-f]{40}$/.test(scan.commit_hash || ''));
      setSnapshots(available);
      setSelected(value => available.some(scan => scan.id === value) ? value : available[0]?.id || '');
      const pending = scans.some(scan => scan.status === 'PENDING' || scan.status === 'RUNNING');
      setIndexing(pending);
      if (pending) timer = setTimeout(refreshSnapshots, 5000);
    }

    function refreshSnapshots() {
      void listScans(100, 0, controller.signal).then(acceptScans).catch(() => {
        if (!controller.signal.aborted) timer = setTimeout(refreshSnapshots, 15000);
      });
    }

    void Promise.all([fetchConversations(controller.signal), listScans(100, 0, controller.signal)])
      .then(([items, scans]) => {
        if (controller.signal.aborted) return;
        setHistory(items);
        acceptScans(scans);
        setReady(true);
      }).catch(error => { if (!controller.signal.aborted) setProblem(getErrorMessage(error, 'Could not load conversation history.')); });
    return () => { controller.abort(); clearTimeout(timer); };
  }, [retryLoad]);

  useEffect(() => {
    const url = new URL(window.location.href);
    if (active) url.searchParams.set('chat', active);
    else url.searchParams.delete('chat');
    // Preserve a deep link during the initial read of the browser URL.
    if (!active && url.searchParams.toString() !== new URL(window.location.href).searchParams.toString() && !ready) return;
    window.history.replaceState(null, '', url);
  }, [active, ready]);

  useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    void fetchConversation(active, controller.signal).then(value => {
      if (controller.signal.aborted) return;
      if (value.id !== active) throw new Error('Conversation identity mismatch.');
      setChat(current => current?.id === value.id && current.version > value.version ? current : value);
    }).catch(error => {
      if (!controller.signal.aborted) setProblem(getErrorMessage(error, 'Could not open this conversation.'));
    });
    return () => controller.abort();
  }, [active]);

  const current = chat?.id === active ? chat : null;
  const refreshInvestigation = useCallback(async (signal: AbortSignal) => {
    const updated = await fetchConversation(active, signal);
    if (signal.aborted || updated.id !== active) return;
    setChat(previous => previous?.id === updated.id && previous.version <= updated.version ? updated : previous);
  }, [active]);
  const snapshot = snapshots.find(scan => scan.id === (current?.scan_id || selected));
  const repository = snapshot?.repository_url || '';
  const branch = snapshot ? branchName(snapshot) : '';
  const repositories = [...new Set(snapshots.map(scan => scan.repository_url))];
  const branches = [...new Set(snapshots.filter(scan => scan.repository_url === repository).map(branchName))];
  const revisions = snapshots.filter(scan => scan.repository_url === repository && branchName(scan) === branch);
  const busy = pending !== null || saving;
  const canAsk = (active ? Boolean(current) : Boolean(snapshot)) && !busy;

  useEffect(() => {
    if (list.current) list.current.scrollTop = list.current.scrollHeight;
  }, [current, pending?.text]);

  function selectChat(id: string) {
    if (busy) return;
    if (id && id === active) { setMobileHistory(false); return; }
    setActive(id);
    setChat(null);
    setManage(null);
    setMobileHistory(false);
    setProblem('');
    setDraft('');
    if (!id) composer.current?.focus();
  }

  function remember(value: Chat | ChatSummary) {
    const { id,scan_id,revision,title,updated_at,version } = value;
    setHistory(items => [{ id,scan_id,revision,title,updated_at,version }, ...items.filter(item => item.id !== id)]);
  }

  async function submit(question: string, replace?: string) {
    const text = question.trim();
    if (!text || request.current || !canAsk) return;
    const controller = new AbortController();
    request.current = controller;
    setPending({ text, replacing: Boolean(replace) });
    setProblem('');
    let target = current;
    const timer = window.setTimeout(() => controller.abort('timeout'), 45_000);
    try {
      if (!target) {
        if (!snapshot) return;
        target = await createConversation(snapshot.id, snapshot.commit_hash, controller.signal);
        if (controller.signal.aborted) return;
        setChat(target);
        setActive(target.id);
        remember(target);
      }
      const result = await postTurn(target, text, crypto.randomUUID(), replace, controller.signal);
      if (controller.signal.aborted) return;
      if (result.id !== target.id || result.revision !== target.revision || result.scan_id !== target.scan_id) {
        throw new Error('Conversation response did not match its saved revision.');
      }
      setChat(result);
      remember(result);
      if (!replace) setDraft('');
    } catch (error) {
      if (request.current !== controller) return;
      const stopped = controller.signal.aborted;
      setProblem(stopped ? controller.signal.reason === 'timeout' ? 'The answer timed out. Reopen the conversation to check saved responses.' :
        'Stopped waiting for the answer. If the server finished, the response will be in your history.' : getErrorMessage(error, 'Could not answer your question.'));
      if (target && (stopped || error instanceof ApiError && error.status === 409)) {
        const canonical = await fetchConversation(target.id, AbortSignal.timeout(5000)).catch(() => null);
        if (canonical?.id === target.id && request.current === controller) { setChat(canonical); remember(canonical); }
      }
    } finally {
      window.clearTimeout(timer);
      if (request.current === controller) { request.current = null; setPending(null); }
    }
  }

  async function updateHistory(event: FormEvent) {
    event.preventDefault();
    if (!current || saving) return;
    setProblem('');
    setSaving(true);
    try {
      if (manage === 'delete') {
        await deleteConversation(current.id);
        setHistory(items => items.filter(item => item.id !== current.id));
        setActive('');
        setChat(null);
        setDraft('');
      } else {
        const updated = await renameConversation(current.id, title.trim());
        remember(updated);
        setChat({ ...current, ...updated });
      }
      setManage(null);
    } catch (error) { setProblem(getErrorMessage(error, 'Could not update this conversation.')); }
    finally { setSaving(false); }
  }

  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    try { window.localStorage.setItem('repolens-chat-theme', next); } catch { /* optional preference */ }
  }

  return <div className={styles.chat} data-theme={theme} data-collapsed={collapsed}>
    <aside className={styles.history} data-open={mobileHistory} aria-label="Conversation history">
      <div className={styles.historyTop}>
        <button type="button" className={styles.newChat} disabled={busy} onClick={() => selectChat('')} title="New chat"><Plus size={18} /><span>New chat</span></button>
        <button type="button" className={styles.iconButton} aria-label={collapsed ? 'Expand history' : 'Collapse history'} title={collapsed ? 'Expand history' : 'Collapse history'}
          onClick={() => { setCollapsed(value => !value); setMobileHistory(false); }}>
          {collapsed ? <PanelLeftOpen size={18} /> : <PanelLeftClose size={18} />}
        </button>
      </div>
      <div className={styles.historyContent}>
        <label className={styles.search}><Search size={15} aria-hidden="true" /><input value={filter} onChange={event => setFilter(event.target.value)} placeholder="Search history" aria-label="Search conversations" /></label>
        <nav className={styles.historyList} aria-label="Saved conversations">
          {history.filter(item => item.title.toLowerCase().includes(filter.toLowerCase())).map(item =>
            <button type="button" key={item.id} disabled={busy} onClick={() => selectChat(item.id)} aria-current={item.id === active ? 'page' : undefined} title={item.title}>{item.title}</button>)}
          {ready && !history.length && <p>Saved conversations appear here.</p>}
          {ready && history.length > 0 && !history.some(item => item.title.toLowerCase().includes(filter.toLowerCase())) && <p>No matching conversations.</p>}
        </nav>
      </div>
      {deepResolvePreviewEnabled && <Link href="/deepresolve/evidence" className={styles.inspectorLink}>Open evidence inspector</Link>}
    </aside>

    <section className={styles.conversation} aria-label="DeepResolve conversation">
      <header className={styles.toolbar}>
        <div className={styles.toolbarTitle}>
          <button type="button" className={`${styles.iconButton} ${styles.mobileToggle}`} aria-label="Toggle conversation history" aria-expanded={mobileHistory}
            onClick={() => { setCollapsed(false); setMobileHistory(value => !value); }}><PanelLeftOpen size={19} /></button>
          <span className={styles.mark}><Layers size={18} /></span>
          <div><h1>DeepResolve</h1><span>Repository chat</span></div>
        </div>
        <div className={styles.toolbarActions}>
          {current && <>
            <button type="button" className={styles.iconButton} disabled={busy} title="Rename conversation" aria-label="Rename conversation" onClick={() => { setTitle(current.title); setManage('rename'); }}><Pencil size={16} /></button>
            <button type="button" className={styles.iconButton} disabled={busy} title="Delete conversation" aria-label="Delete conversation" onClick={() => setManage('delete')}><Trash2 size={16} /></button>
          </>}
          <button type="button" className={styles.iconButton} aria-label={`Use ${theme === 'dark' ? 'light' : 'dark'} theme`} onClick={toggleTheme}>
            {theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}
          </button>
        </div>
      </header>

      <div className={styles.snapshot} aria-label="Repository snapshot">
        <GitBranch size={17} aria-hidden="true" />
        <label>Repository<select aria-label="Repository" value={repository} disabled={Boolean(active) || busy || !snapshots.length} onChange={event => setSelected(snapshots.find(scan => scan.repository_url === event.target.value)?.id || '')}>
          {!repository && <option value="">Select a repository</option>}
          {repositories.map(url => <option key={url} value={url}>{shortRepo(url)}</option>)}
        </select></label>
        <label>Branch<select aria-label="Branch" value={branch} disabled={Boolean(active) || busy || !branches.length} onChange={event => setSelected(snapshots.find(scan => scan.repository_url === repository && branchName(scan) === event.target.value)?.id || '')}>
          {!branch && <option value="">Select a branch</option>}{branches.map(name => <option key={name}>{name}</option>)}
        </select></label>
        <label>Commit<select aria-label="Commit" value={snapshot?.id || ''} disabled={Boolean(active) || busy || !revisions.length} onChange={event => setSelected(event.target.value)}>
          {!snapshot && <option value="">{current?.revision.slice(0, 12) || 'Select a commit'}</option>}
          {revisions.map(scan => <option key={scan.id} value={scan.id}>{scan.commit_hash.slice(0, 12)} · {scan.created_at.slice(0, 10)}</option>)}
        </select></label>
        {indexing && <span className={styles.indexing} role="status">New snapshots will appear when analysis finishes.</span>}
      </div>

      {manage && current && <form className={styles.manage} onSubmit={event => void updateHistory(event)}>
        {manage === 'rename' ? <label>Conversation title<input value={title} maxLength={120} onChange={event => setTitle(event.target.value)} required autoFocus /></label> :
          <p>Delete “{current.title}” and its saved messages?</p>}
        <button type="submit" disabled={saving || manage === 'rename' && !title.trim()}>{manage === 'delete' ? 'Delete conversation' : 'Save title'}</button>
        <button type="button" disabled={saving} onClick={() => setManage(null)}>Cancel</button>
      </form>}

      <div ref={list} className={styles.thread} aria-label="Conversation messages">
        <div className={styles.threadContent}>
          {!current?.turns.length && !pending && <div className={styles.welcome}>
            <span className={styles.welcomeMark}><Layers size={29} strokeWidth={1.45} /></span>
            <h2>{active && !current ? 'Opening conversation…' : 'What are you investigating?'}</h2>
            <p>{ready && !snapshots.length ? 'Run a repository scan to select a completed snapshot.' : 'Ask about source, architecture, changes, or a failure in this snapshot.'}</p>
            {ready && !snapshots.length ? <Link href="/scan">Open repository scan</Link> : !active && <div className={styles.suggestions}>
              {suggestions.map(question => <button type="button" key={question} onClick={() => { setDraft(question); composer.current?.focus(); }}>{question}</button>)}
            </div>}
          </div>}
          {current?.turns.map((turn, index) => <Fragment key={turn.id}>
            <div className={styles.userMessage}><p>{turn.question}</p></div>
            <ChatMessage result={turn.answer} revision={current.revision} onInvestigationSettled={refreshInvestigation}
              regenerate={index === current.turns.length - 1 && !busy ? () => void submit(turn.question, turn.id) : undefined} />
          </Fragment>)}
          {pending && <>
            {!pending.replacing && <div className={styles.userMessage}><p>{pending.text}</p></div>}
            <p role="status" className={styles.progress}>Checking the selected snapshot and its recorded evidence…</p>
          </>}
        </div>
      </div>

      <form className={styles.composerPanel} onSubmit={event => { event.preventDefault(); void submit(draft); }}>
        {problem && <div role="alert" className={styles.problem}>{problem}{!ready && <button type="button" onClick={() => { setProblem(''); setRetryLoad(value => value + 1); }}>Retry</button>}</div>}
        <div className={styles.composer}>
          <textarea ref={composer} value={draft} maxLength={2000} rows={2} onChange={event => setDraft(event.target.value)}
            aria-label="Message DeepResolve" placeholder="Ask about this repository…"
            onKeyDown={event => {
              if (event.key !== 'Enter' || event.shiftKey || event.nativeEvent.isComposing) return;
              event.preventDefault();
              void submit(draft);
            }} />
          {pending ? <button type="button" className={styles.send} aria-label="Stop waiting for answer" onClick={() => request.current?.abort()}><Square size={16} fill="currentColor" /></button> :
            <button type="submit" className={styles.send} aria-label="Send message" disabled={!canAsk || !draft.trim()}><ArrowUp size={20} strokeWidth={2.6} /></button>}
        </div>
        <p className={styles.composerNote}>Pinned to saved evidence. Shift + Enter for a new line.</p>
      </form>
    </section>
  </div>;
}

export function ConversationWorkspace() {
  const { user, isLoading } = useAuth();
  return <AppShell title="DeepResolve" immersive>
    {user ? <ChatSession key={user.id} /> : <div className={styles.guest}>
      <h1>DeepResolve</h1>
      <p>{isLoading ? 'Checking session…' : 'Sign in to start a conversation about a saved repository.'}</p>
      {!isLoading && <button type="button" onClick={() => window.dispatchEvent(new Event('repolens:open-auth'))}>Sign in</button>}
    </div>}
  </AppShell>;
}
