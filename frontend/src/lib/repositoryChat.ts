import { apiErrorFromResponse, apiFetch } from './api';

export type Citation = {
  path: string | null;
  start: number | null;
  end: number | null;
  ref: string | null;
  href: string | null;
  label: string | null;
  snippet: string | null;
};

export type ChatAnswer = {
  status: 'RECORDED' | 'VERIFIED_STATIC_DEFECT' | 'CONDITIONAL' | 'HYPOTHESIS' | 'NAVIGATION' | 'UNKNOWN';
  title: string;
  markdown: string;
  citations: Citation[];
  details: string[];
  source_review_job_id?: string;
  investigation_job_id?: string;
};

export type ChatTurn = { id: string; question: string; answer: ChatAnswer };
export type ChatSummary = { id: string; scan_id: string; revision: string; title: string; updated_at: string; version: number };
export type Chat = ChatSummary & { turns: ChatTurn[] };

const conversations = '/api/v1/repository-chat/conversations';

async function chatRequest<T>(suffix = '', init?: RequestInit): Promise<T> {
  const response = await apiFetch(conversations + suffix, { cache: 'no-store', ...init });
  if (!response.ok) throw await apiErrorFromResponse(response, 'Conversation request failed');
  return (response.status === 204 ? undefined : await response.json()) as T;
}

function mutation(method: string, body: object, signal?: AbortSignal): RequestInit {
  return { method, body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' }, signal };
}

export const fetchConversations = (signal?: AbortSignal) => chatRequest<ChatSummary[]>('', { signal });
export const fetchConversation = (id: string, signal?: AbortSignal) => chatRequest<Chat>('/' + encodeURIComponent(id), { signal });
export const createConversation = (scan_id: string, revision: string, signal?: AbortSignal) =>
  chatRequest<Chat>('', mutation('POST', { scan_id, revision }, signal));
export const renameConversation = (id: string, title: string) =>
  chatRequest<ChatSummary>('/' + encodeURIComponent(id), mutation('PATCH', { title }));
export const deleteConversation = (id: string) =>
  chatRequest<void>('/' + encodeURIComponent(id), { method: 'DELETE' });
export const postTurn = (chat: Chat, question: string, request_id: string, replace_turn: string | undefined, signal: AbortSignal) =>
  chatRequest<Chat>('/' + encodeURIComponent(chat.id) + '/turns', mutation('POST', { question, request_id, version: chat.version, replace_turn }, signal));
