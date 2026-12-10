import { redirect } from 'next/navigation';
import { investigationHref, isFindingId } from '@/lib/deepResolve';
import { ConversationWorkspace } from './ConversationWorkspace';

export default async function DeepResolvePage({ searchParams }: { searchParams: Promise<{ findingId?: string }> }) {
  const { findingId } = await searchParams;
  if (typeof findingId === 'string' && isFindingId(findingId)) redirect(investigationHref(findingId));
  return <ConversationWorkspace />;
}
