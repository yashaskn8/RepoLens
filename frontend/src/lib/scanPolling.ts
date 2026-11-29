/** Reject stale polling results after scan switches and terminal transitions. */
export function reconcilePolledScan<T extends { id: string; status: string }>(
  current: T | null,
  updated: T,
  expectedScanId: string,
): T | null {
  if (!current || current.id !== expectedScanId || updated.id !== expectedScanId) {
    return current;
  }
  if (current.status === 'COMPLETED' || current.status === 'FAILED') {
    return current;
  }
  // A delayed PENDING response is not forward progress once work is running.
  if (current.status === 'RUNNING' && updated.status === 'PENDING') return current;
  return updated;
}
