'use client';

import { useEffect, useRef, useState } from 'react';
import { WORKFLOW_EVENT_TYPES, WorkflowEvent } from '@/types/domain';
import { getApiBaseUrl } from '@/lib/api';
import { WorkflowRetryBudget } from '@/lib/workflowRetry';
import { isNewWorkflowEvent } from '@/lib/workflowEvent';

export type StreamStatus = 'idle' | 'connecting' | 'connected' | 'reconnecting' | 'completed' | 'error';

export interface UseWorkflowStreamResult {
  events: WorkflowEvent[];
  status: StreamStatus;
  lastEventId: number;
  error: string | null;
  clearEvents: () => void;
}

export function useWorkflowStream(
  scanId: string | null | undefined,
  enabled: boolean = true,
  changeAnalysisId: string | null | undefined = null
): UseWorkflowStreamResult {
  const [events, setEvents] = useState<WorkflowEvent[]>([]);
  const [status, setStatus] = useState<StreamStatus>('idle');
  const [error, setError] = useState<string | null>(null);

  const lastEventIdRef = useRef<number>(0);
  const lastTargetIdRef = useRef<string | null | undefined>(null);
  const eventSourceRef = useRef<EventSource | null>(null);
  const retryTimeoutRef = useRef<NodeJS.Timeout | null>(null);
  const terminalReceivedRef = useRef<boolean>(false);

  const targetId = changeAnalysisId || scanId;

  const clearEvents = () => {
    setEvents([]);
    lastEventIdRef.current = 0;
    terminalReceivedRef.current = false;
  };

  useEffect(() => {
    const targetChanged = lastTargetIdRef.current !== targetId;
    lastTargetIdRef.current = targetId;

    if (retryTimeoutRef.current) {
      clearTimeout(retryTimeoutRef.current);
      retryTimeoutRef.current = null;
    }

    // Only clear accumulated events when switching to a different scan/target
    // (or clearing targetId). When a running scan completes and `enabled` turns
    // false for the same scanId, preserve its completed progress steps in UI!
    if (targetChanged || !targetId) {
      terminalReceivedRef.current = false;
      lastEventIdRef.current = 0;
      setEvents([]);
    }

    if (!targetId || !enabled) {
      setStatus((prev) => (prev === 'completed' && !targetChanged ? 'completed' : 'idle'));
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
      return;
    }

    if (!targetChanged) {
      terminalReceivedRef.current = false;
      lastEventIdRef.current = 0;
    }

    let isMounted = true;
    const retryBudget = new WorkflowRetryBudget(10);

    function handleEvent(messageEvent: MessageEvent, source: EventSource) {
      // A closed socket can still dispatch queued messages after reconnect.
      // Its terminal events must never close the newer active stream.
      if (!isMounted || terminalReceivedRef.current || eventSourceRef.current !== source) return;

      try {
        const parsed = JSON.parse(messageEvent.data) as WorkflowEvent;
        const newEvent = isNewWorkflowEvent(parsed, lastEventIdRef.current);
        if (newEvent) {
          lastEventIdRef.current = parsed.id;
          // Old/replayed/malformed event IDs must not reset retries or
          // trigger terminal state transitions after an SSE reconnect.
          retryBudget.recordProgress();

          setEvents((prev) => {
            if (prev.some((e) => e.id === parsed.id)) {
              return prev;
            }
            return [...prev, parsed].sort((a, b) => a.id - b.id);
          });

        }

        // A status-derived terminal signal is not a new audit event. Accept it
        // only on this active resource stream, without advancing the cursor.
        const statusTerminal = parsed.metadata_payload?.status_source === 'persisted_resource_state'
          && parsed.id === lastEventIdRef.current
          && (changeAnalysisId
            ? parsed.change_analysis_id === changeAnalysisId && ['CHANGE_ANALYSIS_COMPLETED', 'CHANGE_ANALYSIS_FAILED'].includes(parsed.event_type)
            : parsed.scan_id === scanId && ['SCAN_COMPLETED', 'SCAN_FAILED'].includes(parsed.event_type));
        if (newEvent || statusTerminal) {
          if (
            parsed.event_type === 'SCAN_COMPLETED' ||
            parsed.event_type === 'SCAN_FAILED' ||
            parsed.event_type === 'CHANGE_ANALYSIS_COMPLETED' ||
            parsed.event_type === 'CHANGE_ANALYSIS_FAILED'
          ) {
            terminalReceivedRef.current = true;
            setStatus('completed');

            // Clear any pending retries
            if (retryTimeoutRef.current) {
              clearTimeout(retryTimeoutRef.current);
              retryTimeoutRef.current = null;
            }

            // Close the EventSource immediately to avoid unnecessary reconnect loops
            if (eventSourceRef.current) {
              eventSourceRef.current.close();
              eventSourceRef.current = null;
            }
          }
        }
      } catch {
        // Ignore non-JSON comments or keepalive messages
      }
    }

    function connect() {
      if (!isMounted || terminalReceivedRef.current) return;

      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }

      setStatus(lastEventIdRef.current > 0 ? 'reconnecting' : 'connecting');
      setError(null);

      const apiBaseUrl = getApiBaseUrl();
      const streamUrl = changeAnalysisId
        ? `${apiBaseUrl}/api/v1/change-analyses/${changeAnalysisId}/events?after_id=${lastEventIdRef.current}`
        : `${apiBaseUrl}/api/v1/scans/${scanId}/events?after_id=${lastEventIdRef.current}`;
      const es = new EventSource(streamUrl, { withCredentials: true });
      eventSourceRef.current = es;


      es.onopen = () => {
        if (!isMounted || eventSourceRef.current !== es) return;
        setStatus('connected');
      };

      // Bind every callback to the socket that registered it, including
      // named events. A stale socket must not update the shared event cursor.
      const handleActiveEvent = (event: MessageEvent) => handleEvent(event, es);
      es.onmessage = handleActiveEvent;

      WORKFLOW_EVENT_TYPES.forEach((eventType) => {
        es.addEventListener(eventType, handleActiveEvent as EventListener);
      });

      es.onerror = () => {
        // A closed/obsolete EventSource may still deliver a queued error.
        // Only the active socket can spend the bounded retry budget.
        if (!isMounted || eventSourceRef.current !== es) return;

        es.close();
        if (eventSourceRef.current === es) {
          eventSourceRef.current = null;
        }

        // If a terminal event was already received, do not reconnect
        if (terminalReceivedRef.current) {
          return;
        }

        const delay = retryBudget.nextDelayMs();
        if (delay !== null) {
          setStatus('reconnecting');
          retryTimeoutRef.current = setTimeout(connect, delay);
        } else {
          // A long outage is not a terminal job state. Keep a low-frequency
          // recovery attempt while this authenticated view remains mounted.
          setStatus('reconnecting');
          setError('Live connection interrupted. Reconnecting; job status may be stale.');
          retryTimeoutRef.current = setTimeout(connect, 30000);
        }
      };
    }

    connect();

    return () => {
      isMounted = false;
      if (retryTimeoutRef.current) {
        clearTimeout(retryTimeoutRef.current);
        retryTimeoutRef.current = null;
      }
      if (eventSourceRef.current) {
        eventSourceRef.current.close();
        eventSourceRef.current = null;
      }
    };
  }, [scanId, changeAnalysisId, targetId, enabled]);

  return {
    events,
    status,
    lastEventId: lastEventIdRef.current,
    error,
    clearEvents,
  };
}
