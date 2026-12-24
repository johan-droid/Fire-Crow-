import { useEffect, useRef, useState } from 'react';
import { api } from '../api/client';
import { parseSsePayload, SSE_MAX_RECONNECTS, sseReconnectDelay } from '../api/sse';
import type { JobResponse, PhaseLedgerEntry } from '../api/types';

export interface AuditStreamState {
  job: JobResponse | null;
  phases: PhaseLedgerEntry[];
  transport: 'sse' | 'polling' | 'idle';
  streamError: string | null;
}

const TERMINAL_STATUSES = new Set([
  'completed',
  'failed',
  'cancelled',
  'partial',
  'engine_unavailable',
]);

/**
 * Live SSE stream for an active audit job with bounded exponential backoff
 * reconnection and automatic polling fallback.
 */
export function useAuditStream(
  jobId: string | null,
  enabled: boolean,
  onTerminal?: (job: JobResponse) => void,
): AuditStreamState {
  const [job, setJob] = useState<JobResponse | null>(null);
  const [phases, setPhases] = useState<PhaseLedgerEntry[]>([]);
  const [transport, setTransport] = useState<'sse' | 'polling' | 'idle'>('idle');
  const [streamError, setStreamError] = useState<string | null>(null);
  const onTerminalRef = useRef(onTerminal);
  onTerminalRef.current = onTerminal;

  useEffect(() => {
    if (!jobId || !enabled) {
      setTransport('idle');
      return;
    }

    let disposed = false;
    let source: EventSource | null = null;
    let retryTimer: number | null = null;
    let pollTimer: number | null = null;
    let attempts = 0;

    const cleanupTimers = () => {
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      if (pollTimer !== null) window.clearTimeout(pollTimer);
      retryTimer = null;
      pollTimer = null;
    };

    const startPolling = () => {
      if (disposed) return;
      setTransport('polling');
      const tick = async () => {
        if (disposed) return;
        try {
          const [detail, phaseRows] = await Promise.all([
            api.jobDetail(jobId),
            api.jobPhases(jobId),
          ]);
          if (disposed) return;
          setJob(detail.job);
          setPhases(phaseRows);
          setStreamError(null);
          if (TERMINAL_STATUSES.has(detail.job.status)) {
            onTerminalRef.current?.(detail.job);
            return;
          }
        } catch (err) {
          if (!disposed) {
            setStreamError(err instanceof Error ? err.message : 'Status polling failed.');
          }
        }
        if (!disposed) {
          pollTimer = window.setTimeout(() => void tick(), 4000);
        }
      };
      void tick();
    };

    const connect = () => {
      if (disposed) return;
      if (typeof EventSource === 'undefined') {
        startPolling();
        return;
      }
      setTransport('sse');
      source = new EventSource(api.sseJobUrl(jobId), { withCredentials: true });

      const handleFrame = (evt: MessageEvent, isDone: boolean) => {
        const parsed = parseSsePayload(evt.data);
        if (!parsed) return;
        attempts = 0;
        setStreamError(null);
        if (parsed.job) setJob(parsed.job);
        if (parsed.phases) setPhases(parsed.phases);
        if (isDone || (parsed.job && TERMINAL_STATUSES.has(parsed.job.status))) {
          source?.close();
          source = null;
          if (parsed.job) onTerminalRef.current?.(parsed.job);
        }
      };

      source.addEventListener('update', (e) => handleFrame(e as MessageEvent, false));
      source.addEventListener('done', (e) => handleFrame(e as MessageEvent, true));
      source.addEventListener('error', (e) => {
        const msg = e as MessageEvent;
        if (typeof msg.data === 'string' && msg.data) {
          const parsed = parseSsePayload(msg.data);
          if (parsed?.error) setStreamError(parsed.error);
        }
        source?.close();
        source = null;
        if (disposed) return;
        attempts += 1;
        if (attempts > SSE_MAX_RECONNECTS) {
          startPolling();
          return;
        }
        retryTimer = window.setTimeout(connect, sseReconnectDelay(attempts));
      });
    };

    connect();

    return () => {
      disposed = true;
      cleanupTimers();
      source?.close();
    };
  }, [jobId, enabled]);

  return { job, phases, transport, streamError };
}
