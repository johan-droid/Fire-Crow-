import { useEffect, useRef, useState } from 'react';
import { api } from '../api/client';
import { ApiError } from '../api/errors';
import {
  mergeAuditProgress,
  parseSsePayload,
  SSE_MAX_RECONNECTS,
  sseReconnectDelay,
} from '../api/sse';
import type {
  AuditProgress,
  JobResponse,
  PhaseLedgerEntry,
  ScannerProgress,
} from '../api/types';

export interface AuditStreamState {
  job: JobResponse | null;
  phases: PhaseLedgerEntry[];
  scanners: ScannerProgress[];
  progress: AuditProgress | null;
  transport: 'sse' | 'connecting' | 'reconnecting' | 'polling' | 'idle';
  streamError: string | null;
}

const TERMINAL_STATUSES = new Set([
  'completed',
  'failed',
  'cancelled',
  'partial',
  'engine_unavailable',
]);

// Persisted scanner lifecycle events delivered under their own SSE names.
const SCANNER_EVENTS = [
  'scanner_queued',
  'scanner_started',
  'scanner_stage_changed',
  'scanner_progress_changed',
  'scanner_completed',
  'scanner_failed',
  'scanner_unavailable',
  'scanner_cancelled',
  'scanner_skipped',
] as const;

/**
 * Live SSE stream for an audit job with bounded exponential backoff
 * reconnection, state rehydration on reconnect, and polling fallback.
 * Scanner state always comes from the backend — never generated here.
 */
export function useAuditStream(
  jobId: string | null,
  enabled: boolean,
  onTerminal?: (job: JobResponse) => void,
): AuditStreamState {
  const [job, setJob] = useState<JobResponse | null>(null);
  const [phases, setPhases] = useState<PhaseLedgerEntry[]>([]);
  const [scanners, setScanners] = useState<ScannerProgress[]>([]);
  const [progress, setProgress] = useState<AuditProgress | null>(null);
  const [transport, setTransport] = useState<'sse' | 'connecting' | 'reconnecting' | 'polling' | 'idle'>('idle');
  const [streamError, setStreamError] = useState<string | null>(null);
  const onTerminalRef = useRef(onTerminal);
  onTerminalRef.current = onTerminal;

  useEffect(() => {
    if (!jobId || !enabled) {
      setTransport('idle');
      setJob(null);
      setPhases([]);
      setScanners([]);
      setProgress(null);
      setStreamError(null);
      return;
    }

    setJob(null);
    setPhases([]);
    setScanners([]);
    setProgress(null);
    setTransport('connecting');
    setStreamError(null);

    let disposed = false;
    let source: EventSource | null = null;
    let retryTimer: number | null = null;
    let pollTimer: number | null = null;
    let pollController: AbortController | null = null;
    let pollDelayMs = 4000;
    let attempts = 0;
    let terminalNotified = false;
    let progressSnapshot: AuditProgress | null = null;

    const cleanupTimers = () => {
      if (retryTimer !== null) window.clearTimeout(retryTimer);
      if (pollTimer !== null) window.clearTimeout(pollTimer);
      pollController?.abort();
      retryTimer = null;
      pollTimer = null;
      pollController = null;
    };

    const applyProgress = (next: AuditProgress | null | undefined) => {
      if (!next) return;
      progressSnapshot = mergeAuditProgress(progressSnapshot, next);
      setProgress(progressSnapshot);
      if (Array.isArray(progressSnapshot.scanners)) setScanners(progressSnapshot.scanners);
    };

    const startPolling = () => {
      if (disposed) return;
      setTransport('polling');
      const tick = async () => {
        if (disposed) return;
        const controller = new AbortController();
        pollController = controller;
        try {
          const [detailRes, phaseRes, progressRes] = await Promise.allSettled([
            api.jobDetail(jobId, controller.signal),
            api.jobPhases(jobId, controller.signal),
            api.jobProgress(jobId, controller.signal),
          ]);
          if (disposed) return;
          if (detailRes.status === 'rejected') {
            throw detailRes.reason;
          }
          const detail = detailRes.value;
          setJob(detail.job);
          let partialError: string | null = null;
          if (phaseRes.status === 'fulfilled') {
            setPhases(phaseRes.value);
          } else {
            partialError =
              phaseRes.reason instanceof Error
                ? `Execution phases could not be refreshed; displayed data may be stale. ${phaseRes.reason.message}`
                : 'Execution phases could not be refreshed; displayed data may be stale.';
          }
          if (progressRes.status === 'fulfilled') {
            applyProgress(progressRes.value);
          } else if (!partialError) {
            partialError =
              progressRes.reason instanceof Error
                ? `Scanner progress could not be refreshed; displayed data may be stale. ${progressRes.reason.message}`
                : 'Scanner progress could not be refreshed; displayed data may be stale.';
          }
          setStreamError(partialError);
          pollDelayMs = 4000;
          if (TERMINAL_STATUSES.has(detail.job.status)) {
            if (!terminalNotified) {
              terminalNotified = true;
              onTerminalRef.current?.(detail.job);
            }
            return;
          }
        } catch (err) {
          if (!disposed) {
            const message = err instanceof Error ? err.message : 'Status polling failed.';
            setStreamError(`Polling refresh failed; displayed scanner data may be stale. ${message}`);
            if (err instanceof ApiError && [401, 403, 404].includes(err.status)) return;
            pollDelayMs = Math.min(pollDelayMs * 2, 30000);
          }
        } finally {
          if (pollController === controller) pollController = null;
        }
        if (!disposed) {
          pollTimer = window.setTimeout(() => void tick(), pollDelayMs);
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
      setTransport(attempts > 0 ? 'reconnecting' : 'connecting');
      source = new EventSource(api.sseJobUrl(jobId), { withCredentials: true });

      const handleFrame = (evt: MessageEvent, isDone: boolean) => {
        const parsed = parseSsePayload(evt.data);
        if (!parsed) return;
        attempts = 0;
        setStreamError(null);
        if (parsed.job) setJob(parsed.job);
        if (parsed.phases) setPhases(parsed.phases);
        if (parsed.scanners) setScanners(parsed.scanners);
        if (parsed.progress) applyProgress(parsed.progress);
        if (isDone || (parsed.job && TERMINAL_STATUSES.has(parsed.job.status))) {
          source?.close();
          source = null;
          if (parsed.job && !terminalNotified) {
            terminalNotified = true;
            onTerminalRef.current?.(parsed.job);
          }
        }
      };

      source.addEventListener('update', (e) => handleFrame(e as MessageEvent, false));
      source.addEventListener('open', () => {
        setTransport('sse');
        setStreamError(null);
      });
      for (const name of SCANNER_EVENTS) {
        source.addEventListener(name, (e) => handleFrame(e as MessageEvent, false));
      }
      source.addEventListener('done', (e) => handleFrame(e as MessageEvent, true));
      source.addEventListener('audit_completed', (e) => handleFrame(e as MessageEvent, true));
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
          setStreamError('Live updates are unavailable. Switching to backend polling.');
          startPolling();
          return;
        }
        setTransport('reconnecting');
        setStreamError('Live updates were interrupted. Displayed scanner data may be stale while the connection is restored.');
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

  return { job, phases, scanners, progress, transport, streamError };
}
