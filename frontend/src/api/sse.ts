// Live-stream helpers, extracted from App.tsx so they are unit-testable.
// The SSE contract lives in backend/src/api/routes_sse.rs:
// events `update`/`done` carry {job, phases}, `error` carries {error}.
import type {
  AuditProgress,
  JobResponse,
  PhaseLedgerEntry,
  ScannerProgress,
  SseJobPayload,
} from './types.js';

/**
 * Guarded SSE payload parser: stream data is untrusted, never blind-cast.
 * Returns the validated subset (job + phases + error); malformed frames are
 * dropped. A stream error never means completion — only a `done` event does.
 */
export function parseSsePayload(data: unknown): SseJobPayload | null {
  if (typeof data !== 'string' || !data.trim()) return null;
  let p: unknown;
  try {
    p = JSON.parse(data);
  } catch {
    return null;
  }
  if (!p || typeof p !== 'object' || Array.isArray(p)) return null;
  const out: SseJobPayload = {};
  const rec = p as Record<string, unknown>;
  if (Array.isArray(rec.phases)) out.phases = rec.phases as PhaseLedgerEntry[];
  if (Array.isArray(rec.scanners)) {
    out.scanners = rec.scanners.filter(
      (row): row is ScannerProgress =>
        Boolean(row) &&
        typeof row === 'object' &&
        typeof (row as ScannerProgress).scanner_execution_id === 'string' &&
        typeof (row as ScannerProgress).scanner_name === 'string' &&
        typeof (row as ScannerProgress).status === 'string',
    );
  }
  const progress = rec.progress;
  if (
    progress &&
    typeof progress === 'object' &&
    !Array.isArray(progress) &&
    typeof (progress as AuditProgress).job_id === 'string' &&
    typeof (progress as AuditProgress).progress_percent === 'number' &&
    Array.isArray((progress as AuditProgress).scanners)
  ) {
    out.progress = progress as AuditProgress;
  }
  if (typeof rec.event === 'string') out.event = rec.event;
  const job = rec.job;
  if (job && typeof job === 'object' && typeof (job as JobResponse).id === 'string') {
    out.job = job as JobResponse;
  }
  if (typeof rec.error === 'string') out.error = rec.error;
  return out;
}

// Severity rank for explorer sorting: worst first, unknown last (never first).
export function severityRank(s: string): number {
  switch ((s || '').toLowerCase()) {
    case 'critical': return 0;
    case 'high': return 1;
    case 'medium': return 2;
    case 'low': return 3;
    case 'info': return 4;
    default: return 5;
  }
}

/**
 * Reconnect delay for a failed EventSource, by failed attempt (1-based).
 * Bounded exponential backoff (2s/4s/8s/16s, capped): spans a free-tier
 * cold start across 4 attempts (~30s) without hammering a struggling
 * backend, then the caller falls back to polling. Pure for tests.
 */
export function sseReconnectDelay(failedAttempt: number): number {
  if (failedAttempt <= 0) return 2000;
  return Math.min(2000 * 2 ** (failedAttempt - 1), 16000);
}

/** Apply progress frames without accepting an older snapshot or regressing an attempt. */
export function mergeAuditProgress(
  previous: AuditProgress | null,
  next: AuditProgress,
): AuditProgress {
  if (
    !previous ||
    previous.audit_execution_id !== next.audit_execution_id ||
    previous.attempt_number !== next.attempt_number
  ) {
    return next;
  }

  const previousTime = Date.parse(previous.computed_at);
  const nextTime = Date.parse(next.computed_at);
  if (Number.isFinite(previousTime) && Number.isFinite(nextTime) && nextTime < previousTime) {
    return previous;
  }
  if (next.progress_percent < previous.progress_percent) {
    return { ...next, progress_percent: previous.progress_percent };
  }
  return next;
}

/** Reconnect attempts before giving up the stream for polling fallback. */
export const SSE_MAX_RECONNECTS = 4;
