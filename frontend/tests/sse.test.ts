import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { mergeAuditProgress, parseSsePayload, severityRank } from '../src/api/sse.js';
import type { AuditProgress } from '../src/api/types.js';

const streamHookSource = readFileSync(
  join(process.cwd(), 'src', 'hooks', 'useAuditStream.ts'),
  'utf8',
);

describe('parseSsePayload (contract: routes_sse.rs {job, phases} / {error})', () => {
  it('accepts a full update frame', () => {
    const p = parseSsePayload(JSON.stringify({ job: { id: 'j1' }, phases: [{ id: 'p1' }] }));
    assert.equal(p?.job?.id, 'j1');
    assert.equal(p?.phases?.length, 1);
  });
  it('drops malformed, empty, and non-string frames', () => {
    assert.equal(parseSsePayload('not json'), null);
    assert.equal(parseSsePayload(''), null);
    assert.equal(parseSsePayload('   '), null);
    assert.equal(parseSsePayload(null), null);
    assert.equal(parseSsePayload(42), null);
    assert.equal(parseSsePayload('[1,2]'), null);
  });
  it('parses duplicate frames identically (idempotent apply)', () => {
    const frame = JSON.stringify({ job: { id: 'j1', status: 'running' }, phases: [] });
    assert.deepEqual(parseSsePayload(frame), parseSsePayload(frame));
  });
  it('keeps phases from error frames carrying partial payloads', () => {
    const p = parseSsePayload(JSON.stringify({ error: 'x', phases: [{ id: 'p1' }] }));
    assert.equal(p?.error, 'x');
    assert.equal(p?.phases?.length, 1);
    assert.equal(p?.job, undefined);
  });
  it('drops a job without an id but keeps error frames', () => {
    assert.equal(parseSsePayload(JSON.stringify({ job: { noid: 1 } }))?.job, undefined);
    const err = parseSsePayload(JSON.stringify({ error: 'job not found or access denied' }));
    assert.equal(err?.error, 'job not found or access denied');
  });
  it('drops non-array phases', () => {
    assert.equal(parseSsePayload(JSON.stringify({ phases: 'x' }))?.phases, undefined);
  });
});

describe('severityRank', () => {
  it('orders worst-first with unknown last', () => {
    const order = ['critical', 'high', 'medium', 'low', 'info', 'unknown', 'bogus'];
    const ranks = order.map(severityRank);
    assert.deepEqual(ranks, [0, 1, 2, 3, 4, 5, 5]);
  });
});

describe('sseReconnectDelay (bounded backoff across cold starts)', () => {
  it('backs off 2s/4s/8s/16s then caps', async () => {
    const { sseReconnectDelay, SSE_MAX_RECONNECTS } = await import('../src/api/sse.js');
    assert.deepEqual(
      [1, 2, 3, 4, 5, 10].map(sseReconnectDelay),
      [2000, 4000, 8000, 16000, 16000, 16000],
    );
    assert.equal(SSE_MAX_RECONNECTS, 4);
  });
});

describe('live execution recovery wiring', () => {
  it('discloses reconnecting and stale state before switching to polling', () => {
    assert.ok(streamHookSource.includes("setTransport('reconnecting')"));
    assert.ok(streamHookSource.includes('Displayed scanner data may be stale'));
    assert.ok(streamHookSource.includes('Switching to backend polling'));
    assert.ok(streamHookSource.includes("setTransport('polling')"));
  });

  it('keeps retained snapshots while refreshes fail and closes SSE on cleanup', () => {
    assert.ok(streamHookSource.includes('progressSnapshot = mergeAuditProgress(progressSnapshot, next)'));
    assert.ok(streamHookSource.includes('displayed scanner data may be stale'));
    assert.ok(streamHookSource.includes('source?.close()'));
    assert.ok(streamHookSource.includes('cleanupTimers()'));
  });
});

describe('mergeAuditProgress', () => {
  const progress = (overrides: Partial<AuditProgress> = {}): AuditProgress => ({
    job_id: 'job-1',
    audit_execution_id: 'execution-1',
    attempt_number: 1,
    audit_status: 'running',
    terminal: false,
    progress_percent: 40,
    indeterminate: false,
    scanners: [],
    coverage: {
      applicable: 0,
      completed: 0,
      failed: 0,
      unavailable: 0,
      skipped: 0,
      running: 0,
      queued: 0,
      partial: false,
    },
    computed_at: '2025-01-01T00:00:00Z',
    ...overrides,
  });

  it('rejects older snapshots and keeps percent from moving backwards', () => {
    const current = progress({ progress_percent: 55, computed_at: '2025-01-01T00:00:02Z' });
    assert.deepEqual(mergeAuditProgress(current, progress({ computed_at: '2025-01-01T00:00:01Z' })), current);
    assert.equal(mergeAuditProgress(current, progress({ progress_percent: 30 })).progress_percent, 55);
  });

  it('accepts progress reset when the execution or attempt changes', () => {
    const current = progress({ progress_percent: 90 });
    assert.equal(
      mergeAuditProgress(current, progress({ audit_execution_id: 'execution-2', progress_percent: 10 })).progress_percent,
      10,
    );
    assert.equal(
      mergeAuditProgress(current, progress({ attempt_number: 2, progress_percent: 10 })).progress_percent,
      10,
    );
  });
});
