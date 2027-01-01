import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  presentAuditResult,
  presentCanonicalStatus,
  presentExecutionStatus,
  scannerCapabilityState,
  SCANNER_CATALOG,
} from '../src/features/audits/scannerPresentation.js';
import type { CanonicalAuditReport, DeepHealthResponse, ScannerId } from '../src/api/types.js';
import { reportFixture } from './fixtures.js';

describe('Black Box scanner presentation contract', () => {
  it('lists only the six canonical adapters', () => {
    assert.deepEqual(SCANNER_CATALOG.map(({ id }) => id), [
      'native', 'cicd', 'gitleaks', 'osv', 'semgrep', 'trivy',
    ] satisfies ScannerId[]);
  });

  it('does not infer availability for missing capability keys', () => {
    const health: DeepHealthResponse = {
      status: 'healthy',
      scanner: { mode: 'container', cicd: 'available', gitleaks: 'unavailable' },
    };
    assert.equal(scannerCapabilityState(health, 'cicd'), 'available');
    assert.equal(scannerCapabilityState(health, 'gitleaks'), 'unavailable');
    assert.equal(scannerCapabilityState(health, 'native'), 'unknown');
    assert.equal(scannerCapabilityState(null, 'osv'), 'unknown');
    assert.equal(scannerCapabilityState({ status: 'healthy' }, 'trivy'), 'unknown');
  });

  it('maps execution states without merging timeout or cancellation into failure', () => {
    assert.deepEqual(presentExecutionStatus('completed', 0), {
      label: 'Completed · no findings', tone: 'completed',
    });
    assert.equal(presentExecutionStatus('completed', 3).tone, 'completed-findings');
    assert.equal(presentExecutionStatus('timed_out', null).label, 'Timed out');
    assert.equal(presentExecutionStatus('cancelled', null).label, 'Cancelled');
    assert.equal(presentExecutionStatus('unavailable', null).label, 'Unavailable');
    assert.equal(presentExecutionStatus('unknown_backend_value', null).tone, 'unknown');
  });

  it('maps canonical scanner result variants and preserves backend detail', () => {
    assert.equal(presentCanonicalStatus('success_clean').tone, 'completed');
    assert.match(presentCanonicalStatus({ success_findings: { finding_count: 2 } }).label, /2/);
    assert.equal(presentCanonicalStatus({ timeout: { limit_secs: 90 } }).tone, 'timed-out');
    assert.equal(presentCanonicalStatus('cancelled').label, 'Cancelled');
    assert.equal(presentCanonicalStatus({ failed: { reason: 'scanner exit' } }).detail, 'scanner exit');
    assert.equal(presentCanonicalStatus({ skipped: { reason: 'not applicable' } }).detail, 'not applicable');
  });
});

describe('honest audit summary', () => {
  const cleanReport = (): CanonicalAuditReport => ({
    ...reportFixture,
    coverage: { ...reportFixture.coverage, state: 'SUCCESS_CLEAN', status: 'complete', complete: true },
    summary: { ...reportFixture.summary, finding_count: 0 },
  });

  it('claims clean only with a completed execution and backend-confirmed complete clean coverage', () => {
    assert.equal(presentAuditResult(cleanReport(), 'completed').label, 'Clean scan');
    assert.equal(presentAuditResult(cleanReport(), 'running').label, 'Coverage result not verified');
    assert.equal(presentAuditResult({
      ...cleanReport(),
      coverage: { ...cleanReport().coverage, complete: false, status: 'partial' },
    }, 'completed').label, 'Partial scan · incomplete scanner coverage');
  });

  it('distinguishes complete findings, partial coverage, cancellation, timeout, and failure', () => {
    assert.equal(presentAuditResult(reportFixture, 'completed').tone, 'completed-findings');
    const partial: CanonicalAuditReport = {
      ...reportFixture,
      coverage: { ...reportFixture.coverage, state: 'FAILED', status: 'partial', complete: false },
    };
    assert.match(presentAuditResult(partial, 'partial').label, /^Partial scan/);
    assert.equal(presentAuditResult({ ...partial, coverage: { ...partial.coverage, state: 'CANCELLED' } }, 'cancelled').label, 'Scan cancelled');
    assert.equal(presentAuditResult({ ...partial, coverage: { ...partial.coverage, state: 'TIMEOUT' } }, 'completed').tone, 'timed-out');
    assert.match(presentAuditResult({ ...partial, coverage: { ...partial.coverage, state: 'TIMEOUT' } }, 'failed').label, /execution.*scanner timed out/i);
    assert.equal(presentAuditResult(reportFixture, 'failed').label, 'Failed execution');
    assert.equal(presentAuditResult(null, 'engine_unavailable').label, 'Scanner engine unavailable');
  });
});
