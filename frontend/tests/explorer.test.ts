import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  filterFindings,
  fromDetailFindings,
  fromReportFindings,
  isSafeExternalUrl,
} from '../src/api/explorer.js';
import type { ReportFinding } from '../src/api/types.js';

const reportRow: ReportFinding = {
  id: 'f-1',
  agent_source: 'gitleaks',
  title: 'Exposed secret',
  description: 'A token in config',
  severity: 'high',
  confidence: 'high',
  confidence_source: 'scanner_default',
  cwe_id: 'CWE-798',
  owasp_category: null,
  remediation: 'Rotate it',
  evidence: 'token = "abc"',
  evidence_truncated: true,
  native_id: 'gitleaks:abc123',
  provenance: {
    scanner: 'gitleaks', scanner_version: '8.0', parser: 'gitleaks-json-v1',
    scanner_image: 'native://gitleaks', rule_id: 'generic-api-key',
    native_fingerprint: 'abc123', snapshot_commit: null,
  },
  location: { file: 'config.env', line: 3, start_column: 1, end_line: null, end_column: null },
  evidence_kind: 'secret',
  references: [{ type: 'WEB', url: 'https://example.com/x' }],
  scanner_metadata: { reachability: 'IMPORTED_UNVERIFIED' },
};

describe('fromReportFindings', () => {
  it('normalizes evidence, truncation flag, location, references; cvss stays null', () => {
    const [row] = fromReportFindings([reportRow]);
    assert.equal(row.file, 'config.env');
    assert.equal(row.line, 3);
    assert.equal(row.evidence, 'token = "abc"');
    assert.equal(row.evidenceTruncated, true);
    assert.equal(row.references.length, 1);
    assert.equal(row.cvss, null);
  });

  it('preserves exact identity correlation without creating duplicate rows', () => {
    const provenance = { ...reportRow.provenance, scanner: 'semgrep', native_fingerprint: 'other-occurrence' };
    const rows = fromReportFindings([reportRow], [{
      correlation_id: 'corr-1',
      canonical_id: reportRow.id,
      basis: 'exact_canonical_identity',
      occurrences: 2,
      provenance: [reportRow.provenance, provenance],
    }]);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].correlation?.occurrences, 2);
    assert.deepEqual(rows[0].provenance.map((source) => source.scanner), ['gitleaks', 'semgrep']);
  });
});

describe('fromDetailFindings', () => {
  it('carries cvss and path; evidence unflagged', () => {
    const [row] = fromDetailFindings([
      {
        id: 'd-1', title: 'T', description: 'D', severity: 'low',
        scanner_name: 'semgrep', scanner_mode: 'native', scanner_version: '1.0', parser: 'semgrep-json-v1',
        rule_id: 'rule-x', native_fingerprint: 'fp-1', snapshot_commit: 'a'.repeat(40),
        file_path: 'a.ts', line_number: 9, cvss_score: 3.5, evidence: 'x',
      },
    ]);
    assert.equal(row.cvss, 3.5);
    assert.equal(row.evidenceTruncated, false);
    assert.deepEqual(row.provenance[0], {
      scanner: 'semgrep', scanner_version: '1.0', parser: 'semgrep-json-v1', mode: 'native',
      rule_id: 'rule-x', native_fingerprint: 'fp-1', snapshot_commit: 'a'.repeat(40),
    });
  });
});

describe('isSafeExternalUrl (URL-parsed, fail-closed)', () => {
  it('permits absolute http/https links', () => {
    assert.equal(isSafeExternalUrl('http://example.com/x'), true);
    assert.equal(isSafeExternalUrl('https://example.com/x?a=1#y'), true);
    assert.equal(isSafeExternalUrl('  HTTPS://EXAMPLE.COM/  '), true);
  });
  it('rejects javascript:, data:, other protocols, relative, malformed', () => {
    assert.equal(isSafeExternalUrl('javascript:alert(1)'), false);
    assert.equal(isSafeExternalUrl('JaVaScRiPt:alert(1)'), false);
    assert.equal(isSafeExternalUrl('data:text/html,<h1>x</h1>'), false);
    assert.equal(isSafeExternalUrl('ftp://example.com/f'), false);
    assert.equal(isSafeExternalUrl('file:///etc/passwd'), false);
    assert.equal(isSafeExternalUrl('/relative/path'), false);
    assert.equal(isSafeExternalUrl('example.com/no-scheme'), false);
    assert.equal(isSafeExternalUrl('http://'), false);
    assert.equal(isSafeExternalUrl(''), false);
    assert.equal(isSafeExternalUrl('   '), false);
  });
});

describe('filterFindings', () => {
  const rows = fromReportFindings([
    reportRow,
    { ...reportRow, id: 'f-2', severity: 'unknown', title: 'Mystery dep', description: 'dep', cwe_id: null },
  ]);
  it('sorts worst-first with unknown last', () => {
    assert.deepEqual(filterFindings(rows, '', 'all').map((r) => r.key), ['f-1', 'f-2']);
  });
  it('filters by severity and query (title/desc/path/cwe)', () => {
    assert.equal(filterFindings(rows, '', 'unknown').length, 1);
    assert.equal(filterFindings(rows, 'config.env', 'all').length, 2);
    assert.equal(filterFindings(rows, 'cwe-798', 'all').length, 1);
    assert.equal(filterFindings(rows, 'nope', 'all').length, 0);
  });

  it('filters by real minimum CVSS and excludes findings without a score', () => {
    const scored = fromDetailFindings([
      { id: 'a', title: 'A', description: 'A', severity: 'critical', cvss_score: 9.1 },
      { id: 'b', title: 'B', description: 'B', severity: 'medium', cvss_score: 5.4 },
      { id: 'c', title: 'C', description: 'C', severity: 'low', cvss_score: null },
    ]);
    assert.deepEqual(filterFindings(scored, '', 'all', { minCvss: 0 }).map((r) => r.key), ['a', 'b', 'c']);
    assert.deepEqual(filterFindings(scored, '', 'all', { minCvss: 5.4 }).map((r) => r.key), ['a', 'b']);
    assert.deepEqual(filterFindings(scored, '', 'all', { minCvss: 8 }).map((r) => r.key), ['a']);
  });
});
