import { useMemo, useState } from 'react';
import { filterFindings, isSafeExternalUrl, type ExplorerFinding } from '../../api/explorer';
import { severityClass } from '../../dash';
import { Dropdown, DropdownOption } from '../../dashboard';

const SEVERITIES = ['all', 'critical', 'high', 'medium', 'low', 'info', 'unknown'] as const;
const SCANNERS = ['all', 'semgrep', 'gitleaks', 'osv', 'cicd'] as const;
const CONFIDENCES = ['all', 'high', 'medium', 'low'] as const;

interface FindingsInspectorProps {
  rows: ExplorerFinding[];
  sourceLabel?: string;
}

export function FindingsInspector({ rows, sourceLabel }: FindingsInspectorProps) {
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('all');
  const [scanner, setScanner] = useState('all');
  const [confidence, setConfidence] = useState('all');
  const [cweFilter, setCweFilter] = useState('');

  const filtered = useMemo(
    () =>
      filterFindings(rows, query, severity, {
        scanner,
        confidence,
        cwe: cweFilter,
      }),
    [rows, query, severity, scanner, confidence, cweFilter],
  );

  return (
    <div data-testid="findings-inspector">
      <div className="sv-scanner-head" style={{ marginBottom: 10 }}>
        <span className="panel-title">
          Findings ({filtered.length}
          {filtered.length !== rows.length ? ` of ${rows.length}` : ''})
        </span>
        {sourceLabel && <span className="fc-muted-sm">{sourceLabel}</span>}
      </div>

      <div className="sv-filter-bar">
        <input
          className="form-input"
          type="search"
          aria-label="Search findings"
          placeholder="Search title, description, path, rule, fingerprint…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <Dropdown
          trigger={<span>{scanner === 'all' ? 'All scanners' : scanner}</span>}
          label="Filter by scanner"
          triggerLabel="Filter by scanner"
          triggerClassName="form-input"
        >
          {SCANNERS.map((s) => (
            <DropdownOption key={s} selected={scanner === s} onSelect={() => setScanner(s)}>
              {s === 'all' ? 'All scanners' : s}
            </DropdownOption>
          ))}
        </Dropdown>
        <Dropdown
          trigger={<span>{severity === 'all' ? 'All severities' : severity}</span>}
          label="Filter by severity"
          triggerLabel="Filter by severity"
          triggerClassName="form-input"
        >
          {SEVERITIES.map((s) => (
            <DropdownOption key={s} selected={severity === s} onSelect={() => setSeverity(s)}>
              {s === 'all' ? 'All severities' : s}
            </DropdownOption>
          ))}
        </Dropdown>
        <Dropdown
          trigger={<span>{confidence === 'all' ? 'All confidence' : confidence}</span>}
          label="Filter by confidence"
          triggerClassName="form-input"
        >
          {CONFIDENCES.map((c) => (
            <DropdownOption key={c} selected={confidence === c} onSelect={() => setConfidence(c)}>
              {c === 'all' ? 'All confidence' : c}
            </DropdownOption>
          ))}
        </Dropdown>
        <input
          className="form-input"
          type="text"
          aria-label="Filter by CWE ID"
          placeholder="CWE (e.g. CWE-89)"
          value={cweFilter}
          onChange={(e) => setCweFilter(e.target.value)}
        />
      </div>

      {filtered.length === 0 ? (
        <div className="fc-calm-note">
          {rows.length === 0
            ? 'No deterministic findings recorded for this execution.'
            : 'No findings match the current filters.'}
        </div>
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {filtered.map((f) => (
            <article key={f.key} className="finding-card">
              <div className="finding-meta-row">
                <span className={`badge ${severityClass(f.severity)}`}>{f.severity}</span>
                {f.scanner && <span className="sv-node-pill">{f.scanner}</span>}
                {f.confidence && <span className="sv-node-pill">conf: {f.confidence}</span>}
                {f.cwe && <span className="sv-node-pill">{f.cwe}</span>}
                {f.cvss !== null && <span className="sv-node-pill">CVSS {f.cvss.toFixed(1)}</span>}
                {f.effectiveRisk !== null && (
                  <span className="sv-node-pill">Effective risk {f.effectiveRisk.toFixed(2)}</span>
                )}
                {f.reachability && (
                  <span className="sv-node-pill">Reachability: {f.reachability}</span>
                )}
                {f.ruleId && <span className="sv-node-pill">{f.ruleId}</span>}
              </div>

              <div style={{ fontWeight: 600, marginTop: 4 }}>{f.title}</div>
              <p className="fc-muted-sm" style={{ margin: '4px 0' }}>{f.description}</p>

              {(f.file || f.line !== null) && (
                <div className="finding-path">
                  {f.file ?? 'unknown'}
                  {f.line !== null ? `:${f.line}` : ''}
                </div>
              )}

              {f.reachabilityEvidence.length > 0 && (
                <div className="fc-muted-sm" style={{ marginTop: 4 }}>
                  Import evidence: {f.reachabilityEvidence.join(', ')}
                </div>
              )}

              <div style={{ marginTop: 6 }}>
                <span className="sv-fingerprint" title={f.fingerprint}>
                  fingerprint: {f.fingerprint}
                </span>
              </div>

              {f.evidence && (
                <pre className="code-block" style={{ marginTop: 8 }}>
                  {f.evidence}
                  {f.evidenceTruncated ? '\n… (evidence truncated by backend)' : ''}
                </pre>
              )}

              {f.remediation && (
                <div className="sv-remediation-box">
                  <strong>Fix guidance: </strong>
                  {f.remediation}
                </div>
              )}

              {f.references.length > 0 && (
                <div className="finding-meta-row" style={{ marginTop: 8 }}>
                  {f.references.map((ref, idx) =>
                    isSafeExternalUrl(ref.url) ? (
                      <a
                        key={`${ref.url}-${idx}`}
                        href={ref.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="fc-link-sm"
                      >
                        {ref.type || ref.reference_type || 'reference'}
                      </a>
                    ) : (
                      <span key={`${ref.url}-${idx}`} className="fc-muted-sm">
                        {ref.url}
                      </span>
                    ),
                  )}
                </div>
              )}
            </article>
          ))}
        </div>
      )}
    </div>
  );
}
