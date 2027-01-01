import { Fragment, useEffect, useId, useMemo, useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { filterFindings, isSafeExternalUrl, type ExplorerFinding } from '../../api/explorer';
import { severityClass } from '../../dash';
import { Dropdown, DropdownOption, Pagination, RangeFilter } from '../../dashboard';
import { paginate } from '../../dashboard/pagination';
import { scannerLabel } from '../audits/scannerPresentation';

const SEVERITIES = ['all', 'critical', 'high', 'medium', 'low', 'info', 'unknown'] as const;
const SCANNERS = ['all', 'native', 'cicd', 'gitleaks', 'osv', 'semgrep', 'trivy'] as const;
const CONFIDENCES = ['all', 'high', 'medium', 'low'] as const;
const PAGE_SIZE = 10;

function cvssValueText(minCvss: number): string {
  return minCvss <= 0 ? 'Any CVSS' : `${minCvss.toFixed(1)}+`;
}

interface FindingsInspectorProps {
  rows: ExplorerFinding[];
  sourceLabel?: string;
  focusKey?: string | null;
  focusLabel?: string | null;
  onClearFocus?: () => void;
}

function rowMatchesFocus(row: ExplorerFinding, focusKey: string | null, focusLabel: string | null): boolean {
  if (focusKey && (
    row.key === focusKey ||
    row.fingerprint === focusKey ||
    focusKey.includes(row.key) ||
    row.key.includes(focusKey) ||
    (!!focusLabel && row.title === focusLabel)
  )) return true;
  if (focusLabel && (row.title === focusLabel || row.file === focusLabel)) return true;
  return false;
}

export function FindingsInspector({ rows, sourceLabel, focusKey = null, focusLabel = null, onClearFocus }: FindingsInspectorProps) {
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('all');
  const [scanner, setScanner] = useState('all');
  const [confidence, setConfidence] = useState('all');
  const [cweFilter, setCweFilter] = useState('');
  const [minCvss, setMinCvss] = useState(0);
  const [page, setPage] = useState(1);
  const [expandedKey, setExpandedKey] = useState<string | null>(null);
  const instanceId = useId();

  const baseRows = useMemo(() => {
    if (!focusKey && !focusLabel) return rows;
    const focused = rows.filter((r) => rowMatchesFocus(r, focusKey, focusLabel));
    return focused.length > 0 ? focused : rows;
  }, [rows, focusKey, focusLabel]);
  const focusActive = Boolean(focusKey || focusLabel) && baseRows.length < rows.length;
  const hasCvssData = useMemo(() => rows.some((r) => r.cvss != null), [rows]);

  const filtered = useMemo(
    () =>
      filterFindings(baseRows, query, severity, {
        scanner,
        confidence,
        cwe: cweFilter,
        minCvss,
      }),
    [baseRows, query, severity, scanner, confidence, cweFilter, minCvss],
  );
  const pageSlice = useMemo(() => paginate(filtered, page, PAGE_SIZE), [filtered, page]);

  useEffect(() => {
    setPage(1);
  }, [query, severity, scanner, confidence, cweFilter, minCvss, focusKey, focusLabel]);

  return (
    <div data-testid="findings-inspector">
      <div className="sv-scanner-head" style={{ marginBottom: 10 }}>
        <span className="panel-title">
          Findings ({filtered.length}
          {filtered.length !== rows.length ? ` of ${rows.length}` : ''})
        </span>
        {sourceLabel && <span className="fc-muted-sm">{sourceLabel}</span>}
      </div>

      {focusActive && (
        <div className="fc-focus-banner" role="status">
          <span>
            Focused on graph node{focusLabel ? `: ${focusLabel}` : focusKey ? `: ${focusKey}` : ''}
          </span>
          {onClearFocus && (
            <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={onClearFocus}>
              Show all findings
            </button>
          )}
        </div>
      )}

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
          trigger={<span>{scanner === 'all' ? 'All scanners' : scannerLabel(scanner)}</span>}
          label="Filter by scanner"
          triggerLabel="Filter by scanner"
          triggerClassName="form-input"
        >
          {SCANNERS.map((s) => (
            <DropdownOption key={s} selected={scanner === s} onSelect={() => setScanner(s)}>
              {s === 'all' ? 'All scanners' : scannerLabel(s)}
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
          triggerLabel="Filter by confidence"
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

      {rows.length > 0 && hasCvssData && (
        <RangeFilter
          id={`${instanceId}-findings-min-cvss`}
          label="Minimum CVSS"
          value={minCvss}
          valueText={cvssValueText(minCvss)}
          onChange={setMinCvss}
        />
      )}

      {filtered.length === 0 ? (
        <div className="fc-calm-note">
          {rows.length === 0
            ? 'No deterministic findings recorded for this execution.'
            : 'No findings match the current filters.'}
        </div>
      ) : (
        <div className="fc-findings-table-wrap">
          <table className="fc-findings-table">
            <caption className="sr-only">
              Deterministic security findings. Activate a row to inspect evidence, fingerprint, and fix guidance.
            </caption>
            <thead>
              <tr>
                <th scope="col">Severity</th>
                <th scope="col">Finding</th>
                <th scope="col">Scanner</th>
                <th scope="col">Location</th>
                <th scope="col">CWE / Rule</th>
                <th scope="col">Confidence</th>
                <th scope="col"><span className="sr-only">Details</span></th>
              </tr>
            </thead>
            <tbody>
              {pageSlice.rows.map((f) => {
                const isExpanded = expandedKey === f.key;
                const isCritical = f.severity.toLowerCase() === 'critical';
                const detailId = `${instanceId}-finding-detail-${f.key.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
                const toggle = () => setExpandedKey((cur) => (cur === f.key ? null : f.key));
                const locationText = f.file
                  ? `${f.file}${f.line !== null ? `:${f.line}` : ''}`
                  : f.line !== null
                    ? `line ${f.line}`
                    : '—';

                return (
                  <Fragment key={f.key}>
                    <tr className={`fc-findings-row${isCritical ? ' is-critical' : ''}${isExpanded ? ' is-expanded' : ''}`}>
                      <td>
                        <span className={`badge ${severityClass(f.severity)}`}>{f.severity}</span>
                      </td>
                      <td style={{ minWidth: 220, maxWidth: 420 }}>
                        <button
                          type="button"
                          className="fc-finding-title-button"
                          aria-expanded={isExpanded}
                          aria-controls={detailId}
                          onClick={toggle}
                        >
                          {f.title}
                        </button>
                        <div className="fc-muted-sm" style={{ marginTop: 2 }}>
                          {f.description.length > 140 && !isExpanded
                            ? `${f.description.slice(0, 140)}…`
                            : f.description}
                        </div>
                      </td>
                      <td>
                        {f.scanner ? (
                          <span className="sv-node-pill">{f.scanner}</span>
                        ) : (
                          <span className="fc-muted-sm">—</span>
                        )}
                      </td>
                      <td className="fc-mono fc-muted-sm" style={{ maxWidth: 240, wordBreak: 'break-word' }}>
                        {locationText}
                      </td>
                      <td>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                          {f.cwe && <span className="sv-node-pill">{f.cwe}</span>}
                          {f.owaspCategory && <span className="sv-node-pill">{f.owaspCategory}</span>}
                          {f.ruleId && <span className="sv-node-pill">{f.ruleId}</span>}
                          {!f.cwe && !f.ruleId && <span className="fc-muted-sm">—</span>}
                        </div>
                      </td>
                      <td className="fc-mono fc-muted-sm">
                        {f.confidence ?? '—'}
                      </td>
                      <td style={{ width: 36, textAlign: 'right' }}>
                        <button
                          type="button"
                          className="fc-btn fc-btn-ghost fc-btn-sm"
                          aria-expanded={isExpanded}
                          aria-controls={detailId}
                          aria-label={isExpanded ? `Collapse finding ${f.title}` : `Expand finding ${f.title}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            toggle();
                          }}
                          style={{ padding: '0 6px' }}
                        >
                          {isExpanded ? <ChevronDown size={14} aria-hidden="true" /> : <ChevronRight size={14} aria-hidden="true" />}
                        </button>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr id={detailId}>
                        <td colSpan={7} className="fc-findings-detail-cell">
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                            <div className="finding-meta-row">
                              <span className="sv-fingerprint" title={f.key}>
                                canonical ID: {f.key}
                              </span>
                              {f.cvss !== null && <span className="sv-node-pill">CVSS {f.cvss.toFixed(1)}</span>}
                              {f.effectiveRisk !== null && (
                                <span className="sv-node-pill">Effective risk {f.effectiveRisk.toFixed(2)}</span>
                              )}
                              {f.reachability && (
                                <span className="sv-node-pill">Reachability: {f.reachability}</span>
                              )}
                              <span className="sv-fingerprint" title={f.fingerprint}>
                                fingerprint: {f.fingerprint}
                              </span>
                            </div>

                            <p style={{ margin: 0, fontSize: '0.8125rem', color: 'var(--dash-text-2)', lineHeight: 1.55 }}>
                              {f.description}
                            </p>

                            {(f.file || f.line !== null) && (
                              <div className="finding-path">
                                {f.file ?? 'unknown'}
                                {f.line !== null ? `:${f.line}` : ''}
                              </div>
                            )}

                            {(f.startColumn !== null || f.endLine !== null || f.endColumn !== null) && (
                              <div className="fc-muted-sm">
                                Backend location range: column {f.startColumn ?? 'unknown'} through{' '}
                                {f.endLine ?? f.line ?? 'unknown'}:{f.endColumn ?? 'unknown'}
                              </div>
                            )}

                            {f.evidenceKind && (
                              <div className="fc-muted-sm">Evidence kind: {f.evidenceKind}</div>
                            )}

                            {Object.keys(f.scannerMetadata).length > 0 && (
                              <details className="fc-finding-metadata">
                                <summary>Backend scanner metadata</summary>
                                <pre className="code-block" style={{ margin: '8px 0 0', whiteSpace: 'pre-wrap' }}>
                                  {JSON.stringify(f.scannerMetadata, null, 2)}
                                </pre>
                              </details>
                            )}

                            {f.confidenceSource && (
                              <div className="fc-muted-sm">
                                Confidence source: {f.confidenceSource.replace(/_/g, ' ')}
                              </div>
                            )}

                            {f.provenance.length > 0 && (
                              <div className="fc-finding-provenance">
                                <strong>Scanner provenance</strong>
                                <ul>
                                  {f.provenance.map((source, index) => (
                                    <li key={`${source.scanner}-${source.native_fingerprint}-${index}`}>
                                      {scannerLabel(source.scanner)}
                                      {source.scanner_version ? ` · ${source.scanner_version}` : ''}
                                      {source.parser ? ` · parser ${source.parser}` : ''}
                                      {source.rule_id ? ` · rule ${source.rule_id}` : ''}
                                      {source.scanner_image ? ` · ${source.scanner_image}` : ''}
                                      {source.snapshot_commit ? ` · commit ${source.snapshot_commit}` : ''}
                                    </li>
                                  ))}
                                </ul>
                              </div>
                            )}

                            {f.correlation && f.correlation.occurrences > 1 && (
                              <div className="fc-muted-sm" role="note">
                                Backend correlation {f.correlation.correlation_id} recorded {f.correlation.occurrences} exact canonical identity occurrences
                                {f.correlation.provenance.length > 0
                                  ? ` across ${[...new Set(f.correlation.provenance.map((source) => scannerLabel(source.scanner)))].join(', ')}`
                                  : ''}.
                              </div>
                            )}

                            {f.reachabilityEvidence.length > 0 && (
                              <div className="fc-muted-sm">
                                Import evidence: {f.reachabilityEvidence.join(', ')}
                              </div>
                            )}

                            {f.evidence && (
                              <pre className="code-block" style={{ margin: 0 }}>
                                {f.evidence}
                                {f.evidenceTruncated ? '\n… (evidence truncated by backend)' : ''}
                              </pre>
                            )}

                            {f.remediation && (
                              <div className="sv-remediation-box" style={{ marginTop: 0 }}>
                                <strong>Fix guidance: </strong>
                                {f.remediation}
                              </div>
                            )}

                            {f.references.length > 0 && (
                              <div className="finding-meta-row">
                                {f.references.map((ref, idx) =>
                                  isSafeExternalUrl(ref.url) ? (
                                    <a
                                      key={`${ref.url}-${idx}`}
                                      href={ref.url}
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="fc-link-sm"
                                    >
                                      {ref.type || 'reference'}
                                    </a>
                                  ) : (
                                    <span key={`${ref.url}-${idx}`} className="fc-muted-sm">
                                      {ref.url}
                                    </span>
                                  ),
                                )}
                              </div>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {filtered.length > 0 && (
        <Pagination
          page={pageSlice.page}
          pageCount={pageSlice.pageCount}
          totalItems={filtered.length}
          start={pageSlice.start}
          end={pageSlice.end}
          itemName="finding"
          ariaLabel="Findings pagination"
          onPageChange={setPage}
        />
      )}
    </div>
  );
}
