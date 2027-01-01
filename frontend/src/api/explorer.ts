// Findings-explorer data layer: normalize the two finding shapes (deterministic
// report rows vs job-detail rows) into one filterable row, then filter + sort.
// Everything displayed is backend-provided; nothing is recalculated or fabricated.
import { severityRank } from './sse.js';
import type {
  CanonicalReference,
  FindingCorrelation,
  ReportFinding,
} from './types.js';

export interface ExplorerFinding {
  key: string;
  fingerprint: string;
  scanner: string | null;
  provenance: ExplorerProvenance[];
  correlation: FindingCorrelation | null;
  ruleId: string | null;
  confidence: string | null;
  confidenceSource: string | null;
  severity: string;
  title: string;
  description: string;
  file: string | null;
  line: number | null;
  startColumn: number | null;
  endLine: number | null;
  endColumn: number | null;
  evidenceKind: string | null;
  cvss: number | null;
  cwe: string | null;
  owaspCategory: string | null;
  remediation: string | null;
  evidence: string | null;
  evidenceTruncated: boolean;
  references: CanonicalReference[];
  reachability: string | null;
  reachabilityEvidence: string[];
  effectiveRisk: number | null;
  rawCvss: number | null;
  scannerMetadata: Record<string, unknown>;
}

/** A normalized report has complete provenance; job-detail rows expose a subset. */
export interface ExplorerProvenance {
  scanner: string;
  scanner_version?: string;
  parser?: string;
  scanner_image?: string;
  mode?: string;
  rule_id?: string;
  native_fingerprint?: string;
  snapshot_commit?: string | null;
}

export interface FindingFilters {
  query?: string;
  severity?: string;
  scanner?: string;
  confidence?: string;
  cwe?: string;
  file?: string;
  /** Minimum real CVSS score (0–10). Findings without a score are excluded
   *  while a threshold is active — an unknown score is never assumed high. */
  minCvss?: number;
}

function metaString(meta: Record<string, unknown>, key: string): string | null {
  const value = meta[key];
  return typeof value === 'string' && value.trim() ? value : null;
}

function metaNumber(meta: Record<string, unknown>, key: string): number | null {
  const value = meta[key];
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function metaStringList(meta: Record<string, unknown>, key: string): string[] {
  const value = meta[key];
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string')
    : [];
}

/** Canonical report rows carry provenance, fingerprint, evidence + references. */
export function fromReportFindings(
  findings: ReportFinding[],
  correlations: FindingCorrelation[] = [],
): ExplorerFinding[] {
  const correlationById = new Map(correlations.map((correlation) => [correlation.canonical_id, correlation]));
  return findings.map((f) => {
    const meta = f.scanner_metadata;
    const correlation = correlationById.get(f.id) ?? null;
    const rawCvss = metaNumber(meta, 'raw_cvss');
    return {
      key: f.id,
      fingerprint: f.native_id || f.id,
      scanner: f.provenance.scanner || f.agent_source || null,
      provenance: correlation?.provenance ?? [f.provenance],
      correlation,
      ruleId: f.provenance.rule_id || null,
      confidence: f.confidence ?? null,
      confidenceSource: f.confidence_source,
      severity: f.severity,
      title: f.title,
      description: f.description,
      file: f.location.file,
      line: f.location.line,
      startColumn: f.location.start_column,
      endLine: f.location.end_line,
      endColumn: f.location.end_column,
      evidenceKind: f.evidence_kind,
      cvss: rawCvss,
      cwe: f.cwe_id ?? null,
      owaspCategory: f.owasp_category ?? null,
      remediation: f.remediation ?? null,
      evidence: f.evidence ?? null,
      evidenceTruncated: f.evidence_truncated ?? false,
      references: f.references ?? [],
      reachability: metaString(meta, 'reachability'),
      reachabilityEvidence: metaStringList(meta, 'reachability_evidence'),
      effectiveRisk:
        metaNumber(meta, 'effective_risk') ?? metaNumber(meta, 'effective_risk_score'),
      rawCvss,
      scannerMetadata: meta,
    };
  });
}

/** Job-detail rows carry CVSS + scanner/rule/fingerprint metadata. */
export function fromDetailFindings(
  findings: {
    id: string;
    canonical_id?: string | null;
    scanner_name?: string | null;
    scanner_mode?: string | null;
    scanner_version?: string | null;
    parser?: string | null;
    agent_source?: string | null;
    rule_id?: string | null;
    native_fingerprint?: string | null;
    confidence?: string | null;
    title: string;
    description: string;
    severity: string;
    file_path?: string | null;
    line_number?: number | null;
    snapshot_commit?: string | null;
    cvss_score?: number | null;
    cwe_id?: string | null;
    owasp_category?: string | null;
    remediation?: string | null;
    evidence?: string | null;
    reachability?: string | null;
    reachability_evidence?: string[];
    effective_risk?: number | null;
    raw_cvss?: number | null;
    references?: CanonicalReference[];
  }[],
): ExplorerFinding[] {
  return findings.map((f) => ({
    key: f.id,
    fingerprint: f.native_fingerprint || f.canonical_id || f.id,
    scanner: f.scanner_name ?? f.agent_source ?? null,
    provenance: (f.scanner_name ?? f.agent_source)
      ? [{
          scanner: f.scanner_name ?? f.agent_source ?? 'unknown',
          scanner_version: f.scanner_version ?? undefined,
          parser: f.parser ?? undefined,
          mode: f.scanner_mode ?? undefined,
          rule_id: f.rule_id ?? undefined,
          native_fingerprint: f.native_fingerprint ?? undefined,
          snapshot_commit: f.snapshot_commit ?? null,
        }]
      : [],
    correlation: null,
    ruleId: f.rule_id ?? null,
    confidence: f.confidence ?? null,
    confidenceSource: null,
    severity: f.severity,
    title: f.title,
    description: f.description,
    file: f.file_path ?? null,
    line: f.line_number ?? null,
    startColumn: null,
    endLine: null,
    endColumn: null,
    evidenceKind: null,
    cvss: f.cvss_score ?? f.raw_cvss ?? null,
    cwe: f.cwe_id ?? null,
    owaspCategory: f.owasp_category ?? null,
    remediation: f.remediation ?? null,
    evidence: f.evidence ?? null,
    evidenceTruncated: false,
    references: f.references ?? [],
    reachability: f.reachability ?? null,
    reachabilityEvidence: f.reachability_evidence ?? [],
    effectiveRisk: f.effective_risk ?? null,
    rawCvss: f.raw_cvss ?? null,
    scannerMetadata: {},
  }));
}

export function filterFindings(
  rows: ExplorerFinding[],
  query: string,
  sev: string,
  extra?: Omit<FindingFilters, 'query' | 'severity'>,
): ExplorerFinding[] {
  const q = query.trim().toLowerCase();
  const scannerFilter = (extra?.scanner ?? 'all').trim().toLowerCase();
  const confidenceFilter = (extra?.confidence ?? 'all').trim().toLowerCase();
  const cweFilter = (extra?.cwe ?? '').trim().toLowerCase();
  const fileFilter = (extra?.file ?? '').trim().toLowerCase();
  const minCvss =
    typeof extra?.minCvss === 'number' && Number.isFinite(extra.minCvss) ? extra.minCvss : 0;

  return rows
    .filter((r) => (sev === 'all' ? true : r.severity.toLowerCase() === sev))
    .filter((r) =>
      scannerFilter === 'all' ? true : (r.scanner ?? '').toLowerCase() === scannerFilter,
    )
    .filter((r) =>
      confidenceFilter === 'all'
        ? true
        : (r.confidence ?? '').toLowerCase() === confidenceFilter,
    )
    .filter((r) => (!cweFilter ? true : (r.cwe ?? '').toLowerCase().includes(cweFilter)))
    .filter((r) => (!fileFilter ? true : (r.file ?? '').toLowerCase().includes(fileFilter)))
    .filter((r) => (minCvss <= 0 ? true : r.cvss != null && r.cvss >= minCvss))
    .filter(
      (r) =>
        !q ||
        `${r.title} ${r.description} ${r.file ?? ''} ${r.cwe ?? ''} ${r.scanner ?? ''} ${r.ruleId ?? ''} ${r.fingerprint}`
          .toLowerCase()
          .includes(q),
    )
    .sort(
      (a, b) =>
        severityRank(a.severity) - severityRank(b.severity) || a.title.localeCompare(b.title),
    );
}

/**
 * Clickable only for absolute http(s) URLs. URL-parsed, never
 * substring-sniffed: `javascript:`, `data:`, relative, and malformed inputs
 * all fail closed and must be rendered as plain text by callers.
 */
export function isSafeExternalUrl(value: string): boolean {
  const trimmed = (value ?? '').trim();
  if (!trimmed) return false;
  try {
    const protocol = new URL(trimmed).protocol.toLowerCase();
    return protocol === 'http:' || protocol === 'https:';
  } catch {
    return false;
  }
}
