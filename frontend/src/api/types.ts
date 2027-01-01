// Canonical frontend types mirroring backend Serialize shapes.
// Sources: backend/src/schemas/audit_api.rs, backend/src/models/user.rs
// (JobStatus/Severity), backend/src/models/audit_job.rs (PhaseLedgerModel),
// backend/src/api/routes_audit.rs (list_job_executions JSON), error.rs ({detail}).

export type JobStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'cancelled'
  | 'partial'
  | 'engine_unavailable'
  | (string & {});

export type Severity =
  | 'critical'
  | 'high'
  | 'medium'
  | 'low'
  | 'info'
  | 'unknown'
  | (string & {});

export type CoverageState =
  | 'SUCCESS_CLEAN'
  | 'SUCCESS_FINDINGS'
  | 'FAILED'
  | 'TIMEOUT'
  | 'CANCELLED'
  | 'NO_FILES_ANALYZED';

export interface SubmitJobRequest {
  repo_url: string;
  repo_branch?: string | null;
  commit_sha?: string | null;
  attestation_accepted?: boolean;
  authorization_scope?: string | null;
  custom_email?: string | null;
}

export interface JobResponse {
  id: string;
  user_id: string;
  repo_url: string;
  repo_branch: string;
  status: JobStatus;
  created_at: string;
  finished_at: string | null;
  cancel_requested: boolean;
  cancel_requested_at: string | null;
  report_pdf_url: string | null;
  error_message: string | null;
  security_score: number | null;
  email_delivered: boolean;
  github_issues_raised: boolean;
  github_pr_created: boolean;
  requested_commit_sha?: string | null;
  commit_sha?: string | null;
}

export interface CanonicalReference {
  type: string;
  url: string;
}

export interface FindingResponse {
  id: string;
  canonical_id: string;
  agent_source: string;
  title: string;
  description: string;
  severity: Severity;
  cvss_score: number | null;
  cvss_vector: string | null;
  evidence: string | null;
  remediation: string | null;
  scanner_name: string | null;
  scanner_mode: string | null;
  scanner_version: string | null;
  parser: string | null;
  rule_id: string | null;
  native_fingerprint: string | null;
  snapshot_commit: string | null;
  file_path: string | null;
  line_number: number | null;
  cwe_id: string | null;
  owasp_category: string | null;
  confidence: string | null;
  references: CanonicalReference[];
  reachability?: string | null;
  reachability_evidence?: string[];
  effective_risk?: number | null;
  raw_cvss?: number | null;
}

export interface JobDetailResponse {
  job: JobResponse;
  findings: FindingResponse[];
  execution_id?: string | null;
  attempt_number?: number | null;
  canonical_json?: unknown;
}

export interface PhaseLedgerEntry {  id: string;
  job_id: string;
  execution_id: string | null;
  phase_name: string;
  status: string;
  mode: string;
  duration_sec: number | null;
  error_message: string | null;
  started_at: string;
  ended_at: string | null;
}

export interface ExecutionDelivery {
  channel: string;
  status: string;
  failure_class: string | null;
}
export interface ExecutionHistoryEntry {
  execution_id: string;
  attempt_number: number;
  status: string;
  commit_sha: string | null;
  started_at: string;
  finished_at: string | null;
  finding_count: number;
  has_report: boolean;
  has_narrative: boolean;
  deliveries: ExecutionDelivery[];
}

// Cancel returns {status:"cancellation_requested"}; retry returns {status:"queued"}.
export interface StatusResponse {
  status: string;
}

// Narrative endpoints wrap the narrative in an execution envelope.
export interface NarrativeResponse {
  execution_id: string;
  attempt_number: number;
  narrative_schema_version: number;
  narrative: ReportNarrative;
}

// Delivery reports the persisted outcome: sent | already_sent.
export interface DeliveryResponse {
  status: string;
  execution_id: string;
  recipient?: string | null;
  delivery_status?: unknown;
}

export interface CanonicalProvenance {
  scanner: string;
  scanner_version: string;
  parser: string;
  scanner_image: string;
  rule_id: string;
  native_fingerprint: string;
  snapshot_commit: string | null;
}

export interface CanonicalLocation {
  file: string;
  line: number;
  start_column: number | null;
  end_line: number | null;
  end_column: number | null;
}

export type CanonicalScannerStatus =
  | 'success_clean'
  | { success_findings: { finding_count: number } }
  | { failed: { reason: string } }
  | { timeout: { limit_secs: number } }
  | 'cancelled'
  | { no_files_analyzed: { reason: string } }
  | { skipped: { reason: string } };

export interface CanonicalScannerRun {
  scanner: string;
  version: string;
  parser: string;
  mode: string;
  image: string;
  status: CanonicalScannerStatus;
  finding_count: number | null;
  coverage_known: boolean;
  detail: string | null;
  limitations: string[];
}

export interface FindingCorrelation {
  correlation_id: string;
  canonical_id: string;
  basis: 'exact_canonical_identity';
  occurrences: number;
  provenance: CanonicalProvenance[];
}

export type GraphNodeKind =
  | 'entry_point'
  | 'file'
  | 'package'
  | 'secret'
  | 'finding'
  | 'cwe_class';

export interface GraphNode {
  id: string;
  kind: GraphNodeKind;
  label: string;
  severity?: string | null;
  file_path?: string | null;
  line_number?: number | null;
}

export interface GraphEdge {
  from: string;
  to: string;
  kind: string;
  evidence: string;
}

export interface AttackChain {
  id: string;
  kind: string;
  severity: string;
  node_ids: string[];
  summary: string;
  evidence_refs: string[];
}

export interface AttackGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  chains: AttackChain[];
}

// Canonical finding as presented in a deterministic report (report.rs).
export interface ReportFinding {
  id: string;
  agent_source: string;
  title: string;
  description: string;
  severity: Severity;
  confidence: string | null;
  confidence_source: 'scanner' | 'scanner_default' | 'absent';
  cwe_id: string | null;
  owasp_category: string | null;
  remediation: string | null;
  evidence: string;
  evidence_truncated: boolean;
  native_id: string;
  provenance: CanonicalProvenance;
  location: CanonicalLocation;
  evidence_kind: 'secret' | 'dependency' | 'source' | 'unknown';
  references: CanonicalReference[];
  scanner_metadata: Record<string, unknown>;
}

export type ScannerExecutionStatus =
  | 'pending'
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'timed_out'
  | 'cancelled'
  | 'unavailable'
  | 'skipped';

export type ScannerProgressStage =
  | 'queued'
  | 'preparing_repository'
  | 'checking_availability'
  | 'discovering_files'
  | 'executing_scanner'
  | 'parsing_results'
  | 'validating_findings'
  | 'persisting_results'
  | 'completed';

export type ScannerId = 'native' | 'cicd' | 'gitleaks' | 'osv' | 'semgrep' | 'trivy';

export interface ScannerCapabilityHealth {
  mode?: string;
  native?: string;
  cicd?: string;
  gitleaks?: string;
  osv?: string;
  semgrep?: string;
  trivy?: string;
  osv_egress_proxy?: string;
  [key: string]: unknown;
}

/** `/api/v1/health/deep` is AdminUser-only. Missing scanner keys stay unknown. */
export interface DeepHealthResponse {
  status: string;
  database?: string;
  local_storage?: string;
  scanner?: ScannerCapabilityHealth;
  [key: string]: unknown;
}

/** Durable per-scanner execution progress from the backend (never fabricated). */
export interface ScannerProgress {
  scanner_execution_id: string;
  scanner_name: string;
  scanner_version: string;
  execution_mode: string;
  status: ScannerExecutionStatus;
  progress_stage: ScannerProgressStage;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number | null;
  finding_count: number | null;
  coverage_status: string;
  error_code: string | null;
  error_message: string | null;
  indeterminate: boolean;
  progress_percent: number | null;
  execution_metadata?: Record<string, unknown> | null;
}

export interface ScannerCoverage {
  applicable: number;
  completed: number;
  failed: number;
  unavailable: number;
  skipped: number;
  running: number;
  queued: number;
  partial: boolean;
}

export interface AuditProgress {
  job_id: string;
  audit_execution_id: string | null;
  attempt_number: number | null;
  audit_status: string;
  terminal: boolean;
  progress_percent: number;
  indeterminate: boolean;
  scanners: ScannerProgress[];
  coverage: ScannerCoverage;
  computed_at: string;
}

// Live SSE job payload: {job, phases, scanners, progress} on update, scanner_*
// and done/audit_completed events; {error} on error.
export interface SseJobPayload {
  job?: JobResponse;
  phases?: PhaseLedgerEntry[];
  scanners?: ScannerProgress[];
  progress?: AuditProgress | null;
  event?: string;
  error?: string;
}

export interface GithubInstallation {
  installation_id: number;
  account_id: number;
  account_login: string;
  account_type: string;
  suspended: boolean;
  created_at: string;
  updated_at: string;
  authorized_repository_count: number;
  last_verified_at: string | null;
}

export interface GithubInstallationsResponse {
  status: string;
  app_configured: boolean;
  app_slug: string;
  install_path: string;
  installations: GithubInstallation[];
}

export interface GithubAuthorizedRepository {
  repository_id: number;
  owner: string;
  name: string;
  full_name: string;
  visibility: string;
  default_branch: string;
  html_url: string;
  installation_id: number;
  authorized: boolean;
}

export interface GithubAuthorizedReposResponse {
  status: string;
  installations: number;
  count: number;
  message?: string;
  repositories: GithubAuthorizedRepository[];
}

// Minimal structural view of CanonicalAuditReport (report.rs). The viewer must
// treat it as data, never recompute scores/coverage from it.
export interface ReportIdentity {
  audit_id: string;
  execution_id: string;
  attempt_number: number;
  repository_url: string;
  repo_branch: string;
  repo_owner: string;
  repo_name: string;
  snapshot_commit: string | null;
  snapshot_file_count: number;
  snapshot_total_size: number;
  canonical_schema_version: number;
  report_schema_version: number;
}

export interface ReportSummary {
  headline: string;
  finding_count: number;
  findings_by_severity: Record<string, number>;
  findings_by_scanner: Record<string, number>;
  invalid_finding_count: number;
  duplicate_group_count: number;
  security_score: number | null;
}

export interface CanonicalAuditReport {
  report_schema_version: number;
  identity: ReportIdentity;
  coverage: {
    state: CoverageState;
    status: 'complete' | 'partial' | 'absent';
    complete: boolean;
    limitations: string[];
    successful_scanners: string[];
    unsuccessful_scanners: Record<string, string>;
    scanner_runs: CanonicalScannerRun[];
  };
  summary: ReportSummary;
  findings: ReportFinding[];
  correlations: FindingCorrelation[];
  invalid_findings: Array<{
    id: string;
    scanner: string | null;
    file: string | null;
    reason: string;
    evidence_chars: number | null;
  }>;
  limitations: string[];
  disclaimers: string[];
}

export interface ReportNarrative {
  narrative_schema_version: number;
  executive_summary: string;
  finding_explanations: Array<{
    finding_id: string;
    severity?: string | null;
    explanation: string;
  }>;
  remediation_guidance: Array<{
    finding_id: string;
    guidance: string;
    verified: boolean;
  }>;
  limitations: string[];
}

export interface JobsLiteResponse {
  jobs: JobResponse[];
  generated_at: string;
}

export interface GithubRepo {
  id?: number | string;
  name?: string | null;
  full_name: string;
  clone_url?: string | null;
  html_url?: string | null;
  private?: boolean | null;
  description?: string | null;
  default_branch?: string | null;
  updated_at?: string | null;
}

// Backend returns HTTP 200 with a status field (routes_user.rs): "ok" carries
// repositories; the other states carry an empty list plus a message.
export interface GithubReposResponse {
  status: 'ok' | 'not_connected' | 'github_error' | 'network_error';
  message?: string | null;
  count?: number | null;
  repositories: GithubRepo[];
}

export interface AuthMeResponse {
  user_id: string;
  username: string;
  email: string | null;
  is_active?: boolean;
  credit_balance?: number;
}

/**
 * P0-A: `/auth/login` and `/auth/login/mfa` respond with identity metadata
 * only — session tokens live exclusively in HttpOnly cookies. An MFA-enabled
 * account receives `status: 'mfa_required'` plus a short-lived challenge
 * instead of a session; the challenge is redeemed at `/auth/login/mfa`.
 */
export interface LoginResponse {
  token_type?: string;
  username?: string;
  user_id?: string;
  email?: string | null;
  status?: 'mfa_required';
  mfa_token?: string;
}

export interface ExchangeResponse {
  token_type?: string | null;
  // Present on the full-session response. Absent when the backend returns an
  // MFA challenge instead (status: 'mfa_required'), which carries mfa_token.
  user_id?: string;
  username?: string;
  email?: string | null;
  status?: 'mfa_required';
  mfa_token?: string;
}
