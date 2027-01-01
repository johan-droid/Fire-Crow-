import type {
  CanonicalAuditReport,
  CanonicalScannerStatus,
  DeepHealthResponse,
  ScannerExecutionStatus,
  ScannerId,
} from '../../api/types.js';

export const SCANNER_CATALOG: ReadonlyArray<{ id: ScannerId; label: string }> = [
  { id: 'native', label: 'Native' },
  { id: 'cicd', label: 'CI/CD' },
  { id: 'gitleaks', label: 'Gitleaks' },
  { id: 'osv', label: 'OSV' },
  { id: 'semgrep', label: 'Semgrep' },
  { id: 'trivy', label: 'Trivy' },
];

export type PresentationTone =
  | 'pending'
  | 'queued'
  | 'running'
  | 'completed'
  | 'completed-findings'
  | 'failed'
  | 'timed-out'
  | 'cancelled'
  | 'unavailable'
  | 'skipped'
  | 'unknown';

export interface ScannerStatusPresentation {
  label: string;
  tone: PresentationTone;
  detail?: string;
}

export function scannerLabel(id: string): string {
  const canonical = SCANNER_CATALOG.find((scanner) => scanner.id === id.toLowerCase());
  return canonical?.label ?? id.replace(/_/g, ' ');
}

const STAGE_LABELS: Record<string, string> = {
  queued: 'Queued',
  preparing_repository: 'Preparing repository',
  checking_availability: 'Checking scanner availability',
  discovering_files: 'Discovering files',
  executing_scanner: 'Executing scanner',
  parsing_results: 'Parsing results',
  validating_findings: 'Validating findings',
  persisting_results: 'Persisting results',
  completed: 'Completed',
};

export function scannerStageLabel(stage: string): string {
  return STAGE_LABELS[stage] ?? `Unknown stage (${stage})`;
}

export function presentExecutionStatus(
  status: ScannerExecutionStatus | string,
  findingCount: number | null,
): ScannerStatusPresentation {
  switch (status) {
    case 'pending': return { label: 'Pending', tone: 'pending' };
    case 'queued': return { label: 'Queued', tone: 'queued' };
    case 'running': return { label: 'Running', tone: 'running' };
    case 'completed':
      if (findingCount !== null && findingCount > 0) {
        return { label: 'Completed with findings', tone: 'completed-findings' };
      }
      return {
        label: findingCount === 0 ? 'Completed · no findings' : 'Completed',
        tone: 'completed',
      };
    case 'failed': return { label: 'Failed', tone: 'failed' };
    case 'timed_out': return { label: 'Timed out', tone: 'timed-out' };
    case 'cancelled': return { label: 'Cancelled', tone: 'cancelled' };
    case 'unavailable': return { label: 'Unavailable', tone: 'unavailable' };
    case 'skipped': return { label: 'Skipped', tone: 'skipped' };
    default: return { label: `Unknown status (${status})`, tone: 'unknown' };
  }
}

export function presentCanonicalStatus(status: CanonicalScannerStatus): ScannerStatusPresentation {
  if (status === 'success_clean') return { label: 'Completed · no findings', tone: 'completed' };
  if (status === 'cancelled') return { label: 'Cancelled', tone: 'cancelled' };
  if ('success_findings' in status) {
    return {
      label: `Completed with findings (${status.success_findings.finding_count})`,
      tone: 'completed-findings',
    };
  }
  if ('failed' in status) return { label: 'Failed', tone: 'failed', detail: status.failed.reason };
  if ('timeout' in status) {
    return {
      label: 'Timed out',
      tone: 'timed-out',
      detail: `Backend time limit: ${status.timeout.limit_secs}s`,
    };
  }
  if ('no_files_analyzed' in status) {
    return {
      label: 'No files analyzed',
      tone: 'unknown',
      detail: status.no_files_analyzed.reason,
    };
  }
  return { label: 'Skipped', tone: 'skipped', detail: status.skipped.reason };
}

export type CapabilityState = 'available' | 'unavailable' | 'unknown';

export function scannerCapabilityState(
  health: DeepHealthResponse | null,
  scannerId: ScannerId,
): CapabilityState {
  const value = health?.scanner?.[scannerId];
  if (typeof value !== 'string') return 'unknown';
  const normalized = value.toLowerCase();
  if (normalized === 'available') return 'available';
  if (normalized === 'unavailable') return 'unavailable';
  return 'unknown';
}

export function presentScannerCapability(
  health: DeepHealthResponse | null,
  scannerId: ScannerId,
): ScannerStatusPresentation {
  const state = scannerCapabilityState(health, scannerId);
  if (state === 'available') return { label: 'Available', tone: 'completed' };
  if (state === 'unavailable') return { label: 'Unavailable', tone: 'unavailable' };
  return { label: 'Unknown', tone: 'unknown' };
}

export interface AuditResultPresentation {
  label: string;
  detail: string;
  tone: PresentationTone;
}

export function presentAuditResult(
  report: CanonicalAuditReport | null,
  executionStatus: string | null,
): AuditResultPresentation {
  if (executionStatus === 'engine_unavailable') {
    return {
      label: 'Scanner engine unavailable',
      detail: 'No scan engine was available for this execution; no clean result can be established.',
      tone: 'unavailable',
    };
  }
  if (report) {
    const { state, complete } = report.coverage;
    const findingCount = report.summary.finding_count;
    if (state === 'CANCELLED' || executionStatus === 'cancelled') {
      return { label: 'Scan cancelled', detail: 'Coverage was not established before cancellation.', tone: 'cancelled' };
    }
    if (state === 'TIMEOUT') {
      if (executionStatus === 'failed') {
        return {
          label: 'Failed execution · scanner timed out',
          detail: 'The execution failed and the backend recorded at least one scanner timeout.',
          tone: 'timed-out',
        };
      }
      return { label: 'Partial scan · scanner timed out', detail: 'At least one scanner exceeded its backend time limit.', tone: 'timed-out' };
    }
    if (executionStatus === 'failed') {
      return {
        label: 'Failed execution',
        detail: 'The backend reports a failed execution. Findings and scanner results remain available for inspection.',
        tone: 'failed',
      };
    }
    if (state === 'NO_FILES_ANALYZED') {
      return { label: 'No files analyzed', detail: 'Coverage is unknown; this result is not clean.', tone: 'unknown' };
    }
    if (!complete || report.coverage.status !== 'complete' || state === 'FAILED') {
      return {
        label: findingCount > 0 ? `Partial scan · ${findingCount} finding${findingCount === 1 ? '' : 's'} reported` : 'Partial scan · incomplete scanner coverage',
        detail: 'One or more scanner coverage requirements were not satisfied. This result is not clean.',
        tone: 'unknown',
      };
    }
    if (state === 'SUCCESS_CLEAN') {
      if (executionStatus === 'completed' && findingCount === 0) {
        return {
          label: 'Clean scan',
          detail: 'The backend confirmed successful completion with complete scanner coverage and no findings.',
          tone: 'completed',
        };
      }
      return {
        label: 'Coverage result not verified',
        detail: 'The report does not confirm both a completed execution and complete coverage, so this is not presented as clean.',
        tone: 'unknown',
      };
    }
    if (state === 'SUCCESS_FINDINGS') {
      if (executionStatus === 'completed' && findingCount > 0) {
        return {
          label: `Scan completed with ${findingCount} finding${findingCount === 1 ? '' : 's'}`,
          detail: 'The backend confirmed successful completion with complete scanner coverage.',
          tone: 'completed-findings',
        };
      }
      return {
        label: 'Coverage result not verified',
        detail: 'The report state, finding count, or execution status is inconsistent; inspect scanner outcomes.',
        tone: 'unknown',
      };
    }
    return {
      label: executionStatus === 'failed' ? 'Failed execution' : 'Partial scan · incomplete coverage',
      detail: 'At least one scanner did not establish successful coverage. This result is not clean.',
      tone: executionStatus === 'failed' ? 'failed' : 'unknown',
    };
  }

  switch (executionStatus) {
    case 'queued': return { label: 'Scan queued', detail: 'Waiting for backend execution data.', tone: 'queued' };
    case 'running': return { label: 'Scan running', detail: 'Scanner progress is reported by the backend.', tone: 'running' };
    case 'cancelled': return { label: 'Scan cancelled', detail: 'No canonical coverage report is available for this attempt.', tone: 'cancelled' };
    case 'partial': return { label: 'Partial scan', detail: 'Scanner coverage is incomplete; no clean result is claimed.', tone: 'unknown' };
    case 'failed':
      return { label: 'Failed execution', detail: 'No successful complete-coverage report is available.', tone: 'failed' };
    case 'engine_unavailable':
      return { label: 'Scanner engine unavailable', detail: 'No scan engine was available for this execution; no clean result can be established.', tone: 'unavailable' };
    case 'completed':
      return { label: 'Execution completed · coverage unavailable', detail: 'The report does not confirm scanner coverage, so this result is not shown as clean.', tone: 'unknown' };
    default:
      return { label: 'Result unknown', detail: 'Backend coverage details are unavailable for this attempt.', tone: 'unknown' };
  }
}
