import { useCallback, useEffect, useState } from 'react';
import { api, type ReportFormat } from '../api/client';
import { ApiError } from '../api/errors';
import type {
  AttackGraph,
  CanonicalAuditReport,
  NarrativeResponse,
} from '../api/types';
import type { ToastTone } from '../api/toast';

export interface AuditReportState {
  report: CanonicalAuditReport | null;
  reportState: 'idle' | 'loading' | 'loaded' | 'absent' | 'error';
  reportError: string | null;
  graph: AttackGraph | null;
  graphState: 'idle' | 'loading' | 'loaded' | 'error';
  graphError: string | null;
  narrative: NarrativeResponse | null;
  narrativeState: 'idle' | 'loading' | 'loaded' | 'absent' | 'disabled' | 'error';
  narrativeError: string | null;
  downloading: ReportFormat | null;
  download: (format: ReportFormat) => Promise<void>;
  generateNarrative: () => Promise<void>;
}

function triggerFileDownload(filename: string, body: string, mime: string) {
  const blob = new Blob([body], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Execution-scoped deterministic report, attack graph, optional AI narrative,
 * and one-click export downloads (SARIF 2.1.0, JSON, Markdown, HTML).
 */
export function useAuditReport(
  jobId: string | null,
  executionId: string | null,
  onNotify?: (tone: ToastTone, message: string) => void,
  reloadKey = 0,
): AuditReportState {
  const [report, setReport] = useState<CanonicalAuditReport | null>(null);
  const [reportState, setReportState] = useState<AuditReportState['reportState']>('idle');
  const [reportError, setReportError] = useState<string | null>(null);
  const [graph, setGraph] = useState<AttackGraph | null>(null);
  const [graphState, setGraphState] = useState<AuditReportState['graphState']>('idle');
  const [graphError, setGraphError] = useState<string | null>(null);
  const [narrative, setNarrative] = useState<NarrativeResponse | null>(null);
  const [narrativeState, setNarrativeState] = useState<AuditReportState['narrativeState']>('idle');
  const [narrativeError, setNarrativeError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState<ReportFormat | null>(null);

  useEffect(() => {
    if (!jobId || !executionId) {
      setReport(null);
      setReportState('idle');
      setReportError(null);
      setGraph(null);
      setGraphState('idle');
      setGraphError(null);
      setNarrative(null);
      setNarrativeState('idle');
      setNarrativeError(null);
      setDownloading(null);
      return;
    }

    let cancelled = false;
    // Never leave data from the previously selected attempt visible while the
    // new execution-scoped requests are in flight.
    setReport(null);
    setReportState('loading');
    setReportError(null);
    setGraph(null);
    setGraphState('loading');
    setGraphError(null);
    setNarrative(null);
    setNarrativeState('loading');
    setNarrativeError(null);

    api.executionReportJson(jobId, executionId)
      .then((doc) => {
        if (cancelled) return;
        setReport(doc);
        setReportState('loaded');
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiError && (err.status === 404 || err.status === 409)) {
          setReport(null);
          setReportState('absent');
        } else {
          setReport(null);
          setReportState('error');
          setReportError(err instanceof Error ? err.message : 'Unable to load report.');
        }
      });

    api.executionGraph(jobId, executionId)
      .then((g) => {
        if (cancelled) return;
        setGraph(g);
        setGraphState('loaded');
      })
      .catch((err) => {
        if (cancelled) return;
        setGraph(null);
        setGraphState('error');
        setGraphError(err instanceof Error ? err.message : 'Unable to load the correlation graph.');
      });

    api.getNarrative(jobId, executionId)
      .then((n) => {
        if (cancelled) return;
        setNarrative(n);
        setNarrativeState('loaded');
      })
      .catch((err) => {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 404) {
          setNarrative(null);
          setNarrativeState('absent');
        } else if (err instanceof ApiError && (err.status === 501 || err.status === 503)) {
          setNarrative(null);
          setNarrativeState('disabled');
        } else {
          setNarrative(null);
          setNarrativeState('error');
          setNarrativeError(err instanceof Error ? err.message : 'Unable to load AI summary.');
        }
      });

    return () => {
      cancelled = true;
    };
  }, [jobId, executionId, reloadKey]);

  const download = useCallback(
    async (format: ReportFormat) => {
      if (!jobId || !executionId) return;
      setDownloading(format);
      try {
        const text = await api.executionReportText(jobId, executionId, format);
        const ext =
          format === 'markdown' ? 'md' : format === 'sbom' ? 'cdx.json' : format;
        const mime =
          format === 'sarif'
            ? 'application/sarif+json'
            : format === 'json'
              ? 'application/json'
              : format === 'html'
                ? 'text/html'
                : format === 'sbom'
                  ? 'application/vnd.cyclonedx+json'
                  : 'text/markdown';
        triggerFileDownload(`firecrow-${jobId.slice(0, 8)}-${executionId.slice(0, 8)}.${ext}`, text, mime);
      } catch (err) {
        onNotify?.('error', err instanceof Error ? err.message : `Failed to download ${format.toUpperCase()} report.`);
      } finally {
        setDownloading(null);
      }
    },
    [jobId, executionId, onNotify],
  );

  const generateNarrative = useCallback(async () => {
    if (!jobId || !executionId) return;
    setNarrativeState('loading');
    setNarrativeError(null);
    try {
      const res = await api.generateNarrative(jobId, executionId);
      setNarrative(res);
      setNarrativeState('loaded');
    } catch (err) {
      if (err instanceof ApiError && (err.status === 501 || err.status === 503)) {
        setNarrativeState('disabled');
        setNarrativeError('AI enrichment is disabled on this server.');
      } else {
        setNarrativeState('error');
        setNarrativeError(err instanceof Error ? err.message : 'AI explanation failed.');
      }
    }
  }, [jobId, executionId]);

  return {
    report,
    reportState,
    reportError,
    graph,
    graphState,
    graphError,
    narrative,
    narrativeState,
    narrativeError,
    downloading,
    download,
    generateNarrative,
  };
}
