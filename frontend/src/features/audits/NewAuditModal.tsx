import { useEffect, useRef, useState, type FormEvent } from 'react';
import { X } from 'lucide-react';
import { api } from '../../api/client';
import { buildSubmitRequest, isValidCommitSha } from '../../api/validation';
import type { ToastTone } from '../../api/toast';
import type { DeepHealthResponse, GithubRepo, JobResponse } from '../../api/types';
import { presentScannerCapability, SCANNER_CATALOG } from './scannerPresentation';

interface NewAuditModalProps {
  open: boolean;
  repos: GithubRepo[];
  initialRepoUrl?: string;
  initialBranch?: string;
  onClose: () => void;
  onSubmitted: (job: JobResponse) => void;
  onNotify: (tone: ToastTone, message: string) => void;
}

export function NewAuditModal({
  open,
  repos,
  initialRepoUrl = '',
  initialBranch = 'main',
  onClose,
  onSubmitted,
  onNotify,
}: NewAuditModalProps) {
  const [repoUrl, setRepoUrl] = useState(initialRepoUrl);
  const [branch, setBranch] = useState(initialBranch);
  const [commitSha, setCommitSha] = useState('');
  const [attestation, setAttestation] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [capabilityState, setCapabilityState] = useState<'loading' | 'ready' | 'unknown'>('unknown');
  const [capabilities, setCapabilities] = useState<DeepHealthResponse | null>(null);
  const modalRef = useRef<HTMLDivElement | null>(null);
  const lastFocusRef = useRef<HTMLElement | null>(null);

  // Shared modal contract: Esc to close, Tab focus trap, focus restore.
  useEffect(() => {
    if (!open) return;
    lastFocusRef.current = document.activeElement as HTMLElement | null;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key !== 'Tab') return;
      const dialog = modalRef.current;
      if (!dialog) return;
      const focusable = Array.from(
        dialog.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
      lastFocusRef.current?.focus();
    };
  }, [open, onClose]);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setCapabilities(null);
    setCapabilityState('loading');
    api.deepHealth(controller.signal)
      .then((health) => {
        if (controller.signal.aborted) return;
        setCapabilities(health);
        setCapabilityState('ready');
      })
      .catch(() => {
        if (controller.signal.aborted) return;
        setCapabilities(null);
        setCapabilityState('unknown');
      });
    return () => controller.abort();
  }, [open]);

  if (!open) return null;

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmedUrl = repoUrl.trim();
    if (!/^https:\/\/github\.com\/[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+(\.git)?\/?$/.test(trimmedUrl)) {
      setError('Enter a valid https://github.com/{owner}/{repo} URL.');
      return;
    }
    const sha = commitSha.trim();
    if (sha && !isValidCommitSha(sha)) {
      setError('Commit SHA must be a 40-character lowercase hex digest.');
      return;
    }
    if (!attestation) {
      setError('Confirm you are authorized to audit this repository.');
      return;
    }

    setSubmitting(true);
    try {
      const payload = {
        ...buildSubmitRequest({
          repoUrl: trimmedUrl,
          repoBranch: branch.trim() || 'main',
          commitSha: sha || undefined,
        }),
        attestation_accepted: true,
      };
      const job = await api.submitJob(payload);
      onNotify('success', 'Audit queued.');
      setCommitSha('');
      onSubmitted(job);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to submit audit.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-audit-title"
      onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="modal" ref={modalRef}>
        <div className="modal-head">
          <div>
            <h2 id="new-audit-title" className="modal-title">Start an audit</h2>
            <p className="modal-sub">Deterministic SAST, secret, and dependency scan</p>
          </div>
          <button type="button" className="fc-btn fc-btn-secondary fc-btn-sm" onClick={onClose} aria-label="Close modal">
            <X size={16} aria-hidden="true" />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            {error && <div className="fc-calm-note" role="alert">{error}</div>}

            {repos.length > 0 && (
              <div className="form-group">
                <label className="form-label" htmlFor="repo-picker">Authorized repository (optional)</label>
                <select
                  id="repo-picker"
                  className="form-input"
                  value=""
                  onChange={(e) => {
                    const selected = repos.find((r) => (r.clone_url ?? r.html_url) === e.target.value);
                    if (selected) {
                      setRepoUrl(selected.clone_url ?? selected.html_url ?? '');
                      if (selected.default_branch) setBranch(selected.default_branch);
                    }
                  }}
                >
                  <option value="">Choose an authorized repository…</option>
                  {repos.map((r) => {
                    const url = r.clone_url ?? r.html_url ?? '';
                    return (
                      <option key={r.full_name} value={url}>
                        {r.full_name}
                      </option>
                    );
                  })}
                </select>
              </div>
            )}

            <div className="form-group">
              <label className="form-label" htmlFor="audit-repo-url">GitHub repository URL</label>
              <input
                id="audit-repo-url"
                className="form-input"
                type="url"
                required
                placeholder="https://github.com/org/repo"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
              />
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
              <div className="form-group">
                <label className="form-label" htmlFor="audit-branch">Branch</label>
                <input
                  id="audit-branch"
                  className="form-input"
                  type="text"
                  value={branch}
                  onChange={(e) => setBranch(e.target.value)}
                />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="audit-sha">Commit SHA (optional)</label>
                <input
                  id="audit-sha"
                  className="form-input fc-mono"
                  type="text"
                  placeholder="40-char lowercase hex"
                  value={commitSha}
                  onChange={(e) => setCommitSha(e.target.value)}
                />
              </div>
            </div>

            <section className="fc-calm-note" aria-labelledby="scanner-capabilities-title">
              <h3 id="scanner-capabilities-title" style={{ margin: '0 0 8px', fontSize: '0.9rem' }}>
                Scanner capabilities reported by this backend
              </h3>
              {capabilityState === 'loading' ? (
                <p style={{ margin: 0 }}>Checking deployment capabilities…</p>
              ) : (
                <>
                  <ul className="fc-capability-list" style={{ margin: 0, paddingLeft: 18 }}>
                    {SCANNER_CATALOG.map((scanner) => {
                      const presentation = presentScannerCapability(
                        capabilityState === 'ready' ? capabilities : null,
                        scanner.id,
                      );
                      return (
                        <li key={scanner.id}>
                          <strong>{scanner.label}:</strong>{' '}
                          <span className={`sv-status-chip is-${presentation.tone}`}>{presentation.label}</span>
                        </li>
                      );
                    })}
                  </ul>
                  <p className="fc-muted-sm" style={{ margin: '8px 0 0' }}>
                    {capabilityState === 'unknown'
                      ? 'Capability details could not be retrieved. Unknown does not mean available or unavailable; this backend exposes detailed health only to administrators.'
                      : 'Capabilities are reported for this deployment. The scanner records on the audit itself show what actually ran.'}
                  </p>
                  {capabilityState === 'ready' && capabilities?.scanner?.mode && (
                    <p className="fc-muted-sm" style={{ margin: '4px 0 0' }}>
                      Execution mode: <span className="fc-mono">{capabilities.scanner.mode}</span>
                    </p>
                  )}
                  {capabilityState === 'ready' && typeof capabilities?.scanner?.osv_egress_proxy === 'string' && (
                    <p className="fc-muted-sm" style={{ margin: '4px 0 0' }}>
                      OSV egress proxy: <span className="fc-mono">{capabilities.scanner.osv_egress_proxy}</span>
                    </p>
                  )}
                </>
              )}
            </section>

            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: '0.875rem', cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={attestation}
                onChange={(e) => setAttestation(e.target.checked)}
              />
              <span>I am authorized to run static security analysis on this repository.</span>
            </label>
          </div>

          <div className="modal-footer">
            <button type="button" className="fc-btn fc-btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="fc-btn fc-btn-primary" disabled={submitting}>
              {submitting ? 'Queueing…' : 'Start audit'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
