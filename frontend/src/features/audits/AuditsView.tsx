import { Plus } from 'lucide-react';
import type { JobResponse } from '../../api/types';
import { EmptyState, PanelState, type LoadState } from '../../dash';
import { AuditTable } from '../../dashboard';

interface AuditsViewProps {
  jobs: JobResponse[];
  loadState: LoadState;
  error: string | null;
  onRetry: () => void;
  onNewAudit: () => void;
  onInspect: (job: JobResponse) => void;
}

export function AuditsView({
  jobs,
  loadState,
  error,
  onRetry,
  onNewAudit,
  onInspect,
}: AuditsViewProps) {
  return (
    <section className="panel" aria-labelledby="audits-heading">
      <div className="panel-head">
        <div>
          <h2 id="audits-heading" className="panel-title">All audits</h2>
          <p className="fc-muted-sm">Every audit run is immutable; retries create a new attempt.</p>
        </div>
        <button type="button" className="fc-btn fc-btn-primary fc-btn-sm" onClick={onNewAudit}>
          <Plus size={14} aria-hidden="true" />
          Start an audit
        </button>
      </div>

      <div className="panel-body">
        <PanelState state={loadState} error={error} onRetry={onRetry} rows={5}>
          {jobs.length === 0 ? (
            <EmptyState
              title="No audits yet"
              body="Submit a GitHub repository to run deterministic SAST, secret, and dependency scans."
              action={
                <button type="button" className="fc-btn fc-btn-primary" onClick={onNewAudit}>
                  Start an audit
                </button>
              }
            />
          ) : (
            <AuditTable
              jobs={jobs}
              onSelectJob={(jobId) => {
                const found = jobs.find((j) => j.id === jobId);
                if (found) onInspect(found);
              }}
              onStartAudit={() => onNewAudit()}
            />
          )}
        </PanelState>
      </div>
    </section>
  );
}
