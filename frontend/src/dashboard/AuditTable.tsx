import { useEffect, useMemo, useState } from 'react';
import type { JobResponse } from '../api/types';
import {
  Table as TableIcon,
  List as ListIcon,
  Search,
  Plus,
  GitBranch,
  GitCommit,
  ExternalLink,
  Download,
  AlertTriangle,
  Clock,
  Shield,
  ArrowUpDown,
} from 'lucide-react';
import {
  ScoreRing,
  StatusPill,
  timeAgo,
  repoLabel,
} from '../dash';
import { Dropdown, DropdownOption } from './Dropdown';
import { Pagination } from './Pagination';
import { RangeFilter } from './RangeFilter';
import { paginate } from './pagination';
import {
  AUDIT_SORTS,
  AUDIT_STATUS_FILTERS,
  auditFilterCounts,
  filterAudits,
  sortAudits,
  sortLabel,
  type AuditSort,
  type AuditStatusFilter,
} from './console';

const PAGE_SIZE = 10;

function scoreValueText(minScore: number): string {
  return minScore <= 0 ? 'Any score' : `${minScore.toFixed(1)}+`;
}

export interface AuditTableProps {
  jobs: JobResponse[];
  activeJobId?: string | null;
  onSelectJob: (jobId: string) => void;
  onStartAudit: (preset?: string) => void;
  onDownloadReport?: (jobId: string) => void;
  className?: string;
}

export function AuditTable({
  jobs,
  activeJobId,
  onSelectJob,
  onStartAudit,
  onDownloadReport,
  className = '',
}: AuditTableProps) {
  const [viewMode, setViewMode] = useState<'table' | 'list'>('table');
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<AuditStatusFilter>('all');
  const [sort, setSort] = useState<AuditSort>('newest');
  const [minScore, setMinScore] = useState(0);
  const [page, setPage] = useState(1);

  // One definition of filter + sort (dashboard/console.ts): the view just
  // renders the result, so the rules cannot drift between surfaces.
  const filteredJobs = useMemo(
    () => sortAudits(filterAudits(jobs, { query: searchQuery, status: statusFilter, minScore }), sort),
    [jobs, searchQuery, statusFilter, minScore, sort],
  );
  const pageSlice = useMemo(() => paginate(filteredJobs, page, PAGE_SIZE), [filteredJobs, page]);
  const statusCounts = useMemo(() => auditFilterCounts(jobs), [jobs]);
  const hasScoreData = useMemo(() => jobs.some((j) => j.security_score != null), [jobs]);

  // Any filter change starts from the first page so the user never lands on
  // an out-of-range page after tightening the query.
  useEffect(() => {
    setPage(1);
  }, [searchQuery, statusFilter, minScore, sort, viewMode]);

  return (
    <div className={`fc-panel fc-audits-panel ${className}`}>
      {/* Header bar with controls */}
      <div className="fc-panel-header">
        <div>
          <h2 className="fc-panel-title">Recent Audits</h2>
          <p className="fc-panel-subtitle">
            Repository audits and their reports
          </p>
        </div>

        <div className="fc-audits-header-actions">
          {/* Search input */}
          {jobs.length > 0 && (
            <div className="fc-search-wrap">
              <Search size={14} className="fc-search-icon" aria-hidden="true" />
              <input
                type="text"
                placeholder="Filter audits…"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="fc-search-input"
                aria-label="Filter audits by repository, branch, or commit"
              />
            </div>
          )}

          {/* View switcher: Table vs List */}
          {jobs.length > 0 && (
            <div className="fc-view-switcher" role="group" aria-label="Audit list layout">
              <button
                type="button"
                className={`fc-view-btn ${viewMode === 'table' ? 'is-active' : ''}`}
                onClick={() => setViewMode('table')}
                title="Table view"
                aria-label="Table view"
                aria-pressed={viewMode === 'table'}
              >
                <TableIcon size={14} />
              </button>
              <button
                type="button"
                className={`fc-view-btn ${viewMode === 'list' ? 'is-active' : ''}`}
                onClick={() => setViewMode('list')}
                title="List view"
                aria-label="List view"
                aria-pressed={viewMode === 'list'}
              >
                <ListIcon size={14} />
              </button>
            </div>
          )}

          {/* Sort: newest / oldest / lowest score */}
          {jobs.length > 1 && (
            <Dropdown
              label="Sort audits"
              align="end"
              triggerClassName="fc-select"
              trigger={
                <>
                  <ArrowUpDown size={13} aria-hidden="true" />
                  <span>{sortLabel(sort)}</span>
                </>
              }
            >
              {AUDIT_SORTS.map((s) => (
                <DropdownOption key={s.id} selected={sort === s.id} onSelect={() => setSort(s.id)}>
                  {s.label}
                </DropdownOption>
              ))}
            </Dropdown>
          )}

          {/* Start Audit CTA */}
          <button
            type="button"
            onClick={() => onStartAudit()}
            className="fc-btn-primary fc-btn-sm"
          >
            <Plus size={14} />
            <span>New audit</span>
          </button>
        </div>
      </div>

      {/* Filter tab bar */}
      {jobs.length > 0 && (
        /* A filter bar, not a tab set: there are no tabpanels and no arrow-key
           roving focus, so these are toggle buttons with aria-pressed. */
        <div className="fc-filter-tabs-bar" role="group" aria-label="Filter by audit status">
          {AUDIT_STATUS_FILTERS.map((tab) => (
            <button
              key={tab.id}
              type="button"
              aria-pressed={statusFilter === tab.id}
              className={`fc-filter-tab ${statusFilter === tab.id ? 'is-active' : ''}`}
              onClick={() => setStatusFilter(tab.id)}
            >
              <span>{tab.label}</span>
              <span className="fc-filter-tab-count">{statusCounts[tab.id]}</span>
            </button>
          ))}
        </div>
      )}

      {jobs.length > 0 && hasScoreData && (
        <RangeFilter
          id="audit-min-score"
          label="Minimum security score"
          value={minScore}
          valueText={scoreValueText(minScore)}
          onChange={setMinScore}
        />
      )}

      {/* Body: Empty State OR Table View OR List View */}
      {filteredJobs.length === 0 ? (
        <div className="fc-empty-state">
          <div className="fc-empty-icon-wrap" aria-hidden="true">
            <Shield size={24} className="text-zinc-500" />
          </div>
          <h3 className="fc-empty-title">
            {jobs.length === 0 ? 'No repository audits recorded' : 'No matching audits found'}
          </h3>
          <p className="fc-empty-desc">
            {jobs.length === 0
              ? 'Submit a repository to run a security audit, then review its findings and report.'
              : 'Try clearing your search query, lowering the minimum score, or choosing another status filter.'}
          </p>

          {jobs.length === 0 ? (
            <button
              type="button"
              onClick={() => onStartAudit()}
              className="fc-btn-primary"
            >
              <Plus size={14} />
              <span>Start an audit</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={() => {
                setSearchQuery('');
                setStatusFilter('all');
                setMinScore(0);
              }}
              className="fc-btn-secondary fc-btn-sm"
            >
              Clear filters
            </button>
          )}
        </div>
      ) : viewMode === 'table' ? (
        /* TABLE VIEW */
        <div className="fc-table-responsive-wrap">
          <table className="fc-table">
            <thead>
              <tr>
                <th scope="col" className="fc-th-repo">Repository</th>
                <th scope="col" className="fc-th-branch">Branch & Commit</th>
                <th scope="col" className="fc-th-score">Security Score</th>
                <th scope="col" className="fc-th-status">Status</th>
                <th scope="col" className="fc-th-date">Time</th>
                <th scope="col" className="fc-th-actions text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {pageSlice.rows.map((job) => {
                const sha = job.commit_sha || job.requested_commit_sha;
                const isActive = activeJobId === job.id;
                const failed = job.status === 'failed' || job.status === 'cancelled';

                return (
                  <tr
                    key={job.id}
                    className={`fc-table-row ${isActive ? 'is-selected' : ''}`}
                    onClick={() => onSelectJob(job.id)}
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onSelectJob(job.id);
                      }
                    }}
                    aria-label={`Inspect audit of ${repoLabel(job.repo_url)}`}
                  >
                    {/* Repository */}
                    <td className="fc-td-repo">
                      <div className="fc-repo-cell">
                        <span className="fc-repo-name">{repoLabel(job.repo_url)}</span>
                        {failed && job.error_message && (
                          <span className="fc-repo-error-hint" title={job.error_message}>
                            <AlertTriangle size={11} className="inline mr-1 text-red-400" />
                            {job.error_message.slice(0, 48)}…
                          </span>
                        )}
                      </div>
                    </td>

                    {/* Branch & Commit */}
                    <td className="fc-td-branch">
                      <div className="fc-branch-cell">
                        <span className="fc-branch-tag">
                          <GitBranch size={11} className="mr-1 text-zinc-400" />
                          {job.repo_branch || 'main'}
                        </span>
                        {sha && (
                          <span className="fc-sha-tag font-mono" title={`Commit ${sha}`}>
                            <GitCommit size={10} className="mr-0.5 text-zinc-500" />
                            {sha.slice(0, 7)}
                          </span>
                        )}
                      </div>
                    </td>

                    {/* Security Score */}
                    <td className="fc-td-score">
                      <div className="fc-score-cell">
                        {job.security_score != null ? (
                          <ScoreRing score={job.security_score} size={30} />
                        ) : (
                          <span className="fc-score-na" title="Score not available for this run">N/A</span>
                        )}
                      </div>
                    </td>

                    {/* Status */}
                    <td className="fc-td-status">
                      <StatusPill status={job.status} />
                    </td>

                    {/* Run Time */}
                    <td className="fc-td-date">
                      <div className="fc-date-cell">
                        <Clock size={11} className="text-zinc-500 mr-1" />
                        <span>{timeAgo(job.created_at) || 'just now'}</span>
                      </div>
                    </td>

                    {/* Actions */}
                    <td className="fc-td-actions text-right">
                      <div className="fc-actions-group" onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          onClick={() => onSelectJob(job.id)}
                          className="fc-btn-action"
                          title="Inspect findings and execution history"
                        >
                          <span>Inspect</span>
                          <ExternalLink size={11} />
                        </button>
                        {job.status === 'completed' && job.report_pdf_url && onDownloadReport && (
                          <button
                            type="button"
                            onClick={() => onDownloadReport(job.id)}
                            className="fc-btn-action-icon"
                            title="Download report"
                            aria-label={`Download report for ${repoLabel(job.repo_url)}`}
                          >
                            <Download size={13} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        /* LIST VIEW */
        <div className="fc-card-list">
          {pageSlice.rows.map((job) => {
            const sha = job.commit_sha || job.requested_commit_sha;
            const isActive = activeJobId === job.id;
            const failed = job.status === 'failed' || job.status === 'cancelled';

            return (
              <div
                key={job.id}
                className={`fc-audit-list-item ${isActive ? 'is-active' : ''}`}
                onClick={() => onSelectJob(job.id)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    onSelectJob(job.id);
                  }
                }}
                role="button"
                tabIndex={0}
              >
                <div className="fc-list-item-left">
                  {job.security_score != null ? (
                    <ScoreRing score={job.security_score} size={36} />
                  ) : (
                    <div className="fc-score-ring-placeholder fc-score-na">N/A</div>
                  )}
                  <div className="fc-list-item-info">
                    <div className="flex items-center gap-2">
                      <h4 className="fc-list-item-repo">{repoLabel(job.repo_url)}</h4>
                      <StatusPill status={job.status} />
                    </div>
                    <div className="fc-list-item-meta">
                      <span className="fc-meta-branch">
                        <GitBranch size={11} className="inline mr-1 text-zinc-400" />
                        {job.repo_branch}
                      </span>
                      {sha && (
                        <>
                          <span className="fc-meta-sep">·</span>
                          <span className="fc-meta-sha font-mono">
                            <GitCommit size={10} className="inline mr-0.5 text-zinc-500" />
                            {sha.slice(0, 8)}
                          </span>
                        </>
                      )}
                      <span className="fc-meta-sep">·</span>
                      <span className="fc-meta-time">{timeAgo(job.created_at) || 'just now'}</span>
                    </div>
                    {failed && job.error_message && (
                      <p className="fc-list-item-error">
                        <AlertTriangle size={12} className="inline mr-1" />
                        {job.error_message}
                      </p>
                    )}
                  </div>
                </div>

                <div className="fc-list-item-actions" onClick={(e) => e.stopPropagation()}>
                  <button
                    type="button"
                    onClick={() => onSelectJob(job.id)}
                    className="fc-btn-secondary fc-btn-sm"
                  >
                    <span>Inspect</span>
                    <ExternalLink size={11} />
                  </button>
                  {job.status === 'completed' && job.report_pdf_url && onDownloadReport && (
                    <button
                      type="button"
                      onClick={() => onDownloadReport(job.id)}
                      className="fc-btn-action-icon"
                      title="Download report"
                      aria-label={`Download report for ${repoLabel(job.repo_url)}`}
                    >
                      <Download size={13} />
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {filteredJobs.length > 0 && (
        <Pagination
          page={pageSlice.page}
          pageCount={pageSlice.pageCount}
          totalItems={filteredJobs.length}
          start={pageSlice.start}
          end={pageSlice.end}
          itemName="audit"
          ariaLabel="Audit pagination"
          onPageChange={setPage}
        />
      )}
    </div>
  );
}

export default AuditTable;
