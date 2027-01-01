// Pure endpoint-path builders: the single source of truth for the backend
// route table (backend/src/app.rs nests + routes_*.rs). All paths are relative
// to the versioned base (/api/v1); the base itself lives in client.ts.
// Unit-tested in tests/routes.test.ts — no fetch, no staging needed.
const enc = encodeURIComponent;

export type ReportFormatParam = 'markdown' | 'json' | 'html' | 'sarif' | 'sbom';

export const auditPaths = {
  submit: () => '/audit/submit',
  jobs: () => '/audit/jobs',
  job: (jobId: string) => `/audit/job/${enc(jobId)}`,
  retry: (jobId: string) => `/audit/job/${enc(jobId)}/retry`,
  phases: (jobId: string) => `/audit/job/${enc(jobId)}/phases`,
  progress: (jobId: string) => `/audit/job/${enc(jobId)}/progress`,
  executions: (jobId: string) => `/audit/job/${enc(jobId)}/executions`,
  latestReport: (jobId: string, format: ReportFormatParam) =>
    `/audit/job/${enc(jobId)}/report?format=${format}`,
  executionReport: (jobId: string, executionId: string, format: ReportFormatParam) =>
    `/audit/job/${enc(jobId)}/execution/${enc(executionId)}/report?format=${format}`,
  sbom: (jobId: string) => `/audit/job/${enc(jobId)}/sbom`,
  executionSbom: (jobId: string, executionId: string) =>
    `/audit/job/${enc(jobId)}/execution/${enc(executionId)}/sbom`,
  executionGraph: (jobId: string, executionId: string) =>
    `/audit/job/${enc(jobId)}/execution/${enc(executionId)}/graph`,
  narrative: (jobId: string, executionId: string) =>
    `/audit/job/${enc(jobId)}/execution/${enc(executionId)}/narrative`,
  email: (jobId: string, executionId: string) =>
    `/audit/job/${enc(jobId)}/execution/${enc(executionId)}/email`,
};

export const authPaths = {
  login: () => '/auth/login',
  loginMfa: () => '/auth/login/mfa',
  register: () => '/auth/register',
  logout: () => '/auth/logout',
  me: () => '/auth/me',
  csrf: () => '/auth/csrf',
  session: () => '/auth/session',
  refresh: () => '/auth/refresh',
  exchange: () => '/auth/exchange',
  deletionRequest: () => '/auth/account/deletion-request',
  deletionCancel: () => '/auth/account/deletion-cancel',
};

export const userPaths = {
  repos: () => '/user/repos',
};

export const githubPaths = {
  installations: () => '/github/installations',
  installation: (installationId: number) => `/github/installations/${enc(String(installationId))}`,
  installationRepositories: (installationId: number) =>
    `/github/installations/${enc(String(installationId))}/repositories`,
  verifyInstallation: (installationId: number) =>
    `/github/installations/${enc(String(installationId))}/verify`,
  authorizedRepositories: () => '/github/repositories',
  install: () => '/github/app/install',
};

export const dashboardPaths = {
  summary: () => '/dashboard/summary',
  jobsLite: () => '/dashboard/jobs-lite',
};

export const healthPaths = {
  simple: () => '/health',
  ready: () => '/health/ready',
  deep: () => '/health/deep',
};

export const ssePaths = {
  job: (jobId: string) => `/sse/job/${enc(jobId)}`,
};
