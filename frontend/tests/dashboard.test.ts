import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import type { JobResponse } from '../src/api/types.js';

import { readAppCorpus } from './source-corpus.js';

const cwd = process.cwd();
const app = readAppCorpus();
const dashboardCss = readFileSync(join(cwd, 'src', 'dashboard.css'), 'utf8');
const consoleThemeCss = readFileSync(join(cwd, 'src', 'console-theme.css'), 'utf8');
const tokensCss = readFileSync(join(cwd, 'src', 'styles', 'tokens.css'), 'utf8');
const landingCss = readFileSync(join(cwd, 'src', 'landing', 'site', 'landing-site.css'), 'utf8');
const metricCardSrc = readFileSync(join(cwd, 'src', 'dashboard', 'MetricCard.tsx'), 'utf8');
const auditTableSrc = readFileSync(join(cwd, 'src', 'dashboard', 'AuditTable.tsx'), 'utf8');
const rangeFilterSrc = readFileSync(join(cwd, 'src', 'dashboard', 'RangeFilter.tsx'), 'utf8');
const paginationSrc = readFileSync(join(cwd, 'src', 'dashboard', 'Pagination.tsx'), 'utf8');
const consoleSrc = readFileSync(join(cwd, 'src', 'dashboard', 'console.ts'), 'utf8');
const chartsSrc = readFileSync(join(cwd, 'src', 'features', 'overview', 'Charts.tsx'), 'utf8');
const findingsInspectorSrc = readFileSync(
  join(cwd, 'src', 'features', 'findings', 'FindingsInspector.tsx'),
  'utf8',
);
const consoleShellSrc = readFileSync(
  join(cwd, 'src', 'features', 'layout', 'ConsoleShell.tsx'),
  'utf8',
);
const explorerSrc = readFileSync(join(cwd, 'src', 'api', 'explorer.ts'), 'utf8');
const scannerPresentationSrc = readFileSync(
  join(cwd, 'src', 'features', 'audits', 'scannerPresentation.ts'),
  'utf8',
);

function walkSource(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walkSource(full));
    else if (full.endsWith('.ts') || full.endsWith('.tsx')) out.push(full);
  }
  return out;
}

const dashboardCorpus = [
  join(cwd, 'src', 'App.tsx'),
  ...walkSource(join(cwd, 'src', 'dashboard')),
  ...walkSource(join(cwd, 'src', 'features')),
  ...walkSource(join(cwd, 'src', 'hooks')),
]
  .map((f) => readFileSync(f, 'utf8'))
  .join('\n');

const job = (over: Partial<JobResponse> & { id: string; status: string }): JobResponse => ({
  user_id: 'u-1',
  repo_url: 'https://github.com/org/repo',
  repo_branch: 'main',
  created_at: '2026-10-01T10:00:00Z',
  finished_at: null,
  cancel_requested: false,
  cancel_requested_at: null,
  report_pdf_url: null,
  error_message: null,
  security_score: null,
  email_delivered: false,
  github_issues_raised: false,
  github_pr_created: false,
  ...over,
} as JobResponse);

describe('Workspace information architecture', () => {
  it('navigates the five product windows: Overview, Repositories, Audits, Findings, Settings', () => {
    for (const id of ['overview', 'repositories', 'audits', 'findings', 'settings']) {
      assert.ok(app.includes(`id: '${id}'`), `nav item '${id}' missing`);
      assert.ok(app.includes(`activeWindow === '${id}'`), `window '${id}' never rendered`);
    }
  });

  it('exposes no admin or infrastructure windows in console navigation', () => {
    for (const id of ['jobs', 'diagnostics', 'sso', 'pam', 'iam', 'domains', 'mfa', 'activity']) {
      assert.ok(!app.includes(`id: '${id}'`), `admin nav item '${id}' must not exist`);
    }
  });

  it('maps legacy admin routes to the closest workspace window', () => {
    assert.ok(app.includes('LEGACY_WINDOWS'), 'legacy route map missing');
    assert.ok(app.includes("jobs: 'audits'"), 'legacy /console/jobs must resolve to audits');
    for (const seg of ['diagnostics', 'sso', 'pam', 'iam', 'domains', 'mfa', 'activity']) {
      assert.ok(app.includes(`${seg}: 'settings'`), `legacy /console/${seg} must resolve to settings`);
    }
  });
});

describe('No infrastructure clutter in console content', () => {
  it('shows no deployment or backend-internals content', () => {
    for (const s of ['Docker Sandbox', 'circuit_breaker', 'object_storage', 'onrender.com']) {
      assert.ok(!app.includes(s), `infrastructure string '${s}' must not appear in console content`);
    }
  });

  it('shows no admin surfaces (SSO/PAM/IAM/domains/billing) in the console', () => {
    for (const s of [
      'SSO Providers',
      'PAM Elevation',
      'IAM Policies',
      'Domain Verification',
      'Service Status',
      'Service Telemetry',
      'Dodo Payments Checkout',
    ]) {
      assert.ok(!app.includes(s), `admin surface '${s}' must not appear in the console`);
    }
  });

  it('imports no admin, telemetry, or decorative widgets into the workspace', () => {
    for (const s of [
      'SecurityTrendChart',
      'ActionSidebar',
      'HealthWidget',
      'AuroraBackdrop',
    ]) {
      assert.ok(!app.includes(s), `console must not import '${s}'`);
    }
  });
});

describe('Fire Crow charcoal and green identity', () => {
  it('defines the shared semantic tokens once in tokens.css', () => {
    assert.ok(tokensCss.includes('--dash-bg: #0b0e0c'), 'canvas token missing');
    assert.ok(tokensCss.includes('--dash-surface: #111613'), 'surface token missing');
    assert.ok(tokensCss.includes('--dash-text: #edf2ee'), 'primary text token missing');
    assert.ok(tokensCss.includes('--dash-text-2: #a3afa5'), 'secondary text token missing');
    assert.ok(tokensCss.includes('--dash-accent: #52d18a'), 'green brand accent missing');
    assert.ok(!tokensCss.includes('--dash-accent: #38bdf8'), 'old cyan accent must be removed');
  });

  it('scopes landing tokens to .lp so they never re-theme the console or login', () => {
    assert.ok(!/^:root\s*\{/m.test(landingCss), 'the landing stylesheet must not define a global :root token block');
    assert.ok(/^\.lp\s*\{/m.test(landingCss), 'landing tokens must be scoped to the .lp root class');
    assert.ok(landingCss.includes('--lp-bg:'), 'landing surface token missing');
  });

  it('styles the workspace surfaces: attention, repos, settings, guidance', () => {
    for (const cls of [
      '.fc-attention-list',
      '.fc-how-list',
      '.fc-calm-note',
      '.fc-repo-list',
      '.fc-settings-grid',
      '.fc-side-stack',
    ]) {
      assert.ok(dashboardCss.includes(cls), `workspace style '${cls}' missing`);
    }
  });

  it('brands the workspace as Next Lab · Fire Crow', () => {
    assert.ok(app.includes('Next Lab · Fire Crow'), 'parent-brand/product eyebrow missing');
  });

  it('supports reduced motion and small screens', () => {
    assert.ok(dashboardCss.includes('@media (prefers-reduced-motion: reduce)'), 'reduced-motion support missing');
    assert.ok(dashboardCss.includes('@media (max-width: 720px)'), 'small-screen support missing');
  });
});

describe('Decision-first overview: audit state and findings history', () => {
  it('leads with current work and recent scans, with a concise persisted findings history', () => {
    assert.ok(app.includes('Needs attention'), 'needs-attention panel missing');
    assert.ok(app.includes('Active scans'), 'active scan list missing');
    assert.ok(app.includes('Finding history'), 'persisted findings summary missing');
    assert.ok(app.includes('AuditTable'), 'recent-audits table missing from overview');
    assert.ok(!app.includes('avg score (0–10)'), 'undocumented score summary must not be shown');
    assert.ok(!app.includes('Scanner execution overview'), 'scanner lifecycle belongs to the audit inspector');
  });

  it('counts failed, cancelled, partial, and engine-missing runs as needing attention', () => {
    assert.ok(
      app.includes("['failed', 'cancelled', 'partial', 'engine_unavailable']"),
      'attention filter must include partial and engine-missing states',
    );
    const sample = [
      job({ id: 'a', status: 'completed' }),
      job({ id: 'b', status: 'running' }),
      job({ id: 'c', status: 'queued' }),
      job({ id: 'd', status: 'failed' }),
      job({ id: 'e', status: 'partial' }),
      job({ id: 'f', status: 'engine_unavailable' }),
      job({ id: 'g', status: 'cancelled' }),
    ];
    const attention = sample.filter((j) =>
      ['failed', 'cancelled', 'partial', 'engine_unavailable'].includes(j.status),
    );
    assert.equal(attention.length, 4, 'running/queued must not count as needing attention');
  });

  it('MetricCard stays free of synthetic sparklines and fake percentage trends', () => {
    assert.ok(!metricCardSrc.includes('metric-sparkline'), 'MetricCard must not contain decorative sparklines');
    assert.ok(!metricCardSrc.includes('fc-metric-trend-badge'), 'MetricCard must not contain fake percentage badges');
    assert.ok(!metricCardSrc.includes('+14.2%'), 'MetricCard must not contain hardcoded trend percentages');
    assert.ok(metricCardSrc.includes('fc-metric-card'), 'MetricCard renders root .fc-metric-card');
    assert.ok(metricCardSrc.includes('fc-metric-value'), 'MetricCard renders .fc-metric-value');
    assert.ok(metricCardSrc.includes('fc-metric-label'), 'MetricCard renders .fc-metric-label');
  });
});

describe('Honest partial and incomplete states', () => {
  it('labels incomplete runs as incomplete — never as clean', () => {
    assert.ok(scannerPresentationSrc.includes('Partial scan · incomplete scanner coverage'), 'partial-coverage honesty copy missing');
    assert.ok(scannerPresentationSrc.includes('engine_unavailable'), 'engine-missing state must remain explicit');
    assert.ok(scannerPresentationSrc.includes('No scan engine was available for this execution'), 'engine-missing explanation missing');
    assert.ok(scannerPresentationSrc.includes('not presented as clean'), 'incomplete coverage must never be called clean');
  });

  it('keeps every retry as a separate attempt instead of merging history', () => {
    assert.ok(app.includes('Retry as new attempt'), 'retry-as-new-attempt action missing');
    assert.ok(app.includes('attempt_number'), 'execution attempt tracking missing');
  });

  it('presents AI narrative as optional annotation, never as evidence', () => {
    assert.ok(app.includes('AI explanation (optional)'), 'AI-optional framing missing');
    assert.ok(
      app.includes('severity always comes from scanner evidence'),
      'scanner-evidence supremacy note missing',
    );
  });
});

describe('Repositories, findings, and settings views', () => {
  it('groups audit history by repository with branch/commit identity and actions', () => {
    assert.ok(app.includes('Audit history'), 'per-repository audit history missing');
    assert.ok(app.includes('Inspect latest'), 'inspect-latest action missing');
    assert.ok(app.includes('Audit again'), 'audit-again action missing');
    assert.ok(app.includes('Connected repositories'), 'connected-repositories section missing');
    assert.ok(app.includes('GitHub is not connected'), 'not-connected honesty note missing');
  });

  it('investigates findings per audit run with incomplete-state honesty', () => {
    assert.ok(app.includes('Investigate an audit'), 'findings investigator missing');
    assert.ok(app.includes('Investigate'), 'investigate action missing');
    assert.ok(
      app.includes('never estimated here'),
      'no-fabricated-counts note missing',
    );
  });

  it('limits settings to account, MFA, and product truth', () => {
    assert.ok(app.includes('Two-factor authentication'), 'MFA setting missing');
    assert.ok(app.includes('About this workspace'), 'product-truth note missing');
    assert.ok(app.includes('Sign out'), 'sign-out action missing');
  });
});

describe('Empty, loading, and error states', () => {
  it('explains the next action for every empty workspace surface', () => {
    assert.ok(app.includes('No audited repositories'), 'repositories empty state missing');
    assert.ok(app.includes('No audits to investigate'), 'findings empty state missing');
    assert.ok(app.includes('No audits yet'), 'audits empty state missing');
    assert.ok(app.includes('Start an audit'), 'empty-state next action missing');
  });

  it('keeps skeleton loading and retryable error paths', () => {
    assert.ok(app.includes('state-skeleton'), 'loading skeletons missing');
    assert.ok(app.includes('onRetry={() => void fetchDashboardData(true)}'), 'error retry path missing');
  });
});

describe('Audit table capabilities (unchanged contract)', () => {
  it('supports table and list view switching', () => {
    assert.ok(auditTableSrc.includes("viewMode === 'table'"), 'View mode toggle support missing');
    assert.ok(auditTableSrc.includes('fc-table'), 'Table view missing');
    assert.ok(auditTableSrc.includes('fc-card-list'), 'List view missing');
  });

  it('supports status filtering and search', () => {
    assert.ok(auditTableSrc.includes('fc-filter-tab'), 'Filter tabs missing');
    assert.ok(auditTableSrc.includes('fc-search-input'), 'Search input missing');
  });

  it('renders a clean empty state with no fake template galleries', () => {
    assert.ok(auditTableSrc.includes('fc-empty-state'), 'Empty state missing');
    assert.ok(auditTableSrc.includes('No repository audits recorded'), 'Truthful empty message missing');
    assert.ok(!auditTableSrc.includes('Full OWASP Top 10 Audit'), 'Must not invent fake template cards');
    assert.ok(!auditTableSrc.includes('SOC 2 Compliance Scan'), 'Must not invent fake template cards');
  });
});

describe('Zero mock data across dashboard surfaces', () => {
  it('never generates synthetic values or embeds fake/sample datasets', () => {
    assert.ok(!dashboardCorpus.includes('Math.random'), 'dashboard must not fabricate random data');
    for (const token of [
      'mockData',
      'fakeData',
      'dummyData',
      'sampleData',
      'mockJobs',
      'sampleJobs',
      'fakeJobs',
      'mockFindings',
      'sampleFindings',
      'fakeFindings',
    ]) {
      assert.ok(!dashboardCorpus.includes(token), `synthetic dataset identifier '${token}' must not exist`);
    }
  });

  it('drives every chart from API-backed props and animates only when motion is allowed', () => {
    assert.ok(chartsSrc.includes('useReducedMotion'), 'charts must honor reduced motion in JS animation');
    assert.ok(chartsSrc.includes('isAnimationActive={!reducedMotion}'), 'chart animation must be gated');
    for (const prop of ['jobs', 'findings', 'points', 'rows']) {
      assert.ok(chartsSrc.includes(prop), `chart input prop '${prop}' missing`);
    }
  });

  it('filters and paginates real audit and finding rows', () => {
    for (const needle of ['minScore', 'minCvss']) {
      assert.ok(consoleSrc.includes(needle) || explorerSrc.includes(needle), `real filter '${needle}' missing`);
    }
    assert.ok(consoleSrc.includes('minScore'), 'audit score filter must live in pure console state');
    assert.ok(explorerSrc.includes('minCvss'), 'finding CVSS filter must live in pure explorer state');

    assert.ok(auditTableSrc.includes('<RangeFilter'), 'audit score slider missing');
    assert.ok(auditTableSrc.includes('audit-min-score'), 'audit slider id missing');
    assert.ok(auditTableSrc.includes('<Pagination'), 'audit page controls missing');
    assert.ok(auditTableSrc.includes('paginate('), 'audits must slice real rows per page');
    assert.ok(auditTableSrc.includes('Audit pagination'), 'audit pagination label missing');

    assert.ok(findingsInspectorSrc.includes('<RangeFilter'), 'finding CVSS slider missing');
    assert.ok(findingsInspectorSrc.includes('findings-min-cvss'), 'finding slider id missing');
    assert.ok(findingsInspectorSrc.includes('<Pagination'), 'findings page controls missing');
    assert.ok(findingsInspectorSrc.includes('paginate('), 'findings must slice real rows per page');
    assert.ok(findingsInspectorSrc.includes('Findings pagination'), 'findings pagination label missing');
  });

  it('uses native accessible slider and pagination primitives', () => {
    assert.ok(rangeFilterSrc.includes('type="range"'), 'slider must be a native range input');
    assert.ok(rangeFilterSrc.includes('<label'), 'slider needs a visible label');
    assert.ok(rangeFilterSrc.includes('htmlFor={id}'), 'slider label must be programmatically associated');
    assert.ok(rangeFilterSrc.includes('aria-valuetext={valueText}'), 'slider needs formatted value text');
    assert.ok(rangeFilterSrc.includes('--control-value'), 'slider must sync its fill value');
    assert.ok(paginationSrc.includes('aria-live="polite"'), 'page range summary must be announced');
    assert.ok(paginationSrc.includes("aria-current={item === safePage ? 'page' : undefined}"), 'active page must be exposed');
    assert.ok(paginationSrc.includes('aria-label={ariaLabel}'), 'pagination nav needs a label');
  });
});

describe('Fluid motion, curved surfaces, and page controls styling', () => {
  it('curves the design tokens and adds fluid easing', () => {
    assert.ok(tokensCss.includes('--dash-radius: 12px'), 'dashboard surfaces must be curved');
    assert.ok(tokensCss.includes('--dash-radius-panel:'), 'panel radius token missing');
    assert.ok(tokensCss.includes('--ease-fluid:'), 'fluid easing token missing');
    assert.ok(tokensCss.includes('--duration-fluid:'), 'fluid duration token missing');
  });

  it('styles the native slider, focus ring, and page controls', () => {
    assert.ok(consoleThemeCss.includes('.fc-range-input'), 'range input styling missing');
    assert.ok(consoleThemeCss.includes('::-webkit-slider-thumb'), 'WebKit slider thumb missing');
    assert.ok(consoleThemeCss.includes('::-moz-range-thumb'), 'Firefox slider thumb missing');
    assert.ok(consoleThemeCss.includes('::-moz-range-progress'), 'Firefox slider fill missing');
    assert.ok(consoleThemeCss.includes('--control-value'), 'WebKit active-track sync missing');
    assert.ok(consoleThemeCss.includes('.fc-range-input:focus-visible'), 'slider focus ring missing');
    assert.ok(consoleThemeCss.includes('.fc-pagination'), 'pagination shell styling missing');
    assert.ok(consoleThemeCss.includes('.fc-page-btn'), 'page button styling missing');
    assert.ok(consoleThemeCss.includes("aria-current='page'"), 'active page styling missing');
  });

  it('animates window changes and slider thumbs only when motion is allowed', () => {
    assert.ok(consoleShellSrc.includes('className="console-window"'), 'window transition wrapper missing');
    assert.ok(consoleShellSrc.includes('key={activeWindow}'), 'window wrapper must re-key per window');
    assert.ok(
      consoleThemeCss.includes('@media (prefers-reduced-motion: no-preference)'),
      'motion must be opt-in under no-preference',
    );
    assert.ok(
      consoleThemeCss.includes('@media (prefers-reduced-motion: reduce)'),
      'reduced-motion overrides missing',
    );
    assert.ok(
      !consoleThemeCss.includes('animation-duration: 0.01ms'),
      'reduced motion must not be a global 0.01ms duration override',
    );
  });
});
