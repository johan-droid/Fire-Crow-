/**
 * Dashboard charts using Recharts styled strictly with Obsidian Blue design tokens.
 * Every datapoint comes from real API responses — zero mock or hardcoded values.
 */
import {
  AreaChart,
  Area,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
} from 'recharts';
import type { JobResponse, FindingResponse, ScannerProgress } from '../../api/types';
import { useReducedMotion } from '../../hooks/useReducedMotion';
import { scannerLabel } from '../audits/scannerPresentation';

const TOKENS = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
  info: 'var(--sev-info)',
  reachable: 'var(--status-reachable)',
  unreachable: 'var(--status-unreachable)',
  accent: 'var(--dash-accent)',
  completed: 'var(--dash-health)',
  failed: 'var(--dash-crit)',
  unavailable: 'var(--dash-warn)',
  skipped: '#475569',
  grid: 'rgba(148, 163, 184, 0.08)',
  axisText: 'var(--dash-text-3)',
};

function ChartTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: Array<{ value: number; name: string; color: string }>;
  label?: string;
}) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="fc-chart-tooltip">
      {label && <div className="fc-chart-tooltip-label">{label}</div>}
      {payload.map((p, i) => (
        <div key={i} className="fc-chart-tooltip-row">
          <span className="fc-chart-tooltip-dot" style={{ background: p.color }} />
          <span className="fc-chart-tooltip-name">{p.name}:</span>
          <span className="fc-chart-tooltip-value">{p.value}</span>
        </div>
      ))}
    </div>
  );
}

export interface FindingsTimePoint {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
}

/**
 * Line chart of Critical, High, Medium, and Low findings across completed audits.
 * Built strictly from persisted backend findings — shows an empty state when
 * fewer than 2 audits have persisted findings.
 */
export function FindingsOverTimeChart({ points }: { points: FindingsTimePoint[] }) {
  const reducedMotion = useReducedMotion();
  const motion = { isAnimationActive: !reducedMotion, animationDuration: 650, animationEasing: 'ease-out' as const };

  if (points.length < 2) {
    return (
      <div className="fc-chart-empty" role="status">
        <p>Insufficient historical data</p>
        <p className="fc-muted-sm">Complete at least 2 scans to plot findings over time</p>
      </div>
    );
  }

  return (
    <div
      style={{ width: '100%', height: 210 }}
      role="img"
      aria-label={`Findings over time across ${points.length} completed scans`}
    >
      <ResponsiveContainer width="100%" height={182}>
        <LineChart data={points} margin={{ top: 8, right: 14, left: -12, bottom: 4 }}>
          <CartesianGrid stroke={TOKENS.grid} strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="date"
            tick={{ fill: TOKENS.axisText, fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            interval="preserveStartEnd"
          />
          <YAxis
            tick={{ fill: TOKENS.axisText, fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            allowDecimals={false}
            width={34}
          />
          <Tooltip content={<ChartTooltip />} isAnimationActive={!reducedMotion} />
          <Line type="monotone" dataKey="critical" stroke={TOKENS.critical} strokeWidth={2} dot={{ r: 2.5 }} name="Critical" {...motion} />
          <Line type="monotone" dataKey="high" stroke={TOKENS.high} strokeWidth={1.75} dot={{ r: 2 }} name="High" {...motion} />
          <Line type="monotone" dataKey="medium" stroke={TOKENS.medium} strokeWidth={1.5} dot={{ r: 2 }} name="Medium" {...motion} />
          <Line type="monotone" dataKey="low" stroke={TOKENS.low} strokeWidth={1.5} dot={{ r: 2 }} name="Low" {...motion} />
        </LineChart>
      </ResponsiveContainer>
      <div className="fc-chart-legend">
        <span><i style={{ background: TOKENS.critical }} />Critical</span>
        <span><i style={{ background: TOKENS.high }} />High</span>
        <span><i style={{ background: TOKENS.medium }} />Medium</span>
        <span><i style={{ background: TOKENS.low }} />Low</span>
      </div>
    </div>
  );
}

/**
 * Stacked horizontal bar comparing real execution outcomes across the six
 * canonical Black Box scanner adapters.
 * Never treats skipped or unavailable runs as completed.
 */
export function ScannerExecutionChart({ rows }: { rows: ScannerProgress[] }) {
  const reducedMotion = useReducedMotion();
  const motion = { isAnimationActive: !reducedMotion, animationDuration: 650, animationEasing: 'ease-out' as const };

  if (rows.length === 0) {
    return (
      <div className="fc-chart-empty" role="status">
        <p>No scanner telemetry yet</p>
        <p className="fc-muted-sm">Scanner outcomes appear when the backend returns execution records</p>
      </div>
    );
  }

  const order = ['native', 'cicd', 'gitleaks', 'osv', 'semgrep', 'trivy'] as const;
  const counts: Record<string, { completed: number; failed: number; timedOut: number; cancelled: number; unavailable: number; skipped: number }> = {};
  for (const name of order) {
    counts[name] = { completed: 0, failed: 0, timedOut: 0, cancelled: 0, unavailable: 0, skipped: 0 };
  }
  for (const r of rows) {
    const key = (r.scanner_name || '').toLowerCase();
    if (!counts[key]) {
      counts[key] = { completed: 0, failed: 0, timedOut: 0, cancelled: 0, unavailable: 0, skipped: 0 };
    }
    const status = (r.status || '').toLowerCase();
    if (status === 'completed') counts[key].completed++;
    else if (status === 'failed') counts[key].failed++;
    else if (status === 'timed_out') counts[key].timedOut++;
    else if (status === 'cancelled') counts[key].cancelled++;
    else if (status === 'unavailable') counts[key].unavailable++;
    else if (status === 'skipped') counts[key].skipped++;
  }

  const data = Object.entries(counts)
    .filter(([, c]) => c.completed + c.failed + c.timedOut + c.cancelled + c.unavailable + c.skipped > 0)
    .map(([key, c]) => ({
      scanner: scannerLabel(key),
      ...c,
    }));

  if (data.length === 0) {
    return (
      <div className="fc-chart-empty" role="status">
        <p>No terminal scanner outcomes yet</p>
        <p className="fc-muted-sm">Running or queued scans are tracked in real time</p>
      </div>
    );
  }

  return (
    <div
      style={{ width: '100%', height: 210 }}
      role="img"
      aria-label="Scanner execution outcomes for the canonical scanner adapters"
    >
      <ResponsiveContainer width="100%" height={182}>
        <BarChart data={data} layout="vertical" margin={{ top: 6, right: 14, left: 4, bottom: 4 }}>
          <CartesianGrid stroke={TOKENS.grid} strokeDasharray="3 3" horizontal={false} />
          <XAxis
            type="number"
            tick={{ fill: TOKENS.axisText, fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            allowDecimals={false}
          />
          <YAxis
            type="category"
            dataKey="scanner"
            tick={{ fill: 'var(--dash-text-2)', fontSize: 11 }}
            axisLine={false}
            tickLine={false}
            width={82}
          />
          <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(148, 163, 184, 0.06)' }} isAnimationActive={!reducedMotion} />
          <Bar dataKey="completed" stackId="s" fill={TOKENS.completed} name="Completed" {...motion} />
          <Bar dataKey="failed" stackId="s" fill={TOKENS.failed} name="Failed" {...motion} />
          <Bar dataKey="timedOut" stackId="s" fill={TOKENS.medium} name="Timed out" {...motion} />
          <Bar dataKey="cancelled" stackId="s" fill={TOKENS.axisText} name="Cancelled" {...motion} />
          <Bar dataKey="unavailable" stackId="s" fill={TOKENS.unavailable} name="Unavailable" {...motion} />
          <Bar dataKey="skipped" stackId="s" fill={TOKENS.skipped} radius={[0, 4, 4, 0]} name="Skipped" {...motion} />
        </BarChart>
      </ResponsiveContainer>
      <div className="fc-chart-legend">
        <span><i style={{ background: TOKENS.completed }} />Completed</span>
        <span><i style={{ background: TOKENS.failed }} />Failed</span>
        <span><i style={{ background: TOKENS.medium }} />Timed out</span>
        <span><i style={{ background: TOKENS.axisText }} />Cancelled</span>
        <span><i style={{ background: TOKENS.unavailable }} />Unavailable</span>
        <span><i style={{ background: TOKENS.skipped }} />Skipped</span>
      </div>
    </div>
  );
}

interface SeverityBreakdownProps {
  findings: FindingResponse[];
}

export function SeverityBreakdown({ findings }: SeverityBreakdownProps) {
  const reducedMotion = useReducedMotion();
  const motion = { isAnimationActive: !reducedMotion, animationDuration: 650, animationEasing: 'ease-out' as const };

  if (findings.length === 0) {
    return (
      <div className="fc-chart-empty" role="status">
        <p>No findings to visualize</p>
        <p className="fc-muted-sm">Run an audit to see severity distribution</p>
      </div>
    );
  }

  const buckets = findings.reduce<Record<string, { reachable: number; unreachable: number }>>((acc, f) => {
    const sev = (f.severity || 'info').toLowerCase();
    if (!acc[sev]) acc[sev] = { reachable: 0, unreachable: 0 };
    if ((f.reachability || '').toLowerCase() === 'reachable') {
      acc[sev].reachable++;
    } else {
      acc[sev].unreachable++;
    }
    return acc;
  }, {});

  const order = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const data = order
    .filter((sev) => buckets[sev])
    .map((sev) => ({
      severity: sev.charAt(0).toUpperCase() + sev.slice(1),
      reachable: buckets[sev].reachable,
      unreachable: buckets[sev].unreachable,
    }));

  if (data.length === 0) {
    return (
      <div className="fc-chart-empty" role="status">
        <p>No severity data available</p>
      </div>
    );
  }

  return (
    <div style={{ width: '100%', height: 210 }} role="img" aria-label="Severity and reachability breakdown">
      <ResponsiveContainer width="100%" height={182}>
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 16, left: 0, bottom: 4 }}>
          <CartesianGrid stroke={TOKENS.grid} strokeDasharray="3 3" horizontal={false} />
          <XAxis type="number" tick={{ fill: TOKENS.axisText, fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
          <YAxis
            type="category"
            dataKey="severity"
            tick={{ fill: 'var(--dash-text-2)', fontSize: 11, width: 64 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(148, 163, 184, 0.06)' }} isAnimationActive={!reducedMotion} />
          <Bar dataKey="reachable" stackId="a" fill={TOKENS.reachable} radius={[0, 4, 4, 0]} name="Reachable" {...motion} />
          <Bar dataKey="unreachable" stackId="a" fill={TOKENS.unreachable} radius={[0, 4, 4, 0]} name="Unreachable / unknown" {...motion} />
        </BarChart>
      </ResponsiveContainer>
      <div className="fc-chart-legend">
        <span><i style={{ background: TOKENS.reachable }} />Reachable</span>
        <span><i style={{ background: TOKENS.unreachable }} />Unreachable / unknown</span>
      </div>
    </div>
  );
}

interface AuditTrendProps {
  jobs: JobResponse[];
}

export function AuditTrend({ jobs }: AuditTrendProps) {
  const reducedMotion = useReducedMotion();
  const motion = { isAnimationActive: !reducedMotion, animationDuration: 650, animationEasing: 'ease-out' as const };
  const completed = jobs.filter((j) => j.status === 'completed' && j.security_score != null);

  if (completed.length < 2) {
    return (
      <div className="fc-chart-empty" role="status">
        <p>Insufficient data for trend</p>
        <p className="fc-muted-sm">Complete at least 2 scored audits to see score history</p>
      </div>
    );
  }

  const sorted = completed
    .toSorted((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime())
    .slice(-20);

  const data = sorted.map((j) => ({
    date: new Date(j.created_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
    score: j.security_score,
  }));

  return (
    <div style={{ width: '100%', height: 210 }} role="img" aria-label={`Security score trend across ${data.length} completed audits`}>
      <ResponsiveContainer width="100%" height={200}>
        <AreaChart data={data} margin={{ top: 8, right: 14, left: -12, bottom: 4 }}>
          <defs>
            <linearGradient id="scoreGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={TOKENS.accent} stopOpacity={0.28} />
              <stop offset="95%" stopColor={TOKENS.accent} stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke={TOKENS.grid} strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="date"
            tick={{ fill: TOKENS.axisText, fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            interval="preserveStartEnd"
          />
          <YAxis
            domain={[0, 10]}
            tick={{ fill: TOKENS.axisText, fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            width={32}
          />
          <Tooltip content={<ChartTooltip />} isAnimationActive={!reducedMotion} />
          <Area
            type="monotone"
            dataKey="score"
            stroke={TOKENS.accent}
            strokeWidth={2}
            fill="url(#scoreGradient)"
            name="Score"
            {...motion}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

interface SeverityDonutProps {
  findings: FindingResponse[];
}

export function SeverityDonut({ findings }: SeverityDonutProps) {
  const reducedMotion = useReducedMotion();
  const motion = { isAnimationActive: !reducedMotion, animationDuration: 650, animationEasing: 'ease-out' as const };

  if (findings.length === 0) {
    return (
      <div className="fc-chart-empty" role="status">
        <p>No findings recorded</p>
        <p className="fc-muted-sm">Exact counts and percentages appear after a scan</p>
      </div>
    );
  }

  const total = findings.length;
  const counts = findings.reduce<Record<string, number>>((acc, f) => {
    const sev = (f.severity || 'info').toLowerCase();
    acc[sev] = (acc[sev] || 0) + 1;
    return acc;
  }, {});

  const order = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const data = order
    .filter((sev) => counts[sev])
    .map((sev) => ({
      name: sev.charAt(0).toUpperCase() + sev.slice(1),
      value: counts[sev],
      pct: Math.round((counts[sev] / total) * 100),
      color: TOKENS[sev],
    }));

  if (data.length === 0) {
    return (
      <div className="fc-chart-empty" role="status">
        <p>No severity data</p>
      </div>
    );
  }

  const summary = data.map((d) => `${d.name}: ${d.value} (${d.pct}%)`).join(', ');

  return (
    <div style={{ width: '100%', height: 210 }} role="img" aria-label={`Severity distribution — ${summary}`}>
      <ResponsiveContainer width="100%" height={152}>
        <PieChart>
          <Pie
            data={data}
            cx="50%"
            cy="50%"
            innerRadius={44}
            outerRadius={66}
            paddingAngle={2}
            dataKey="value"
            stroke="none"
            {...motion}
          >
            {data.map((entry) => (
              <Cell key={entry.name} fill={entry.color} />
            ))}
          </Pie>
          <Tooltip content={<ChartTooltip />} isAnimationActive={!reducedMotion} />
        </PieChart>
      </ResponsiveContainer>
      <div className="fc-chart-legend" style={{ justifyContent: 'center' }}>
        {data.map((d) => (
          <span key={d.name}>
            <i style={{ background: d.color }} />
            <span>{d.name}</span>
            <strong className="fc-mono" style={{ color: 'var(--dash-text)' }}>
              {d.value} ({d.pct}%)
            </strong>
          </span>
        ))}
      </div>
    </div>
  );
}
