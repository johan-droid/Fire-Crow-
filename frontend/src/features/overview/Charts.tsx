/**
 * Dashboard charts using Recharts styled strictly with design tokens.
 * All data comes from real API responses - no mock values.
 */
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
} from 'recharts';
import type { JobResponse, FindingResponse } from '../../api/types';

// Semantic tokens from styles/tokens.css
const TOKENS = {
  critical: 'var(--sev-critical)',
  high: 'var(--sev-high)',
  medium: 'var(--sev-medium)',
  low: 'var(--sev-low)',
  info: 'var(--sev-info)',
  reachable: 'var(--status-reachable)',
  unreachable: 'var(--status-unreachable)',
  accent: 'var(--dash-accent)',
  axisText: 'var(--dash-text-3)',
};

// Custom dark-mode tooltip styled by .fc-chart-tooltip in dashboard.css
function ChartTooltip({ active, payload, label }: { active?: boolean; payload?: Array<{ value: number; name: string; color: string }>; label?: string }) {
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

interface SeverityBreakdownProps {
  findings: FindingResponse[];
}

/**
 * Stacked bar chart showing severity distribution with reachability breakdown.
 * Computed from real findings data.
 */
export function SeverityBreakdown({ findings }: SeverityBreakdownProps) {
  if (findings.length === 0) {
    return (
      <div className="fc-chart-empty">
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
      total: buckets[sev].reachable + buckets[sev].unreachable,
    }));

  if (data.length === 0) {
    return (
      <div className="fc-chart-empty">
        <p>No severity data available</p>
      </div>
    );
  }

  return (
    <div style={{ width: '100%', height: 200 }}>
      <ResponsiveContainer>
        <BarChart data={data} layout="vertical" margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
          <XAxis type="number" tick={{ fill: TOKENS.axisText, fontSize: 11 }} axisLine={false} tickLine={false} allowDecimals={false} />
          <YAxis
            type="category"
            dataKey="severity"
            tick={{ fill: TOKENS.axisText, fontSize: 11, width: 60 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip content={<ChartTooltip />} cursor={{ fill: 'var(--dash-elev)' }} />
          <Bar dataKey="reachable" stackId="a" fill={TOKENS.reachable} radius={[0, 2, 2, 0]} name="Reachable" />
          <Bar dataKey="unreachable" stackId="a" fill={TOKENS.unreachable} radius={[0, 2, 2, 0]} name="Unreachable" />
        </BarChart>
      </ResponsiveContainer>
      <div className="fc-chart-legend">
        <span><i style={{ background: TOKENS.reachable }} />Reachable</span>
        <span><i style={{ background: TOKENS.unreachable }} />Unreachable</span>
      </div>
    </div>
  );
}

interface AuditTrendProps {
  jobs: JobResponse[];
}

/**
 * Area chart showing audit risk score trend over time.
 * Plotted from real historical audit timestamps and scores (0–10 scale).
 */
export function AuditTrend({ jobs }: AuditTrendProps) {
  const completed = jobs.filter((j) => j.status === 'completed' && j.security_score != null);

  if (completed.length < 2) {
    return (
      <div className="fc-chart-empty">
        <p>Insufficient data for trend</p>
        <p className="fc-muted-sm">Complete at least 2 audits to see score history</p>
      </div>
    );
  }

  const sorted = [...completed]
    .sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime())
    .slice(-20);

  const data = sorted.map((j) => ({
    date: new Date(j.created_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
    score: j.security_score,
    repo: j.repo_url,
  }));

  return (
    <div style={{ width: '100%', height: 180 }}>
      <ResponsiveContainer>
        <AreaChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
          <defs>
            <linearGradient id="scoreGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={TOKENS.accent} stopOpacity={0.4} />
              <stop offset="95%" stopColor={TOKENS.accent} stopOpacity={0} />
            </linearGradient>
          </defs>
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
          <Tooltip content={<ChartTooltip />} />
          <Area
            type="monotone"
            dataKey="score"
            stroke={TOKENS.accent}
            strokeWidth={2}
            fill="url(#scoreGradient)"
            name="Score"
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

interface SeverityDonutProps {
  findings: FindingResponse[];
}

/**
 * Donut chart showing severity distribution as proportions.
 */
export function SeverityDonut({ findings }: SeverityDonutProps) {
  if (findings.length === 0) {
    return (
      <div className="fc-chart-empty">
        <p>No findings</p>
      </div>
    );
  }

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
      color: TOKENS[sev],
    }));

  if (data.length === 0) {
    return (
      <div className="fc-chart-empty">
        <p>No findings</p>
      </div>
    );
  }

  return (
    <div style={{ width: '100%', height: 160 }}>
      <ResponsiveContainer>
        <PieChart>
          <Pie
            data={data}
            cx="50%"
            cy="50%"
            innerRadius={40}
            outerRadius={60}
            paddingAngle={2}
            dataKey="value"
          >
            {data.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.color} />
            ))}
          </Pie>
          <Tooltip content={<ChartTooltip />} />
        </PieChart>
      </ResponsiveContainer>
      <div className="fc-chart-legend">
        {data.map((d) => (
          <span key={d.name}>
            <i style={{ background: d.color }} />
            {d.name}
            <strong>{d.value}</strong>
          </span>
        ))}
      </div>
    </div>
  );
}
