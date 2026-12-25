/**
 * Dashboard charts using Recharts styled with design tokens.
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

// Design token colors for charts
const CHART_COLORS = {
  critical: '#EF4444',
  high: '#FF7849',
  medium: '#F59E0B',
  low: '#38BDF8',
  info: '#A1A1AA',
  reachable: '#EF4444',
  unreachable: '#64748b',
  accent: '#ea580c',
  gridLine: 'rgba(255, 255, 255, 0.06)',
  axisText: '#64748b',
  tooltipBg: '#18202c',
  tooltipBorder: '#1e2632',
  tooltipText: '#f1f5f9',
};

// Custom dark-mode tooltip
function ChartTooltip({ active, payload, label }: { active?: boolean; payload?: Array<{ value: number; name: string; color: string }>; label?: string }) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div
      style={{
        background: CHART_COLORS.tooltipBg,
        border: `1px solid ${CHART_COLORS.tooltipBorder}`,
        borderRadius: 8,
        padding: '8px 12px',
        fontSize: 13,
        color: CHART_COLORS.tooltipText,
        boxShadow: '0 4px 12px rgba(0, 0, 0, 0.5)',
      }}
    >
      {label && <div style={{ fontWeight: 600, marginBottom: 4, fontSize: 12, opacity: 0.7 }}>{label}</div>}
      {payload.map((p, i) => (
        <div key={i} style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <span style={{ width: 8, height: 8, borderRadius: 2, background: p.color }} />
          <span style={{ opacity: 0.7 }}>{p.name}:</span>
          <span style={{ fontWeight: 600, fontVariantNumeric: 'tabular-nums' }}>{p.value}</span>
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

  // Aggregate findings by severity and reachability
  const buckets = findings.reduce<Record<string, { reachable: number; unreachable: number }>>((acc, f) => {
    const sev = f.severity.toLowerCase();
    if (!acc[sev]) acc[sev] = { reachable: 0, unreachable: 0 };
    if (f.reachability === 'reachable') {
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
          <XAxis type="number" tick={{ fill: CHART_COLORS.axisText, fontSize: 11 }} axisLine={false} tickLine={false} />
          <YAxis
            type="category"
            dataKey="severity"
            tick={{ fill: CHART_COLORS.axisText, fontSize: 11, width: 60 }}
            axisLine={false}
            tickLine={false}
          />
          <Tooltip content={<ChartTooltip />} cursor={{ fill: 'rgba(255, 255, 255, 0.04)' }} />
          <Bar dataKey="reachable" stackId="a" fill={CHART_COLORS.reachable} radius={[0, 2, 2, 0]} name="Reachable" />
          <Bar dataKey="unreachable" stackId="a" fill={CHART_COLORS.unreachable} radius={[0, 2, 2, 0]} name="Unreachable" />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

interface AuditTrendProps {
  jobs: JobResponse[];
}

/**
 * Area chart showing audit risk score trend over time.
 * Plotted from real historical audit timestamps and scores.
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

  // Sort by creation date and take last 20
  const sorted = [...completed].sort((a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime()).slice(-20);

  const data = sorted.map((j, idx) => ({
    name: `#${idx + 1}`,
    score: j.security_score,
    date: new Date(j.created_at).toLocaleDateString(undefined, { month: 'short', day: 'numeric' }),
  }));

  return (
    <div style={{ width: '100%', height: 180 }}>
      <ResponsiveContainer>
        <AreaChart data={data} margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
          <defs>
            <linearGradient id="scoreGradient" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={CHART_COLORS.accent} stopOpacity={0.4} />
              <stop offset="95%" stopColor={CHART_COLORS.accent} stopOpacity={0} />
            </linearGradient>
          </defs>
          <XAxis
            dataKey="name"
            tick={{ fill: CHART_COLORS.axisText, fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            interval="preserveStartEnd"
          />
          <YAxis
            domain={[0, 100]}
            tick={{ fill: CHART_COLORS.axisText, fontSize: 10 }}
            axisLine={false}
            tickLine={false}
            width={32}
          />
          <Tooltip content={<ChartTooltip />} />
          <Area
            type="monotone"
            dataKey="score"
            stroke={CHART_COLORS.accent}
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
    const sev = f.severity.toLowerCase();
    acc[sev] = (acc[sev] || 0) + 1;
    return acc;
  }, {});

  const order = ['critical', 'high', 'medium', 'low', 'info'] as const;
  const data = order
    .filter((sev) => counts[sev])
    .map((sev) => ({
      name: sev.charAt(0).toUpperCase() + sev.slice(1),
      value: counts[sev],
      color: CHART_COLORS[sev as keyof typeof CHART_COLORS] || CHART_COLORS.info,
    }));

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
      <div style={{ display: 'flex', justifyContent: 'center', gap: 12, flexWrap: 'wrap', marginTop: 8 }}>
        {data.map((d) => (
          <div key={d.name} style={{ display: 'flex', alignItems: 'center', gap: 4, fontSize: 11 }}>
            <span style={{ width: 8, height: 8, borderRadius: 2, background: d.color }} />
            <span style={{ color: 'var(--dash-text-2)' }}>{d.name}</span>
            <span style={{ fontWeight: 600, fontVariantNumeric: 'tabular-nums' }}>{d.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
