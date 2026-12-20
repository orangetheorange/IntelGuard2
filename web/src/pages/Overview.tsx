import { AlertOctagon, Gauge, Radar, Server, ShieldAlert } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Card, Empty, ErrorBox, PageHeader, SeverityBadge, Sparkline, Spinner, Stat, sevVar } from "../components/ui";
import { SEVERITIES, type Overview } from "../lib/api";
import { usePermissions } from "../lib/auth";
import { riskColor, useApi } from "../lib/hooks";

const tooltipStyle = { background: "#0f141d", border: "1px solid #1b2432", borderRadius: 10, fontSize: 12, color: "#e6e9ef" };

export default function OverviewPage() {
  const { data, error, loading } = useApi<Overview>("/overview?days=30", 10000);
  const navigate = useNavigate();
  const { canWrite } = usePermissions();
  if (loading && !data) return <div className="flex justify-center py-24"><Spinner className="size-7" /></div>;
  if (error) return <ErrorBox>{error}</ErrorBox>;
  if (!data) return null;

  if (data.assets === 0) {
    return (
      <>
        <PageHeader title="Overview" subtitle="Your exposure at a glance." />
        <div className="card card-pad">
          <Empty icon={<Radar className="size-14" />} title="No assets yet">
            Run your first scan. IntelGuard2 maps the exposed services, infers what the host is from its port mix, and picks checks to match.
            {canWrite
              ? <div className="mt-5"><Link to="/scan/new" className="btn-primary">Start a scan</Link></div>
              : <div className="mt-4 text-xs">Results will show up here once an analyst runs the first scan.</div>}
          </Empty>
        </div>
      </>
    );
  }

  const open = SEVERITIES.reduce((n, s) => n + (s === "info" ? 0 : data.severity[s]), 0);
  const pie = SEVERITIES.filter((s) => s !== "info" && data.severity[s]).map((s) => ({ name: s, value: data.severity[s] }));

  return (
    <>
      <PageHeader title="Overview" subtitle="Current exposure across every asset, based on each asset's latest scan." />
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Stat label="Assets" value={data.assets} sub={`${data.scans} scans total`} icon={<Server className="size-4" />} />
        <Stat label="Average risk" value={data.avg_risk} sub="0 = no exposure, 100 = critical" icon={<Gauge className="size-4" />} tone={riskColor(data.avg_risk)} />
        <Stat label="Open issues" value={open} sub={`${data.severity.critical} critical · ${data.severity.high} high`} icon={<ShieldAlert className="size-4" />}
          tone={data.severity.critical ? "var(--color-sev-critical)" : undefined} />
        <Stat label="Actively exploited" value={data.kev} sub="CISA KEV matches, patch first" icon={<AlertOctagon className="size-4" />}
          tone={data.kev ? "var(--color-sev-critical)" : undefined} />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Risk trend · 30 days" className="lg:col-span-2">
          {data.trend.length > 1 ? (
            <ResponsiveContainer width="100%" height={240}>
              <AreaChart data={data.trend} margin={{ left: -18, right: 6, top: 6 }}>
                <defs>
                  <linearGradient id="riskFill" x1="0" x2="0" y1="0" y2="1">
                    <stop offset="0" stopColor="#5eead4" stopOpacity=".35" />
                    <stop offset="1" stopColor="#5eead4" stopOpacity="0" />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#1b2432" vertical={false} />
                <XAxis dataKey="day" stroke="#7c8799" fontSize={11} tickLine={false} axisLine={false} />
                <YAxis domain={[0, 100]} stroke="#7c8799" fontSize={11} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Area type="monotone" dataKey="avg_risk" name="avg risk" stroke="#5eead4" strokeWidth={2} fill="url(#riskFill)" />
              </AreaChart>
            </ResponsiveContainer>
          ) : <Empty title="Not enough history yet">The trend appears after scans on more than one day. Set up monitoring to re-scan automatically.</Empty>}
        </Card>
        <Card title="Open issues by severity">
          {pie.length ? (
            <div className="relative">
              <ResponsiveContainer width="100%" height={240}>
                <PieChart>
                  <Pie data={pie} dataKey="value" nameKey="name" innerRadius={62} outerRadius={92} paddingAngle={3} stroke="none">
                    {pie.map((p) => <Cell key={p.name} fill={sevVar(p.name as never)} />)}
                  </Pie>
                  <Tooltip contentStyle={tooltipStyle} />
                </PieChart>
              </ResponsiveContainer>
              <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                <div className="font-mono text-3xl font-bold">{open}</div><div className="text-xs text-ink-400">open</div>
              </div>
            </div>
          ) : <Empty title="No open issues" />}
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card title="Riskiest assets" pad={false} action={<Link to="/assets" className="text-xs text-accent hover:underline">All assets</Link>}>
          <div className="divide-y divide-ink-700/60">
            {data.top_assets.map((a) => (
              <button key={a.host} onClick={() => navigate(`/scans/${a.id}`)} className="flex w-full items-center gap-3 px-5 py-3 text-left hover:bg-ink-800/60">
                <span className="w-10 font-mono text-lg font-bold" style={{ color: riskColor(a.risk) }}>{a.risk}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-sm">{a.host}</span>
                <Sparkline values={a.history} width={72} />
              </button>
            ))}
          </div>
        </Card>
        <Card title="Most common issues" pad={false}>
          <div className="divide-y divide-ink-700/60">
            {data.top_findings.length ? data.top_findings.map((f) => (
              <div key={f.title} className="flex items-center gap-3 px-5 py-3">
                <SeverityBadge s={f.severity} className="w-[84px] shrink-0" />
                <span className="min-w-0 flex-1 truncate text-sm">{f.title}</span>
                <span className="font-mono text-xs text-ink-400">×{f.count}</span>
              </div>
            )) : <Empty title="Nothing found" />}
          </div>
        </Card>
        <Card title="Exposed services">
          <ResponsiveContainer width="100%" height={Math.max(160, data.top_services.length * 26)}>
            <BarChart data={data.top_services} layout="vertical" margin={{ left: 10, right: 10 }}>
              <XAxis type="number" hide allowDecimals={false} />
              <YAxis type="category" dataKey="service" stroke="#9aa5b6" fontSize={11} width={110} tickLine={false} axisLine={false} />
              <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "#131a25" }} />
              <Bar dataKey="count" fill="#38bdf8" radius={[0, 6, 6, 0]} barSize={12} />
            </BarChart>
          </ResponsiveContainer>
        </Card>
      </div>
    </>
  );
}
