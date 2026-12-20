import { History, Search } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Empty, ErrorBox, PageHeader, SevCountPills, Spinner } from "../components/ui";
import type { ScanSummary } from "../lib/api";
import { usePermissions } from "../lib/auth";
import { relTime, riskColor, useApi } from "../lib/hooks";

const STATUS: Record<string, string> = { done: "text-accent", running: "text-accent-2 animate-pulse", queued: "text-ink-400", failed: "text-sev-critical" };

export default function Scans() {
  const { data, error, loading } = useApi<ScanSummary[]>("/scans?limit=500", 5000);
  const [q, setQ] = useState("");
  const navigate = useNavigate();
  const { canWrite } = usePermissions();
  const rows = (data ?? []).filter((s) => !q || s.target.includes(q) || s.id.includes(q));
  return (
    <>
      <PageHeader title="Scans" subtitle="Every scan this instance has run." actions={canWrite && <Link to="/scan/new" className="btn-primary">New scan</Link>} />
      {error && <ErrorBox>{error}</ErrorBox>}
      <div className="card">
        <div className="border-b border-ink-700/70 p-4">
          <div className="relative max-w-sm">
            <Search className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-400" />
            <input className="input pl-9" placeholder="Filter by host or scan id" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
        </div>
        {loading && !data ? <div className="flex justify-center py-16"><Spinner /></div> : rows.length ? (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead><tr><th>Target</th><th>Status</th><th>Risk</th><th>Findings</th><th>Services</th><th>Profile</th><th>By</th><th>When</th></tr></thead>
              <tbody>
                {rows.map((s) => (
                  <tr key={s.id} className="row-link" onClick={() => navigate(`/scans/${s.id}`)}>
                    <td><div className="font-mono">{s.target}</div><div className="font-mono text-[11px] text-ink-600">{s.id}</div></td>
                    <td className={`text-xs font-semibold uppercase ${STATUS[s.status]}`}>{s.status}</td>
                    <td className="font-mono text-lg font-bold" style={{ color: s.status === "done" ? riskColor(s.risk_score) : undefined }}>{s.status === "done" ? s.risk_score : "–"}</td>
                    <td><SevCountPills counts={s.findings} compact /></td>
                    <td className="font-mono text-ink-300">{s.services}</td>
                    <td className="max-w-[220px] truncate text-xs text-ink-400">{s.roles.join(", ") || "–"}</td>
                    <td className="max-w-[160px] truncate text-xs text-ink-400">{s.created_by ?? "–"}</td>
                    <td className="text-xs whitespace-nowrap text-ink-400">{relTime(s.started_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : <Empty icon={<History className="size-10" />} title="No scans yet" />}
      </div>
    </>
  );
}
