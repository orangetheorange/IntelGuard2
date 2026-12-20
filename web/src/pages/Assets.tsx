import { Server } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { Empty, ErrorBox, KevBadge, PageHeader, SevCountPills, Sparkline, Spinner } from "../components/ui";
import type { Asset } from "../lib/api";
import { usePermissions } from "../lib/auth";
import { relTime, riskColor, useApi } from "../lib/hooks";

export default function Assets() {
  const { data, error, loading } = useApi<Asset[]>("/assets", 10000);
  const navigate = useNavigate();
  const { canWrite } = usePermissions();
  return (
    <>
      <PageHeader title="Assets" subtitle="Every host IntelGuard2 has assessed, ranked by current risk." actions={canWrite && <Link to="/scan/new" className="btn-primary">Add asset</Link>} />
      {error && <ErrorBox>{error}</ErrorBox>}
      {loading && !data ? <div className="flex justify-center py-16"><Spinner /></div> : !data?.length ? (
        <div className="card"><Empty icon={<Server className="size-10" />} title="No assets yet">Assets appear after their first completed scan.</Empty></div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {data.map((a) => (
            <button key={a.host} onClick={() => navigate(`/scans/${a.id}`)}
              className="card card-pad animate-pop group text-left transition hover:-translate-y-0.5 hover:border-ink-600">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="truncate font-mono text-[15px] font-semibold">{a.host}</div>
                  <div className="mt-0.5 truncate text-xs text-ink-400">{a.roles.join(" · ") || "unclassified host"}</div>
                </div>
                <div className="text-right">
                  <div className="font-mono text-3xl leading-none font-bold" style={{ color: riskColor(a.risk_score) }}>{a.risk_score}</div>
                  <div className="mt-1 text-[10px] uppercase tracking-widest text-ink-400">risk</div>
                </div>
              </div>
              <div className="mt-4 flex items-center justify-between gap-3">
                <SevCountPills counts={a.findings} compact />
                <div className="flex items-center gap-2">{a.kev > 0 && <KevBadge />}<Sparkline values={a.history.map((h) => h.risk)} /></div>
              </div>
              <div className="mt-4 flex flex-wrap gap-1.5">
                {a.ports.slice(0, 12).map((p) => (
                  <span key={p.port} className="rounded-md border border-ink-700 bg-ink-900 px-1.5 py-0.5 font-mono text-[10.5px] text-ink-300">{p.port}<span className="text-ink-600">/{p.name}</span></span>
                ))}
                {a.ports.length > 12 && <span className="text-[11px] text-ink-400">+{a.ports.length - 12}</span>}
              </div>
              <div className="mt-4 text-[11px] text-ink-600">last scanned {relTime(a.started_at)} · {a.history.length} scan{a.history.length === 1 ? "" : "s"}</div>
            </button>
          ))}
        </div>
      )}
    </>
  );
}
