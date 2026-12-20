import { ArrowRight, GitCompareArrows } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { FindingRow, sortFindings } from "../components/FindingList";
import { Card, Empty, ErrorBox, PageHeader, RiskGauge } from "../components/ui";
import { api, type Comparison, type ScanSummary } from "../lib/api";
import { useApi } from "../lib/hooks";

export default function Compare() {
  const [params, setParams] = useSearchParams();
  const { data: scans } = useApi<ScanSummary[]>("/scans?limit=500");
  const done = useMemo(() => (scans ?? []).filter((s) => s.status === "done"), [scans]);
  const a = params.get("a") ?? "", b = params.get("b") ?? "";
  const [cmp, setCmp] = useState<Comparison | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!a || !b) { setCmp(null); return; }
    api<Comparison>(`/compare?a=${a}&b=${b}`).then((c) => { setCmp(c); setErr(null); }).catch((e) => setErr(String(e.message ?? e)));
  }, [a, b]);

  const label = (s: ScanSummary) => `${s.target} · ${new Date(s.started_at).toLocaleString()} · risk ${s.risk_score}`;
  const set = (k: "a" | "b", v: string) => { const p = new URLSearchParams(params); p.set(k, v); setParams(p); };
  const sameHost = cmp && cmp.a.target === cmp.b.target;

  return (
    <>
      <PageHeader title="Compare scans" subtitle="See exactly what changed between two scans: drift, regressions and fixes." />
      <div className="card card-pad grid items-end gap-3 md:grid-cols-[1fr_auto_1fr]">
        <label className="block"><span className="label">Baseline (older)</span>
          <select className="input mt-2" value={a} onChange={(e) => set("a", e.target.value)}>
            <option value="">Choose a scan…</option>{done.map((s) => <option key={s.id} value={s.id}>{label(s)}</option>)}
          </select></label>
        <ArrowRight className="mx-auto mb-3 hidden size-5 text-ink-400 md:block" />
        <label className="block"><span className="label">Compare to (newer)</span>
          <select className="input mt-2" value={b} onChange={(e) => set("b", e.target.value)}>
            <option value="">Choose a scan…</option>{done.map((s) => <option key={s.id} value={s.id}>{label(s)}</option>)}
          </select></label>
      </div>
      {err && <div className="mt-4"><ErrorBox>{err}</ErrorBox></div>}
      {!cmp ? (
        <div className="card mt-4"><Empty icon={<GitCompareArrows className="size-10" />} title="Pick two scans">Tip: open a scan and use “Compare” to diff it against the previous scan of the same host.</Empty></div>
      ) : (
        <>
          {!sameHost && <div className="mt-4 rounded-md border border-sev-medium/30 bg-sev-medium/10 px-4 py-2.5 text-sm text-sev-medium">These scans are of different hosts, so the diff compares two separate attack surfaces.</div>}
          <div className="mt-4 grid gap-4 md:grid-cols-3">
            <Card className="flex flex-col items-center"><div className="label mb-2">Baseline</div><RiskGauge score={cmp.a.risk_score} size={130} /><div className="mt-2 font-mono text-xs text-ink-400">{cmp.a.target}</div></Card>
            <Card className="flex flex-col items-center justify-center">
              <div className="label">Risk change</div>
              <div className={`mt-2 font-mono text-5xl font-bold ${cmp.risk_delta > 0 ? "text-sev-high" : cmp.risk_delta < 0 ? "text-accent" : "text-ink-300"}`}>
                {cmp.risk_delta > 0 ? "+" : ""}{cmp.risk_delta}
              </div>
              <div className="mt-3 grid grid-cols-2 gap-x-6 gap-y-1 text-sm">
                <span className="text-ink-400">ports opened</span><span className="font-mono text-sev-high">{cmp.opened.length}</span>
                <span className="text-ink-400">ports closed</span><span className="font-mono text-accent">{cmp.closed.length}</span>
                <span className="text-ink-400">new findings</span><span className="font-mono text-sev-high">{cmp.new_findings.length}</span>
                <span className="text-ink-400">resolved</span><span className="font-mono text-accent">{cmp.resolved_findings.length}</span>
              </div>
            </Card>
            <Card className="flex flex-col items-center"><div className="label mb-2">Current</div><RiskGauge score={cmp.b.risk_score} size={130} /><div className="mt-2 font-mono text-xs text-ink-400">{cmp.b.target}</div></Card>
          </div>
          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            <Card title={`Surface changes`}>
              {cmp.opened.length + cmp.closed.length + cmp.changed.length === 0 ? <div className="text-sm text-ink-400">No change in exposed services.</div> : (
                <ul className="space-y-1.5 font-mono text-sm">
                  {cmp.opened.map((s) => <li key={`o${s.port}`} className="text-sev-high">+ {s.port}/{s.name} {s.product ?? ""} {s.version ?? ""}</li>)}
                  {cmp.closed.map((s) => <li key={`c${s.port}`} className="text-accent">− {s.port}/{s.name}</li>)}
                  {cmp.changed.map((c) => <li key={`x${c.port}`} className="text-sev-medium">~ {c.port}: {c.before} → {c.after}</li>)}
                </ul>
              )}
            </Card>
            <Card title={`Resolved · ${cmp.resolved_findings.length}`}>
              <div className="space-y-2">{cmp.resolved_findings.length ? sortFindings(cmp.resolved_findings).map((f) => <FindingRow key={f.id} f={f} />) : <div className="text-sm text-ink-400">Nothing resolved.</div>}</div>
            </Card>
            <Card title={`New · ${cmp.new_findings.length}`}>
              <div className="space-y-2">{cmp.new_findings.length ? sortFindings(cmp.new_findings).map((f) => <FindingRow key={f.id} f={f} />) : <div className="text-sm text-ink-400">No new issues.</div>}</div>
            </Card>
            <Card title={`Still open · ${cmp.persisting.length}`}>
              <div className="space-y-2">{cmp.persisting.length ? sortFindings(cmp.persisting).map((f) => <FindingRow key={f.id} f={f} />) : <div className="text-sm text-ink-400">Nothing carried over.</div>}</div>
            </Card>
          </div>
        </>
      )}
    </>
  );
}
