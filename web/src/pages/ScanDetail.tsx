import clsx from "clsx";
import { ArrowDownRight, ArrowUpRight, Check, Copy, Download, GitCompareArrows, RotateCw, Sparkles, Trash2 } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { FindingList } from "../components/FindingList";
import { SurfaceGraph } from "../components/SurfaceGraph";
import { Card, ErrorBox, KevBadge, PageHeader, RiskGauge, SevCountPills, Spinner, Tabs } from "../components/ui";
import { api, post, SEVERITIES, type Diff, type Finding, type Scan, type ScanEvent, type ScanPlan, type Service } from "../lib/api";
import { usePermissions } from "../lib/auth";
import { relTime } from "../lib/hooks";

const STAGES = [
  { id: "reachability", label: "Reachability" },
  { id: "discovery", label: "Discovery" },
  { id: "plan", label: "Planning" },
  { id: "checks", label: "Checks" },
  { id: "narrative", label: "Report" },
];

type Tab = "findings" | "report" | "services" | "plan" | "changes";

export default function ScanDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const { canWrite } = usePermissions();
  const [scan, setScan] = useState<Scan | null>(null);
  const [diff, setDiff] = useState<Diff | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [stage, setStage] = useState<string | null>(null);
  const [services, setServices] = useState<Service[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [plan, setPlan] = useState<ScanPlan | null>(null);
  const [checkState, setCheckState] = useState<Record<string, "running" | "done" | "error">>({});
  const [tab, setTab] = useState<Tab>("findings");
  const [copied, setCopied] = useState(false);
  const esRef = useRef<EventSource | null>(null);

  const load = async () => {
    try {
      const r = await api<{ scan: Scan; diff: Diff; live: boolean }>(`/scans/${id}`);
      setScan(r.scan); setDiff(r.diff);
      setServices(r.scan.services); setFindings(r.scan.findings); setPlan(r.scan.plan ?? null);
      return r;
    } catch (e) { setErr(e instanceof Error ? e.message : String(e)); return null; }
  };

  useEffect(() => {
    let cancelled = false;
    setStage(null); setCheckState({}); setTab("findings");
    load().then((r) => {
      if (cancelled || !r || !(r.live || r.scan.status === "running" || r.scan.status === "queued")) return;
      setServices([]); setFindings([]); setPlan(null);
      const es = new EventSource(`/api/scans/${id}/events`);
      esRef.current = es;
      es.onmessage = (m) => {
        const ev = JSON.parse(m.data) as ScanEvent;
        switch (ev.type) {
          case "stage": setStage(ev.stage); break;
          case "service": setServices((s) => s.some((x) => x.port === ev.service.port) ? s : [...s, ev.service]); break;
          case "plan": setPlan(ev.plan); setStage("plan"); break;
          case "check_start": setCheckState((c) => ({ ...c, [ev.check_id]: "running" })); break;
          case "check_done": setCheckState((c) => ({ ...c, [ev.check_id]: "done" })); break;
          case "check_error": setCheckState((c) => ({ ...c, [ev.check_id]: "error" })); break;
          case "finding": setFindings((f) => [...f, ev.finding]); break;
          case "done": es.close(); setStage("done"); load(); break;
        }
      };
      es.onerror = () => { es.close(); load(); };
    });
    return () => { cancelled = true; esRef.current?.close(); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id]);

  const live = scan?.status === "running" || scan?.status === "queued";
  const counts = useMemo(() => Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length])) as Record<typeof SEVERITIES[number], number>, [findings]);
  const kev = findings.filter((f) => f.kev).length;

  if (err) return <ErrorBox>{err}</ErrorBox>;
  if (!scan) return <div className="flex justify-center py-24"><Spinner className="size-7" /></div>;

  const rescan = async () => {
    const o = scan.options as Record<string, unknown>;
    const { id: nid } = await post<{ id: string }>("/scans", {
      target: scan.target.raw, ports: o.ports ?? "top", active: !!o.active, intel: o.intel !== false, ai: o.ai !== false, authorized: true,
    });
    navigate(`/scans/${nid}`);
  };
  const remove = async () => {
    if (!confirm("Delete this scan from history?")) return;
    await api(`/scans/${scan.id}`, { method: "DELETE" });
    navigate("/scans");
  };
  const stageIdx = stage === "done" || !live ? STAGES.length : STAGES.findIndex((s) => s.id === stage);

  return (
    <>
      <PageHeader
        title={<span className="font-mono">{scan.target.host}</span>}
        subtitle={<>
          {scan.target.kind.toUpperCase()} · scan <span className="font-mono">{scan.id}</span> · started {relTime(scan.started_at)}
          {scan.created_by && <> by <span className="text-ink-300">{scan.created_by}</span></>}
          {scan.finished_at && !live && <> · took {Math.max(1, Math.round((new Date(scan.finished_at).getTime() - new Date(scan.started_at).getTime()) / 1000))}s</>}
        </>}
        actions={<>
          {diff?.previous_scan && <Link to={`/compare?a=${diff.previous_scan}&b=${scan.id}`} className="btn-ghost"><GitCompareArrows className="size-4" /> Compare</Link>}
          {canWrite && <button onClick={rescan} disabled={live} className="btn-ghost"><RotateCw className="size-4" /> Re-scan</button>}
          {canWrite && <button onClick={remove} disabled={live} className="btn-ghost" title="Delete"><Trash2 className="size-4" /></button>}
        </>}
      />

      {live && (
        <div className="mb-4 grid grid-cols-5 gap-2">
          {STAGES.map((s, i) => (
            <div key={s.id} className={clsx("relative overflow-hidden rounded-xl border px-3 py-2.5 text-center text-xs transition",
              i < stageIdx ? "border-accent/30 text-accent" : i === stageIdx ? "border-accent-2/60 text-ink-100" : "border-ink-700 text-ink-400")}>
              {i < stageIdx && <Check className="mr-1 inline size-3.5" />}{s.label}
              {i === stageIdx && <span className="absolute inset-x-0 bottom-0 h-0.5 animate-sweep bg-gradient-to-r from-transparent via-accent-2 to-transparent" />}
            </div>
          ))}
        </div>
      )}
      {scan.status === "failed" && <div className="mb-4"><ErrorBox>Scan failed: {scan.error}</ErrorBox></div>}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Attack surface" className="lg:col-span-2" action={<span className="text-xs text-ink-400">{services.length} open service{services.length === 1 ? "" : "s"}</span>}>
          {services.length || !live ? (
            <SurfaceGraph host={scan.target.host} services={services} findings={findings} roles={plan?.roles ?? []} scanning={live} />
          ) : (
            <div className="flex h-[300px] flex-col items-center justify-center gap-3 text-sm text-ink-400"><Spinner className="size-8" /> Probing ports…</div>
          )}
        </Card>
        <Card className="flex flex-col items-center justify-center gap-4">
          <RiskGauge score={live ? null : scan.risk_score} />
          <SevCountPills counts={counts} />
          <div className="grid w-full grid-cols-3 gap-2 text-center">
            <div className="rounded-xl bg-ink-900 p-2.5"><div className="font-mono text-lg font-bold">{findings.length}</div><div className="text-[10.5px] text-ink-400">findings</div></div>
            <div className="rounded-xl bg-ink-900 p-2.5"><div className={clsx("font-mono text-lg font-bold", kev && "text-sev-critical")}>{kev}</div><div className="text-[10.5px] text-ink-400">KEV</div></div>
            <div className="rounded-xl bg-ink-900 p-2.5">
              <div className={clsx("font-mono text-lg font-bold", (diff?.risk_delta ?? 0) > 0 ? "text-sev-high" : (diff?.risk_delta ?? 0) < 0 ? "text-accent" : "")}>
                {diff && !diff.baseline ? (diff.risk_delta! > 0 ? `+${diff.risk_delta}` : diff.risk_delta) : "–"}
              </div><div className="text-[10.5px] text-ink-400">vs last</div>
            </div>
          </div>
        </Card>
      </div>

      <div className="card mt-4">
        <div className="px-3 pt-2">
          <Tabs<Tab> value={tab} onChange={setTab} tabs={[
            { id: "findings", label: <>Findings <span className="ml-1 text-ink-400">{findings.length}</span></> },
            { id: "report", label: <span className="inline-flex items-center gap-1.5"><Sparkles className="size-3.5" /> Report</span> },
            { id: "services", label: <>Services <span className="ml-1 text-ink-400">{services.length}</span></> },
            { id: "plan", label: <>Adaptive plan <span className="ml-1 text-ink-400">{plan?.checks.length ?? 0}</span></> },
            { id: "changes", label: "Changes" },
          ]} />
        </div>
        <div className="p-5">
          {tab === "findings" && <FindingList findings={findings} emptyText={live ? "Nothing found yet…" : "No findings. Nice."} />}

          {tab === "report" && (scan.narrative ? (
            <div className="grid gap-6 lg:grid-cols-5">
              <div className="space-y-5 lg:col-span-3">
                <div>
                  <div className="label mb-2">Executive summary</div>
                  <p className="leading-relaxed text-ink-100">{scan.narrative.executive_summary}</p>
                </div>
                <div>
                  <div className="label mb-2">Likely attack path</div>
                  <p className="leading-relaxed text-ink-300">{scan.narrative.attack_narrative}</p>
                </div>
                <div className="text-xs text-ink-400">Written by <span className="font-mono">{scan.narrative.generated_by}</span> from the structured findings only.</div>
                <div className="flex flex-wrap gap-2">
                  {(["html", "md", "json", "sarif"] as const).map((f) => (
                    <a key={f} className="btn-ghost" href={`/api/scans/${scan.id}/report.${f}`} target="_blank" rel="noreferrer"><Download className="size-4" /> {f.toUpperCase()}</a>
                  ))}
                </div>
              </div>
              <div className="lg:col-span-2">
                <div className="label mb-3">Fix first</div>
                <ol className="space-y-2.5">
                  {scan.narrative.prioritized_actions.map((a, i) => (
                    <li key={i} className="flex gap-3 rounded-xl border border-ink-700 bg-ink-900/60 p-3.5">
                      <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-accent/15 font-mono text-xs font-bold text-accent">{i + 1}</span>
                      <div className="min-w-0">
                        <div className="text-sm font-medium">{a.title}</div>
                        <div className="mt-0.5 text-xs leading-relaxed text-ink-400">{a.rationale}</div>
                        <div className="mt-1.5 text-[10.5px] uppercase tracking-wider text-ink-600">{a.effort} effort</div>
                      </div>
                    </li>
                  ))}
                  {!scan.narrative.prioritized_actions.length && <li className="text-sm text-ink-400">Nothing to fix.</li>}
                </ol>
              </div>
            </div>
          ) : <div className="py-10 text-center text-sm text-ink-400">{live ? "The report is written when the scan finishes." : "No report for this scan."}</div>)}

          {tab === "services" && (
            <table className="table-base">
              <thead><tr><th>Port</th><th>Service</th><th>Product</th><th>Version</th><th>Banner</th></tr></thead>
              <tbody>
                {[...services].sort((a, b) => a.port - b.port).map((s) => (
                  <tr key={s.port}>
                    <td className="font-mono font-semibold">{s.port}/{s.protocol}</td>
                    <td><span className="text-accent">{s.name}</span>{s.tls && <span className="ml-2 rounded bg-ink-800 px-1.5 py-px text-[10px] text-ink-300">TLS</span>}</td>
                    <td>{s.product ?? <span className="text-ink-600">–</span>}</td>
                    <td className="font-mono text-xs">{s.version ?? <span className="text-ink-600">–</span>}</td>
                    <td className="max-w-md truncate font-mono text-[11px] text-ink-400" title={s.banner ?? ""}>{s.banner}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {tab === "plan" && (plan ? (
            <div className="space-y-5">
              <p className="text-sm text-ink-400">
                Checks are ordered by priority. Priority starts from the check's base value, goes up when the host's inferred role matches, and is pulled toward what the planner has learned from earlier scans of similar hosts.
              </p>
              <div className="space-y-2">
                {plan.checks.map((c) => (
                  <div key={c.check_id} className="rounded-xl border border-ink-700 bg-ink-900/50 p-3.5">
                    <div className="flex items-center gap-3">
                      <span className={clsx("size-2 rounded-full", checkState[c.check_id] === "running" ? "animate-pulse bg-accent-2" : checkState[c.check_id] === "error" ? "bg-sev-critical" : (checkState[c.check_id] === "done" || !live) ? "bg-accent" : "bg-ink-600")} />
                      <span className="font-mono text-sm font-semibold">{c.check_id}</span>
                      <span className="text-xs text-ink-400">{c.title}</span>
                      {c.active && <span className="rounded bg-sev-high/15 px-1.5 py-px text-[10px] text-sev-high">active</span>}
                      <span className="ml-auto font-mono text-xs text-ink-300">{c.priority.toFixed(2)}</span>
                    </div>
                    <div className="mt-2 h-1.5 overflow-hidden rounded-full bg-ink-800">
                      <div className="h-full rounded-full bg-gradient-to-r from-accent-2 to-accent transition-all" style={{ width: `${Math.round(c.priority * 100)}%` }} />
                    </div>
                    <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink-400">{c.reasons.map((r) => <li key={r}>• {r}</li>)}</ul>
                  </div>
                ))}
              </div>
              {plan.skipped.filter((s) => s.ports.length).length > 0 && (
                <div>
                  <div className="label mb-2">Skipped</div>
                  {plan.skipped.filter((s) => s.ports.length).map((s) => (
                    <div key={s.check_id} className="text-xs text-ink-400"><span className="font-mono text-ink-300">{s.check_id}</span>: {s.reasons[s.reasons.length - 1]}</div>
                  ))}
                </div>
              )}
              {plan.nmap_command && (
                <div>
                  <div className="label mb-2">Equivalent Nmap command (for manual verification)</div>
                  <div className="flex items-start gap-2 rounded-xl bg-ink-950 p-3.5">
                    <code className="flex-1 font-mono text-xs break-all text-ink-300">{plan.nmap_command}</code>
                    <button className="text-ink-400 hover:text-ink-100" onClick={() => { navigator.clipboard.writeText(plan.nmap_command!); setCopied(true); setTimeout(() => setCopied(false), 1500); }}>
                      {copied ? <Check className="size-4 text-accent" /> : <Copy className="size-4" />}
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : <div className="py-10 text-center text-sm text-ink-400">The plan appears once discovery finishes.</div>)}

          {tab === "changes" && (!diff || diff.baseline ? (
            <div className="py-10 text-center text-sm text-ink-400">This is the first completed scan of this host, so it is the baseline for later comparisons.</div>
          ) : (
            <div className="grid gap-4 md:grid-cols-2">
              <ChangeBlock title="Newly opened ports" items={diff.opened_ports!.map(String)} tone="bad" />
              <ChangeBlock title="Closed ports" items={diff.closed_ports!.map(String)} tone="good" />
              <ChangeBlock title="New findings" items={diff.new_findings!} tone="bad" />
              <ChangeBlock title="Resolved findings" items={diff.resolved_findings!} tone="good" />
              <div className="md:col-span-2">
                <Link className="btn-ghost" to={`/compare?a=${diff.previous_scan}&b=${scan.id}`}><GitCompareArrows className="size-4" /> Full comparison</Link>
              </div>
            </div>
          ))}
        </div>
      </div>
      {kev > 0 && !live && (
        <div className="mt-4 flex items-center gap-3 rounded-xl border border-sev-critical/30 bg-sev-critical/10 px-4 py-3 text-sm">
          <KevBadge /> {kev} finding{kev > 1 ? "s are" : " is"} on CISA's Known Exploited Vulnerabilities list. Attackers are using these right now, so patch them first.
        </div>
      )}
    </>
  );
}

function ChangeBlock({ title, items, tone }: { title: string; items: string[]; tone: "good" | "bad" }) {
  const Icon = tone === "bad" ? ArrowUpRight : ArrowDownRight;
  return (
    <div className="rounded-xl border border-ink-700 bg-ink-900/50 p-4">
      <div className="label mb-2 flex items-center gap-1.5"><Icon className={clsx("size-3.5", tone === "bad" ? "text-sev-high" : "text-accent")} /> {title}</div>
      {items.length ? <ul className="space-y-1 text-sm">{items.map((i) => <li key={i} className="font-mono text-[13px]">{i}</li>)}</ul> : <div className="text-sm text-ink-600">none</div>}
    </div>
  );
}
