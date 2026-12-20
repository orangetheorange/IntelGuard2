import { CalendarClock, Pause, Play, Trash2 } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Link } from "react-router-dom";
import { Card, Empty, ErrorBox, PageHeader, Toggle } from "../components/ui";
import { api, post, type Schedule } from "../lib/api";
import { usePermissions } from "../lib/auth";
import { relTime, useApi } from "../lib/hooks";

const INTERVALS = [{ h: 1, l: "Hourly" }, { h: 6, l: "Every 6 h" }, { h: 24, l: "Daily" }, { h: 168, l: "Weekly" }];

export default function Schedules() {
  const { data, error, reload } = useApi<Schedule[]>("/schedules", 10000);
  const { canWrite } = usePermissions();
  const [target, setTarget] = useState("");
  const [hours, setHours] = useState(24);
  const [authorized, setAuthorized] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const add = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    try { await post("/schedules", { target: target.trim(), interval_hours: hours, authorized }); setTarget(""); reload(); }
    catch (e2) { setErr(e2 instanceof Error ? e2.message : String(e2)); }
  };
  const toggle = async (s: Schedule) => { await api(`/schedules/${s.id}`, { method: "PATCH", body: JSON.stringify({ enabled: !s.enabled }), headers: { "Content-Type": "application/json" } }); reload(); };
  const remove = async (s: Schedule) => { if (confirm(`Stop monitoring ${s.target}?`)) { await api(`/schedules/${s.id}`, { method: "DELETE" }); reload(); } };

  return (
    <>
      <PageHeader title="Continuous monitoring" subtitle="Re-scan assets on a schedule. Each run is diffed against the previous one, so drift (new ports, new CVEs, regressions) shows up quickly." />
      <div className="grid gap-4 lg:grid-cols-3">
        {canWrite && <Card title="Add a monitored asset">
          <form onSubmit={add} className="space-y-3">
            <input className="input font-mono" placeholder="host, IP or URL" value={target} onChange={(e) => setTarget(e.target.value)} required />
            <div className="grid grid-cols-2 gap-2">
              {INTERVALS.map((i) => (
                <button type="button" key={i.h} onClick={() => setHours(i.h)}
                  className={`rounded-xl border px-3 py-2 text-sm transition ${hours === i.h ? "border-accent/50 bg-accent/5" : "border-ink-700 bg-ink-900 hover:border-ink-600"}`}>{i.l}</button>
              ))}
            </div>
            <Toggle checked={authorized} onChange={setAuthorized} label="I am authorized to scan this target" hint="Required for public hosts" />
            {err && <ErrorBox>{err}</ErrorBox>}
            <button className="btn-primary w-full">Start monitoring</button>
          </form>
        </Card>}
        <div className={canWrite ? "card lg:col-span-2" : "card lg:col-span-3"}>
          {error && <div className="p-4"><ErrorBox>{error}</ErrorBox></div>}
          {!data?.length ? <Empty icon={<CalendarClock className="size-10" />} title="Nothing is monitored yet">The first scan runs right after you add an asset.</Empty> : (
            <table className="table-base">
              <thead><tr><th>Target</th><th>Every</th><th>Next run</th><th>Last scan</th><th>Added by</th><th /></tr></thead>
              <tbody>
                {data.map((s) => (
                  <tr key={s.id} className={s.enabled ? "" : "opacity-50"}>
                    <td className="font-mono">{s.target}</td>
                    <td>{INTERVALS.find((i) => i.h === s.interval_hours)?.l ?? `${s.interval_hours} h`}</td>
                    <td className="text-xs text-ink-400">{s.enabled ? relTime(s.next_run) : "paused"}</td>
                    <td>{s.last_scan_id ? <Link className="font-mono text-xs text-accent hover:underline" to={`/scans/${s.last_scan_id}`}>{s.last_scan_id}</Link> : <span className="text-xs text-ink-600">pending</span>}</td>
                    <td className="text-xs text-ink-400">{s.created_by ?? "–"}</td>
                    <td className="text-right whitespace-nowrap">{canWrite && <>
                      <button title={s.enabled ? "Pause" : "Resume"} onClick={() => toggle(s)} className="mr-3 text-ink-400 hover:text-ink-100">{s.enabled ? <Pause className="size-4" /> : <Play className="size-4" />}</button>
                      <button title="Delete" onClick={() => remove(s)} className="text-ink-400 hover:text-sev-critical"><Trash2 className="size-4" /></button>
                    </>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </>
  );
}
