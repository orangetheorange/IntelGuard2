import { Brain } from "lucide-react";
import { useMemo } from "react";
import { Card, Empty, PageHeader } from "../components/ui";
import type { CheckInfo, LearningRow } from "../lib/api";
import { useApi } from "../lib/hooks";

export default function Planner() {
  const { data: rows } = useApi<LearningRow[]>("/learning", 15000);
  const { data: checks } = useApi<CheckInfo[]>("/checks");
  const { roles, ids, cell } = useMemo(() => {
    const r = [...new Set((rows ?? []).map((x) => x.role))].sort();
    const c = [...new Set((rows ?? []).map((x) => x.check_id))].sort();
    const m = new Map((rows ?? []).map((x) => [`${x.role}|${x.check_id}`, x]));
    return { roles: r, ids: c, cell: (role: string, id: string) => m.get(`${role}|${id}`) };
  }, [rows]);

  return (
    <>
      <PageHeader title="Planner brain" subtitle="The successor to the original IntelGuard's InterGuardNet: rules decide what can run, host roles and learned hit rates decide the order." />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="How planning works" className="lg:col-span-1">
          <ol className="space-y-3 text-sm text-ink-300">
            <li><b className="text-ink-100">1. Applicability.</b> A check only runs against services it understands, so plans are always valid and never hallucinated.</li>
            <li><b className="text-ink-100">2. Host roles.</b> The combination of open ports is scored against role signatures (web, database, domain controller, ICS…) with a noisy-OR, so more matching evidence gives more confidence.</li>
            <li><b className="text-ink-100">3. Learning.</b> Each (role, check) pair keeps a Beta-Bernoulli posterior of how often it found something. As scans accumulate, priorities shift toward checks that pay off on hosts like this.</li>
            <li><b className="text-ink-100">4. Explanation.</b> Every planned check lists the reasons behind its priority.</li>
          </ol>
        </Card>
        <Card title="Learned hit rates (role × check)" className="overflow-x-auto lg:col-span-2">
          {!rows?.length ? <Empty icon={<Brain className="size-10" />} title="Nothing learned yet">Each completed scan updates these statistics.</Empty> : (
            <table className="text-xs">
              <thead><tr><th />{roles.map((r) => <th key={r} className="px-1.5 pb-2 font-medium text-ink-400"><div className="w-16 truncate">{r}</div></th>)}</tr></thead>
              <tbody>
                {ids.map((id) => (
                  <tr key={id}>
                    <td className="pr-3 font-mono whitespace-nowrap text-ink-300">{id}</td>
                    {roles.map((r) => {
                      const c = cell(r, id);
                      const rate = c ? (c.hits + 1) / (c.runs + 2) : 0;
                      return (
                        <td key={r} className="p-0.5">
                          <div title={c ? `${c.hits}/${c.runs} scans produced findings` : "no data"}
                            className="flex h-8 w-16 items-center justify-center rounded-md font-mono text-[10.5px]"
                            style={{ background: c ? `color-mix(in srgb, var(--color-accent) ${Math.round(rate * 70)}%, var(--color-ink-800))` : "var(--color-ink-900)", color: rate > 0.55 ? "#07090e" : "#9aa5b6" }}>
                            {c ? `${c.hits}/${c.runs}` : ""}
                          </div>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
        <Card title={`Check catalog · ${checks?.length ?? 0}`} className="lg:col-span-3">
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {(checks ?? []).map((c) => (
              <div key={c.id} className="rounded-xl border border-ink-700 bg-ink-900/50 p-3.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[12.5px] font-semibold">{c.id}</span>
                  <span className={`rounded px-1.5 py-px text-[10px] ${c.active ? "bg-sev-high/15 text-sev-high" : "bg-accent/10 text-accent"}`}>{c.active ? "active" : "safe"}</span>
                </div>
                <div className="mt-1 text-sm">{c.title}</div>
                <div className="mt-1 text-xs text-ink-400">{c.summary}</div>
                {c.roles.length > 0 && <div className="mt-2 flex flex-wrap gap-1">{c.roles.map((r) => <span key={r} className="rounded bg-ink-800 px-1.5 py-px text-[10px] text-ink-300">{r}</span>)}</div>}
              </div>
            ))}
          </div>
        </Card>
      </div>
    </>
  );
}
