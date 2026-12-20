import clsx from "clsx";
import { ChevronRight, ExternalLink, Search, ShieldCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { SEVERITIES, type Finding, type Severity } from "../lib/api";
import { Empty, KevBadge, SeverityBadge, sevVar } from "./ui";

export function sortFindings(fs: Finding[]): Finding[] {
  return [...fs].sort((a, b) =>
    Number(b.kev) - Number(a.kev) || SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || (b.epss ?? 0) - (a.epss ?? 0));
}

export function FindingRow({ f, defaultOpen }: { f: Finding; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(!!defaultOpen);
  return (
    <div className="animate-pop overflow-hidden rounded-xl border border-ink-700 bg-ink-900/60" style={{ boxShadow: `inset 3px 0 0 ${sevVar(f.severity)}` }}>
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-ink-800/50">
        <ChevronRight className={clsx("size-4 shrink-0 text-ink-400 transition", open && "rotate-90")} />
        <SeverityBadge s={f.severity} className="w-[84px] shrink-0" />
        <span className="min-w-0 flex-1 truncate font-medium">{f.title}</span>
        {f.kev && <KevBadge />}
        <span className="hidden shrink-0 gap-3 font-mono text-[11px] text-ink-400 sm:flex">
          {f.port != null && <span>:{f.port}</span>}
          {f.epss != null && <span title="EPSS: probability of exploitation in the next 30 days">EPSS {(f.epss * 100).toFixed(1)}%</span>}
        </span>
      </button>
      {open && (
        <div className="space-y-3 border-t border-ink-700/70 px-5 py-4 pl-12 text-sm">
          <p className="text-ink-300">{f.description}</p>
          <div className="rounded-lg border border-accent/20 bg-accent/5 px-3.5 py-2.5">
            <div className="label mb-1 text-accent">Remediation</div>
            <div>{f.remediation}</div>
          </div>
          <div className="flex flex-wrap gap-2 text-[11px]">
            {f.cwe && <span className="rounded-md bg-ink-800 px-2 py-0.5 font-mono text-ink-300">{f.cwe}</span>}
            {f.attack.map((t) => (
              <a key={t} href={`https://attack.mitre.org/techniques/${t.replace(".", "/")}/`} target="_blank" rel="noreferrer noopener"
                className="rounded-md bg-ink-800 px-2 py-0.5 font-mono text-accent-2 hover:bg-ink-700">ATT&CK {t}</a>
            ))}
            {f.cves.slice(0, 8).map((c) => (
              <a key={c} href={`https://nvd.nist.gov/vuln/detail/${c}`} target="_blank" rel="noreferrer noopener"
                className="rounded-md bg-ink-800 px-2 py-0.5 font-mono text-sev-high hover:bg-ink-700">{c}</a>
            ))}
            <span className="rounded-md bg-ink-800 px-2 py-0.5 font-mono text-ink-400">{f.check_id}</span>
          </div>
          {f.evidence && <pre className="overflow-x-auto rounded-lg bg-ink-950 px-3.5 py-2.5 font-mono text-[12px] whitespace-pre-wrap break-all text-ink-300">{f.evidence}</pre>}
          {f.references.length > 0 && (
            <div className="flex flex-col gap-1">
              {f.references.slice(0, 3).map((r) => (
                <a key={r} href={r} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-xs text-accent-2 hover:underline">
                  <ExternalLink className="size-3" /> {r}
                </a>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function FindingList({ findings, emptyText = "No findings." }: { findings: Finding[]; emptyText?: string }) {
  const [q, setQ] = useState("");
  const [sev, setSev] = useState<Set<Severity>>(new Set());
  const counts = useMemo(() => Object.fromEntries(SEVERITIES.map((s) => [s, findings.filter((f) => f.severity === s).length])), [findings]);
  const shown = useMemo(() => sortFindings(findings).filter((f) =>
    (!sev.size || sev.has(f.severity)) &&
    (!q || `${f.title} ${f.description} ${f.cves.join(" ")} ${f.check_id}`.toLowerCase().includes(q.toLowerCase()))), [findings, q, sev]);

  if (!findings.length) return <Empty icon={<ShieldCheck className="size-10" />} title={emptyText} />;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[220px] flex-1">
          <Search className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-400" />
          <input className="input pl-9" placeholder="Search findings, CVEs, checks…" value={q} onChange={(e) => setQ(e.target.value)} />
        </div>
        {SEVERITIES.filter((s) => counts[s]).map((s) => (
          <button key={s} onClick={() => { const n = new Set(sev); n.has(s) ? n.delete(s) : n.add(s); setSev(n); }}
            className={clsx("rounded-lg border px-2.5 py-1.5 text-xs font-medium capitalize transition", sev.has(s) ? "border-transparent" : "border-ink-700 text-ink-300 hover:border-ink-600")}
            style={sev.has(s) ? { background: `color-mix(in srgb, ${sevVar(s)} 18%, transparent)`, color: sevVar(s) } : undefined}>
            {s} · {counts[s]}
          </button>
        ))}
      </div>
      <div className="space-y-2">
        {shown.map((f) => <FindingRow key={f.id} f={f} />)}
        {!shown.length && <div className="py-6 text-center text-sm text-ink-400">No findings match the filter.</div>}
      </div>
    </div>
  );
}
