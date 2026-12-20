import clsx from "clsx";
import { FileSearch, UploadCloud } from "lucide-react";
import { useRef, useState } from "react";
import { Card, ErrorBox, PageHeader, RiskGauge, Spinner } from "../components/ui";
import { api, type BinaryReport } from "../lib/api";
import { ReadOnlyNotice, usePermissions } from "../lib/auth";

const VERDICT: Record<string, string> = { clean: "text-accent", "low-risk": "text-sev-low", suspicious: "text-sev-medium", "malicious-likely": "text-sev-critical" };
const wColor = (w: number) => (w >= 0.4 ? "var(--color-sev-critical)" : w >= 0.25 ? "var(--color-sev-high)" : w >= 0.1 ? "var(--color-sev-medium)" : "var(--color-sev-info)");

export default function Triage() {
  const { canWrite } = usePermissions();
  return canWrite ? <TriageTool /> : <ReadOnlyNotice what="upload files for triage" />;
}

function TriageTool() {
  const [rep, setRep] = useState<BinaryReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [over, setOver] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);

  const analyze = async (file: File) => {
    setBusy(true); setErr(null);
    const fd = new FormData(); fd.append("file", file);
    try { setRep(await api<BinaryReport>("/binary", { method: "POST", body: fd })); }
    catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
    finally { setBusy(false); }
  };

  return (
    <>
      <PageHeader title="File triage" subtitle="Static, explainable analysis of executables. Files are parsed on this server and never executed." />
      <div onClick={() => input.current?.click()}
        onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
        onDrop={(e) => { e.preventDefault(); setOver(false); const f = e.dataTransfer.files[0]; if (f) analyze(f); }}
        className={clsx("card flex cursor-pointer flex-col items-center justify-center gap-3 border-2 border-dashed py-12 transition",
          over ? "border-accent bg-accent/5" : "border-ink-700 hover:border-ink-600")}>
        <input ref={input} type="file" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) analyze(f); e.target.value = ""; }} />
        {busy ? <Spinner className="size-9" /> : <UploadCloud className="size-10 text-accent" />}
        <div className="text-sm"><b>Drop a file</b> or click to choose</div>
        <div className="text-xs text-ink-400">Windows PE fully supported · ELF / Mach-O / other: entropy and strings · max 64 MiB</div>
      </div>
      {err && <div className="mt-4"><ErrorBox>{err}</ErrorBox></div>}
      {!rep && !busy && (
        <p className="mx-auto mt-6 max-w-2xl text-center text-xs leading-relaxed text-ink-400">
          <FileSearch className="mr-1 inline size-3.5" />
          The score combines concrete indicators (packer sections, writable+executable code, process-injection APIs, embedded URLs, optional YARA matches) with a noisy-OR, and every indicator is mapped to MITRE ATT&CK. It is a triage aid, not an antivirus verdict.
        </p>
      )}
      {rep && (
        <div className="mt-4 grid gap-4 lg:grid-cols-3">
          <Card className="flex flex-col items-center justify-center gap-2">
            <RiskGauge score={rep.score} label={false} />
            <div className={clsx("text-sm font-semibold uppercase tracking-widest", VERDICT[rep.verdict])}>{rep.verdict}</div>
          </Card>
          <Card title="File" className="lg:col-span-2">
            <dl className="grid grid-cols-[110px_1fr] gap-x-4 gap-y-2 text-sm">
              <dt className="text-ink-400">Name</dt><dd className="break-all">{rep.filename}</dd>
              <dt className="text-ink-400">Type</dt><dd>{rep.file_type}</dd>
              <dt className="text-ink-400">Size</dt><dd>{rep.size.toLocaleString()} bytes</dd>
              <dt className="text-ink-400">Entropy</dt><dd>{rep.entropy} / 8</dd>
              <dt className="text-ink-400">Signed</dt><dd>{rep.signed == null ? "–" : rep.signed ? "Authenticode present" : "no"}</dd>
              <dt className="text-ink-400">SHA-256</dt><dd className="font-mono text-xs break-all">{rep.sha256}</dd>
              <dt className="text-ink-400">MD5</dt><dd className="font-mono text-xs">{rep.md5}</dd>
              {rep.imphash && <><dt className="text-ink-400">Imphash</dt><dd className="font-mono text-xs">{rep.imphash}</dd></>}
            </dl>
          </Card>
          <Card title={`Indicators · ${rep.indicators.length}`} className="lg:col-span-3">
            {rep.indicators.length ? (
              <div className="divide-y divide-ink-700/60">
                {rep.indicators.map((i) => (
                  <div key={i.id} className="grid grid-cols-[64px_1fr_auto] items-start gap-4 py-3">
                    <div>
                      <div className="font-mono text-sm font-bold" style={{ color: wColor(i.weight) }}>{i.weight.toFixed(2)}</div>
                      <div className="mt-1 h-1 rounded-full bg-ink-800"><div className="h-full rounded-full" style={{ width: `${i.weight * 100}%`, background: wColor(i.weight) }} /></div>
                    </div>
                    <div className="min-w-0"><div className="text-sm font-medium">{i.title}</div><div className="mt-0.5 text-xs break-words text-ink-400">{i.detail}</div></div>
                    <div className="flex flex-wrap justify-end gap-1">{i.attack.map((t) => <span key={t} className="rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[10.5px] text-accent-2">{t}</span>)}</div>
                  </div>
                ))}
              </div>
            ) : <div className="text-sm text-ink-400">No suspicious indicators.</div>}
          </Card>
          {rep.sections.length > 0 && (
            <Card title="Sections" className="lg:col-span-2">
              <table className="table-base">
                <thead><tr><th>Name</th><th>Flags</th><th>Raw size</th><th>Entropy</th></tr></thead>
                <tbody>{rep.sections.map((s, idx) => (
                  <tr key={idx}>
                    <td className="font-mono">{s.name}{s.entry_point && <span className="ml-2 rounded bg-accent-2/15 px-1.5 py-px text-[10px] text-accent-2">EP</span>}</td>
                    <td className={clsx("font-mono", s.flags.includes("W") && s.flags.includes("X") && "text-sev-high")}>{s.flags}</td>
                    <td className="font-mono text-xs">{s.raw_size.toLocaleString()}</td>
                    <td><div className="flex items-center gap-2"><div className="h-1.5 w-24 overflow-hidden rounded-full bg-ink-800"><div className="h-full" style={{ width: `${(s.entropy / 8) * 100}%`, background: s.entropy > 7.2 ? "var(--color-sev-high)" : "var(--color-accent)" }} /></div><span className="font-mono text-xs">{s.entropy}</span></div></td>
                  </tr>))}
                </tbody>
              </table>
            </Card>
          )}
          {(Object.keys(rep.imports).length > 0 || rep.strings_of_interest.length > 0) && (
            <Card title="Imports & strings">
              <div className="max-h-80 space-y-3 overflow-y-auto pr-1 text-xs">
                {Object.entries(rep.imports).map(([dll, fns]) => (
                  <details key={dll}><summary className="cursor-pointer font-mono text-ink-300">{dll} <span className="text-ink-600">({fns.length})</span></summary>
                    <div className="mt-1 pl-3 font-mono leading-relaxed text-ink-400">{fns.join(", ")}</div></details>
                ))}
                {rep.strings_of_interest.length > 0 && <div><div className="label mb-1">Network strings</div>{rep.strings_of_interest.map((s) => <div key={s} className="font-mono break-all text-ink-400">{s}</div>)}</div>}
              </div>
            </Card>
          )}
        </div>
      )}
    </>
  );
}
