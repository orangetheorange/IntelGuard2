import { Crosshair, Globe, Network, ShieldCheck } from "lucide-react";
import { type FormEvent, useMemo, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Card, ErrorBox, PageHeader, Toggle } from "../components/ui";
import { post, type SystemInfo } from "../lib/api";
import { ReadOnlyNotice, usePermissions } from "../lib/auth";
import { useApi } from "../lib/hooks";

const AI_HINT = {
  active: "Claude writes the summary and fix-first plan from the findings.",
  needs_key: "Switches on automatically once an administrator adds an Anthropic API key in Settings. Until then the built-in template writes the summary.",
  sdk_missing: "The AI extra isn't installed on this server, so the built-in template writes the summary.",
  off: "Turned off on this server (INTELGUARD_NO_AI), so the built-in template writes the summary.",
};

const PRESETS = [
  { id: "top", label: "Common", hint: "57 high-value ports, fastest" },
  { id: "1-1024", label: "Well-known", hint: "ports 1–1024" },
  { id: "all", label: "Full", hint: "all 65,535 TCP ports, slow" },
];

function classify(t: string): { kind: string; icon: typeof Globe; privateHint: boolean } | null {
  const v = t.trim();
  if (!v) return null;
  if (/^https?:\/\//i.test(v)) return { kind: "URL: web checks, plus SQLi detection if there are query parameters", icon: Globe, privateHint: /localhost|127\.|\/\/10\.|\/\/192\.168\./.test(v) };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return { kind: "IPv4 host", icon: Network, privateHint: /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(v) };
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(v) || v === "localhost") return { kind: "Domain", icon: Globe, privateHint: v === "localhost" };
  return null;
}

export default function NewScan() {
  const { canWrite } = usePermissions();
  return canWrite ? <NewScanForm /> : <ReadOnlyNotice what="start scans" />;
}

function NewScanForm() {
  const [params] = useSearchParams();
  const [target, setTarget] = useState(params.get("target") ?? "");
  const [ports, setPorts] = useState("top");
  const [intel, setIntel] = useState(true);
  const [ai, setAi] = useState(true);
  const { data: sys } = useApi<SystemInfo>("/system");
  const [active, setActive] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const navigate = useNavigate();
  const kind = useMemo(() => classify(target), [target]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr(null);
    try {
      const { id } = await post<{ id: string }>("/scans", { target: target.trim(), ports, intel, ai, active, authorized });
      navigate(`/scans/${id}`);
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : String(e2));
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader title="New scan" subtitle="IntelGuard2 finds open services, works out what the host is, and runs only the checks that apply." />
      <form onSubmit={submit} className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Card title="Target">
            <div className="relative">
              <Crosshair className="absolute top-1/2 left-3.5 size-5 -translate-y-1/2 text-accent" />
              <input autoFocus required className="input py-3.5 pl-11 font-mono text-base" value={target} onChange={(e) => setTarget(e.target.value)}
                placeholder="10.0.0.5 · intranet.example.com · https://app.example.com/item?id=1" />
            </div>
            <div className="mt-2.5 h-5 text-xs text-ink-400">
              {kind ? <span className="inline-flex items-center gap-1.5"><kind.icon className="size-3.5 text-accent" /> {kind.kind}{kind.privateHint && " · private network"}</span>
                : target && "Enter an IP, domain or http(s) URL (CIDR ranges: use the CLI)"}
            </div>
            <div className="mt-4 label">Port range</div>
            <div className="mt-2 grid gap-2 sm:grid-cols-4">
              {PRESETS.map((p) => (
                <button type="button" key={p.id} onClick={() => setPorts(p.id)}
                  className={`rounded-md border p-3 text-left transition ${ports === p.id ? "border-accent/50 bg-accent/5" : "border-ink-700 bg-ink-900 hover:border-ink-600"}`}>
                  <div className="text-sm font-medium">{p.label}</div><div className="text-xs text-ink-400">{p.hint}</div>
                </button>
              ))}
              <input className="input font-mono" value={PRESETS.some((p) => p.id === ports) ? "" : ports} onChange={(e) => setPorts(e.target.value || "top")}
                placeholder="Custom: 22,80,8000-8100" />
            </div>
          </Card>
          <Card title="Options">
            <div className="grid gap-3 sm:grid-cols-2">
              <Toggle checked={intel} onChange={setIntel} label="Threat intelligence" hint="Match versions to NVD CVEs, ranked by CISA KEV and EPSS" />
              <Toggle checked={ai} onChange={setAi} label="AI report" hint={AI_HINT[sys?.ai.state ?? "active"]} />
              <Toggle checked={active} onChange={setActive} tone="warn" label="Active tests" hint="Sends attack-like payloads (SQL-injection detection). Detection only, never extracts data." />
            </div>
          </Card>
        </div>
        <div className="space-y-4">
          <Card title="Authorization">
            <Toggle checked={authorized} onChange={setAuthorized} label="I am authorized to scan this target"
              hint="Required for public hosts. Private and lab addresses are allowed without it." />
            <p className="mt-3 text-xs leading-relaxed text-ink-400">
              Unauthorized scanning is illegal in many jurisdictions. IntelGuard2 refuses public targets unless you confirm authorization, and every scan is logged.
            </p>
          </Card>
          {err && <ErrorBox>{err}</ErrorBox>}
          <button disabled={busy || !target.trim()} className="btn-primary w-full py-3 text-base">
            <ShieldCheck className="size-5" /> {busy ? "Starting…" : "Start scan"}
          </button>
        </div>
      </form>
    </>
  );
}
