import { CheckCircle2, CircleDashed, KeyRound, PauseCircle } from "lucide-react";
import { type FormEvent, type ReactNode, useState } from "react";
import { Card, ErrorBox, PageHeader, Spinner } from "../components/ui";
import { del, put, type AIStatus, type SystemInfo } from "../lib/api";
import { usePermissions } from "../lib/auth";
import { useApi } from "../lib/hooks";

function Row({ ok, title, children }: { ok: boolean | "waiting"; title: string; children: ReactNode }) {
  return (
    <div className="flex gap-3 border-b border-ink-700/60 py-3.5 last:border-0">
      {ok === "waiting" ? <PauseCircle className="mt-0.5 size-5 shrink-0 text-sev-medium" />
        : ok ? <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-ok" />
        : <CircleDashed className="mt-0.5 size-5 shrink-0 text-ink-600" />}
      <div className="min-w-0 flex-1"><div className="text-sm font-medium">{title}</div><div className="mt-0.5 text-xs leading-relaxed text-ink-400">{children}</div></div>
    </div>
  );
}

const STATE_LABEL: Record<AIStatus["state"], string> = {
  active: "Active", needs_key: "Enabled, waiting for an API key", sdk_missing: "Unavailable", off: "Turned off",
};

function AICard({ ai, onChange }: { ai: AIStatus; onChange: (a: AIStatus) => void }) {
  const { isAdmin } = usePermissions();
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const save = async (e: FormEvent) => {
    e.preventDefault(); setErr(null); setNote(null); setBusy(true);
    try {
      const r = await put<{ ai: AIStatus; verified: boolean }>("/instance/ai", { api_key: key.trim() });
      onChange(r.ai); setKey("");
      setNote(r.verified ? "Key verified with Anthropic and saved. New scans will use Claude." :
        "Key saved, but Anthropic couldn't be reached to verify it. Scans will fall back to the template if it doesn't work.");
    } catch (e2) { setErr(e2 instanceof Error ? e2.message : String(e2)); } finally { setBusy(false); }
  };
  const remove = async () => {
    if (!confirm("Remove the saved Anthropic API key? AI reports will wait until a key is added again.")) return;
    const r = await del<{ ai: AIStatus }>("/instance/ai");
    onChange(r.ai); setNote(null);
  };

  return (
    <Card title="AI reports" action={<span className="text-xs text-ink-400">{ai.model}</span>}>
      <Row ok={ai.state === "active" ? true : ai.state === "needs_key" ? "waiting" : false} title={STATE_LABEL[ai.state]}>
        {ai.state === "active" && <>Claude writes each scan's executive summary and fix-first plan, using only the structured findings.
          {" "}Key {ai.key_hint && <span className="font-mono text-ink-300">{ai.key_hint}</span>} from {ai.source === "environment" ? "the ANTHROPIC_API_KEY environment variable" : "this page"}.</>}
        {ai.state === "needs_key" && <>AI reports are switched on, but nothing is sent to Anthropic until an API key is provided.
          {" "}Until then every report uses the built-in template. Add a key below, or set ANTHROPIC_API_KEY on the server.</>}
        {ai.state === "sdk_missing" && <>Install the AI extra on the server: <span className="font-mono">pip install 'intelguard2[ai]'</span> (the Docker image includes it).</>}
        {ai.state === "off" && <>Turned off with INTELGUARD_NO_AI. Remove that variable to enable AI reports.</>}
      </Row>
      {isAdmin && ai.state !== "off" && ai.state !== "sdk_missing" && ai.source !== "environment" && (
        <form onSubmit={save} className="mt-3 space-y-3">
          <label className="block">
            <span className="label">{ai.source === "settings" ? "Replace API key" : "Anthropic API key"}</span>
            <div className="relative mt-1.5">
              <KeyRound className="absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-400" />
              <input className="input pl-9 font-mono" type="password" autoComplete="off" spellCheck={false}
                placeholder="sk-ant-…" value={key} onChange={(e) => setKey(e.target.value)} />
            </div>
            <span className="mt-1 block text-[11.5px] text-ink-400">
              Create one in the Claude Console under API keys. It is checked with Anthropic, stored in this server's database and never shown again.
            </span>
          </label>
          {err && <ErrorBox>{err}</ErrorBox>}
          {note && <div className="flex items-start gap-2 text-sm text-ok"><CheckCircle2 className="mt-0.5 size-4 shrink-0" /> {note}</div>}
          <div className="flex gap-2">
            <button className="btn-primary" disabled={busy || key.trim().length < 20}>{busy ? <Spinner className="size-4 text-white" /> : null} Save key</button>
            {ai.source === "settings" && <button type="button" onClick={remove} className="btn-ghost">Remove key</button>}
          </div>
        </form>
      )}
      {!isAdmin && ai.state === "needs_key" && <p className="mt-3 text-xs text-ink-400">Ask an administrator to add an API key.</p>}
    </Card>
  );
}

export default function Settings() {
  const { data: s, setData } = useApi<SystemInfo>("/system");
  if (!s) return <div className="flex justify-center py-24"><Spinner /></div>;
  return (
    <>
      <PageHeader title="Settings" subtitle="Instance status and integrations. Other options are set with environment variables (see the README or docker-compose.yml)." />
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-4">
          <AICard ai={s.ai} onChange={(ai) => setData({ ...s, ai })} />
          <Card title="Integrations">
            <Row ok={s.nvd_api_key} title="NVD API key">
              {s.nvd_api_key ? "Higher NVD rate limits are enabled." : "Optional. Without NVD_API_KEY, CVE lookups are rate-limited but still work (results are cached for 24 h)."}
            </Row>
            <Row ok={s.nmap} title="Nmap">{s.nmap ? "Available for deeper fingerprinting (`intelguard scan --nmap`)." : "Optional. The built-in async scanner needs no root and no Nmap."}</Row>
            <Row ok title="MCP server">
              AI assistants can run and read scans through <span className="font-mono">intelguard mcp</span>. Each person creates their own API token on the Account page.
            </Row>
          </Card>
        </div>
        <Card title="Instance">
          <Row ok title="Accounts">
            {s.auth.users} account{s.auth.users === 1 ? "" : "s"} · registration is <b className="text-ink-300">{s.auth.registration}</b>.
            {" "}Admins manage users and sign-ups on the Users page.
          </Row>
          <Row ok={s.auth.api_token} title="Instance API token">
            {s.auth.api_token ? "INTELGUARD_TOKEN is set: scripts can call the API with admin rights. Prefer personal tokens, which are tied to a user and its role."
              : "Optional. Personal API tokens (Account page) are the recommended way for scripts, CI and AI assistants to call the API."}
          </Row>
          <Row ok title="Data directory"><span className="font-mono">{s.data_dir}</span>: SQLite database and intel cache. Mount it as a volume to keep history.</Row>
          <Row ok title="Version"><span className="font-mono">IntelGuard2 {s.version}</span> · {s.checks} checks loaded</Row>
        </Card>
      </div>
    </>
  );
}
