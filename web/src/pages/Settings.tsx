import { CheckCircle2, CircleDashed } from "lucide-react";
import type { ReactNode } from "react";
import { Card, PageHeader, Spinner } from "../components/ui";
import type { SystemInfo } from "../lib/api";
import { useApi } from "../lib/hooks";

function Row({ ok, title, children }: { ok: boolean; title: string; children: ReactNode }) {
  return (
    <div className="flex gap-3 border-b border-ink-700/60 py-3.5 last:border-0">
      {ok ? <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-accent" /> : <CircleDashed className="mt-0.5 size-5 shrink-0 text-ink-600" />}
      <div><div className="text-sm font-medium">{title}</div><div className="mt-0.5 text-xs leading-relaxed text-ink-400">{children}</div></div>
    </div>
  );
}

export default function Settings() {
  const { data: s } = useApi<SystemInfo>("/system");
  if (!s) return <div className="flex justify-center py-24"><Spinner /></div>;
  const ai = s.ai.sdk_installed && s.ai.credentials && !s.ai.disabled;
  return (
    <>
      <PageHeader title="Settings" subtitle="Instance status. Configure IntelGuard2 with environment variables (see the README or docker-compose.yml)." />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Integrations">
          <Row ok={ai} title={`AI reports · ${s.ai.model}`}>
            {ai ? "Claude writes the executive summaries and fix-first plans." :
              s.ai.disabled ? "Disabled with INTELGUARD_NO_AI." :
              !s.ai.sdk_installed ? "Install the extra: pip install 'intelguard2[ai]'." :
              "No Anthropic credentials found. Run `ant auth login` on this machine, or set ANTHROPIC_API_KEY. Until then reports use the built-in template."}
          </Row>
          <Row ok={s.nvd_api_key} title="NVD API key">
            {s.nvd_api_key ? "Higher NVD rate limits are enabled." : "Optional. Without NVD_API_KEY, CVE lookups are rate-limited but still work (results are cached for 24 h)."}
          </Row>
          <Row ok={s.nmap} title="Nmap">{s.nmap ? "Available for deeper fingerprinting (`intelguard scan --nmap`)." : "Optional. The built-in async scanner needs no root and no Nmap."}</Row>
        </Card>
        <Card title="Instance">
          <Row ok title="Accounts">
            {s.auth.users} account{s.auth.users === 1 ? "" : "s"} · registration is <b className="text-ink-300">{s.auth.registration}</b>.
            {" "}Admins manage users and sign-ups on the Users page.
          </Row>
          <Row ok={s.auth.api_token} title="API token">
            {s.auth.api_token ? "INTELGUARD_TOKEN is set: scripts can call the API with an Authorization: Bearer header (admin rights)."
              : "Optional. Set INTELGUARD_TOKEN to let scripts and CI call the API without a user account."}
          </Row>
          <Row ok title="Data directory"><span className="font-mono">{s.data_dir}</span>: SQLite database and intel cache. Mount it as a volume to keep history.</Row>
          <Row ok title="Version"><span className="font-mono">IntelGuard2 {s.version}</span> · {s.checks} checks loaded</Row>
        </Card>
      </div>
    </>
  );
}
