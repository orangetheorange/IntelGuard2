import { Bot, Check, CheckCircle2, Copy, KeyRound, LogOut, Trash2 } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Card, Empty, ErrorBox, PageHeader, Tabs } from "../components/ui";
import { del, post, type ApiToken } from "../lib/api";
import { RoleBadge, useAuth } from "../lib/auth";
import { relTime, useApi } from "../lib/hooks";
import { PasswordInput, PasswordRules } from "./AuthScreens";

const ROLE_TEXT = {
  admin: "You can do everything, including managing users and who may register.",
  analyst: "You can run scans, set up monitoring and triage files.",
  viewer: "You can read every result, but can't start scans or change anything. Ask an administrator for more access.",
};

export default function Account() {
  const { user, signOut } = useAuth();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr(null); setDone(false);
    if (next !== confirm) { setErr("The new passwords don't match."); return; }
    try {
      await post("/auth/password", { current, new: next });
      setDone(true); setCurrent(""); setNext(""); setConfirm("");
    } catch (e2) { setErr(e2 instanceof Error ? e2.message : String(e2)); }
  };

  return (
    <>
      <PageHeader title="Your account" subtitle="Your profile, access level, password and API tokens." />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Profile">
          <div className="flex items-center gap-4">
            <div className="flex size-14 items-center justify-center rounded-lg bg-ink-700 text-xl font-semibold uppercase text-ink-100">
              {user.username.slice(0, 2)}
            </div>
            <div>
              <div className="flex items-center gap-2 text-lg font-semibold">{user.username} <RoleBadge role={user.role} /></div>
              <div className="text-xs text-ink-400">
                Member since {user.created_at ? new Date(user.created_at).toLocaleDateString() : "—"}
                {user.last_login && <> · signed in {relTime(user.last_login)}</>}
              </div>
            </div>
          </div>
          <p className="mt-4 text-sm leading-relaxed text-ink-300">{ROLE_TEXT[user.role]}</p>
          <button onClick={signOut} className="btn-ghost mt-5"><LogOut className="size-4" /> Sign out</button>
        </Card>
        <Card title="Change password">
          <form onSubmit={submit} className="space-y-3">
            <label className="block"><span className="label">Current password</span>
              <div className="mt-1.5"><PasswordInput value={current} onChange={setCurrent} autoComplete="current-password" /></div></label>
            <label className="block"><span className="label">New password</span>
              <div className="mt-1.5"><PasswordInput value={next} onChange={setNext} autoComplete="new-password" /></div>
              <PasswordRules password={next} username={user.username} /></label>
            <label className="block"><span className="label">Confirm new password</span>
              <div className="mt-1.5"><PasswordInput value={confirm} onChange={setConfirm} autoComplete="new-password" /></div></label>
            {err && <ErrorBox>{err}</ErrorBox>}
            {done && <div className="flex items-center gap-2 text-sm text-ok"><CheckCircle2 className="size-4" /> Password changed. Your other sessions were signed out.</div>}
            <button className="btn-primary">Update password</button>
          </form>
        </Card>
      </div>
      <ApiTokens />
    </>
  );
}

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className="btn-ghost shrink-0 px-2.5 py-1.5 text-xs" title="Copy"
      onClick={async () => { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1500); }}>
      {done ? <Check className="size-3.5 text-ok" /> : <Copy className="size-3.5" />} {done ? "Copied" : "Copy"}
    </button>
  );
}

function Snippet({ code }: { code: string }) {
  return (
    <div className="relative">
      <pre className="overflow-x-auto rounded-md border border-ink-700 bg-ink-950 p-3 pr-24 font-mono text-[12px] leading-relaxed text-ink-300">{code}</pre>
      <div className="absolute top-2 right-2"><CopyButton text={code} /></div>
    </div>
  );
}

function McpSetup({ token }: { token: string }) {
  const [client, setClient] = useState<"code" | "desktop">("code");
  const url = window.location.origin;
  const code = `claude mcp add intelguard \\
  --env INTELGUARD_URL=${url} \\
  --env INTELGUARD_API_TOKEN=${token} \\
  -- intelguard mcp`;
  const desktop = JSON.stringify({ mcpServers: { intelguard: { command: "intelguard", args: ["mcp"],
    env: { INTELGUARD_URL: url, INTELGUARD_API_TOKEN: token } } } }, null, 2);
  return (
    <div className="mt-5 border-t border-ink-700 pt-5">
      <div className="mb-1 flex items-center gap-2 text-sm font-medium"><Bot className="size-4 text-ink-400" /> Connect an AI assistant (MCP)</div>
      <p className="mb-3 text-xs leading-relaxed text-ink-400">
        On the machine where the assistant runs, install IntelGuard2 with the MCP extra (<span className="font-mono">pip install 'intelguard2[mcp]'</span>), then add the server.
        The assistant can then run scans, wait for results, read findings and reports, compare scans and set up monitoring, with your role's permissions.
      </p>
      <Tabs value={client} onChange={setClient} tabs={[{ id: "code", label: "Claude Code" }, { id: "desktop", label: "Claude Desktop / other clients" }]} />
      <div className="mt-3">
        {client === "code" ? <Snippet code={code} /> : <>
          <p className="mb-2 text-xs text-ink-400">Add this to the client's MCP configuration (in Claude Desktop: Settings ▸ Developer ▸ Edit Config).</p>
          <Snippet code={desktop} />
        </>}
      </div>
    </div>
  );
}

function ApiTokens() {
  const { data: tokens, reload } = useApi<ApiToken[]>("/auth/tokens");
  const [name, setName] = useState("");
  const [created, setCreated] = useState<(ApiToken & { token: string }) | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const create = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    try {
      const t = await post<ApiToken & { token: string }>("/auth/tokens", { name: name.trim() });
      setCreated(t); setName(""); reload();
    } catch (e2) { setErr(e2 instanceof Error ? e2.message : String(e2)); }
  };
  const revoke = async (t: ApiToken) => {
    if (!confirm(`Revoke "${t.name}"? Anything using it will stop working immediately.`)) return;
    await del(`/auth/tokens/${t.id}`);
    if (created?.id === t.id) setCreated(null);
    reload();
  };

  return (
    <Card className="mt-4" title="API tokens">
      <p className="mb-4 max-w-3xl text-sm leading-relaxed text-ink-300">
        Tokens let scripts, CI jobs and AI assistants use IntelGuard2 as you, with your role's permissions. Everything they do is recorded in the audit log under your name.
        Tokens can't change your password or create other tokens.
      </p>
      <form onSubmit={create} className="flex max-w-xl gap-2">
        <input className="input" placeholder="Token name, e.g. Claude Desktop on my laptop" maxLength={60} value={name} onChange={(e) => setName(e.target.value)} />
        <button className="btn-primary shrink-0" disabled={!name.trim()}><KeyRound className="size-4" /> Create token</button>
      </form>
      {err && <div className="mt-3"><ErrorBox>{err}</ErrorBox></div>}

      {created && (
        <div className="mt-4 rounded-md border border-accent/40 bg-accent/5 p-4">
          <div className="text-sm font-medium">Token "{created.name}" created</div>
          <p className="mt-0.5 text-xs text-ink-400">Copy it now. For your security it won't be shown again.</p>
          <div className="mt-2 flex items-center gap-2">
            <code className="min-w-0 flex-1 truncate rounded-md border border-ink-700 bg-ink-950 px-3 py-2 font-mono text-[12.5px]">{created.token}</code>
            <CopyButton text={created.token} />
          </div>
          <McpSetup token={created.token} />
        </div>
      )}

      <div className="mt-4">
        {tokens && tokens.length === 0 && <Empty icon={<KeyRound className="size-8" />} title="No tokens yet">Create one to connect an AI assistant or a script.</Empty>}
        {tokens && tokens.length > 0 && (
          <table className="table-base">
            <thead><tr><th>Name</th><th>Token</th><th>Created</th><th>Last used</th><th /></tr></thead>
            <tbody>{tokens.map((t) => (
              <tr key={t.id}>
                <td className="font-medium">{t.name}</td>
                <td className="font-mono text-xs text-ink-400">{t.prefix}…</td>
                <td className="text-ink-400">{relTime(t.created_at)}</td>
                <td className="text-ink-400">{t.last_used ? relTime(t.last_used) : "never"}</td>
                <td className="text-right"><button onClick={() => revoke(t)} className="btn-ghost px-2.5 py-1.5 text-xs"><Trash2 className="size-3.5" /> Revoke</button></td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
    </Card>
  );
}
