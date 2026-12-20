import clsx from "clsx";
import { Check, KeyRound, Lock, LockOpen, ShieldQuestion, Trash2, UserPlus, Users as UsersIcon, X } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Card, Empty, ErrorBox, PageHeader, Spinner } from "../components/ui";
import { api, patch, post, put, type AuditEntry, type InstanceSettings, type RegistrationMode, type Role, type User } from "../lib/api";
import { ROLE_LABEL, RoleBadge, useAuth } from "../lib/auth";
import { relTime, useApi } from "../lib/hooks";
import { PasswordInput } from "./AuthScreens";

const MODES: { id: RegistrationMode; title: string; text: string; icon: typeof Lock }[] = [
  { id: "approval", title: "Approval", text: "Anyone can sign up; an admin approves each account.", icon: ShieldQuestion },
  { id: "open", title: "Open", text: "Anyone who can reach this instance can sign up and get in at once.", icon: LockOpen },
  { id: "closed", title: "Closed", text: "No sign-ups. Admins create every account.", icon: Lock },
];
const ROLES: Role[] = ["admin", "analyst", "viewer"];

const ACTION_LABEL: Record<string, string> = {
  setup: "set up the instance", login: "signed in", login_failed: "failed to sign in", register: "registered",
  password_changed: "changed their password", user_created: "created a user", user_updated: "updated a user",
  user_deleted: "deleted a user", settings_changed: "changed access settings", scan_started: "started a scan",
  scan_deleted: "deleted a scan", monitoring_added: "added monitoring", monitoring_removed: "removed monitoring",
};

function useAction(reload: () => void) {
  const [err, setErr] = useState<string | null>(null);
  const run = async (fn: () => Promise<unknown>) => {
    setErr(null);
    try { await fn(); reload(); } catch (e) { setErr(e instanceof Error ? e.message : String(e)); }
  };
  return { err, run };
}

function AccessSettings() {
  const { data, reload } = useApi<InstanceSettings>("/instance");
  const { err, run } = useAction(reload);
  if (!data) return <Card title="Who can join"><Spinner /></Card>;
  return (
    <Card title="Who can join">
      <div className="space-y-2">
        {MODES.map(({ id, title, text, icon: Icon }) => (
          <button key={id} onClick={() => run(() => put("/instance", { registration: id }))}
            className={clsx("flex w-full items-start gap-3 rounded-md border p-3 text-left transition",
              data.registration === id ? "border-accent/50 bg-accent/5" : "border-ink-700 bg-ink-900 hover:border-ink-600")}>
            <Icon className={clsx("mt-0.5 size-4 shrink-0", data.registration === id ? "text-accent" : "text-ink-400")} />
            <span><span className="block text-sm font-medium">{title}</span><span className="block text-xs text-ink-400">{text}</span></span>
          </button>
        ))}
      </div>
      <div className="mt-4 flex items-center justify-between gap-3">
        <div><div className="text-sm font-medium">Role for new sign-ups</div><div className="text-xs text-ink-400">Viewers can only read results.</div></div>
        <select className="input w-auto" value={data.default_role}
          onChange={(e) => run(() => put("/instance", { default_role: e.target.value }))}>
          <option value="viewer">Viewer</option>
          <option value="analyst">Analyst</option>
        </select>
      </div>
      {err && <div className="mt-3"><ErrorBox>{err}</ErrorBox></div>}
    </Card>
  );
}

function AddUser({ onAdded }: { onAdded: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<Role>("analyst");
  const [err, setErr] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    try { await post("/users", { username, password, role }); setUsername(""); setPassword(""); onAdded(); }
    catch (e2) { setErr(e2 instanceof Error ? e2.message : String(e2)); }
  };
  return (
    <Card title="Add a user">
      <form onSubmit={submit} className="space-y-3">
        <input className="input" placeholder="Username" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} required />
        <PasswordInput value={password} onChange={setPassword} autoComplete="new-password" placeholder="Initial password (10+ characters)" />
        <div className="grid grid-cols-3 gap-1.5">
          {ROLES.map((r) => (
            <button type="button" key={r} onClick={() => setRole(r)}
              className={clsx("rounded-lg border px-2 py-1.5 text-xs transition", role === r ? "border-accent/50 bg-accent/5 text-ink-100" : "border-ink-700 text-ink-400 hover:border-ink-600")}>
              {ROLE_LABEL[r]}
            </button>
          ))}
        </div>
        {err && <ErrorBox>{err}</ErrorBox>}
        <button className="btn-primary w-full"><UserPlus className="size-4" /> Add user</button>
        <p className="text-[11.5px] text-ink-400">Share the password with them privately; they can change it under Your account.</p>
      </form>
    </Card>
  );
}

function ResetPassword({ user, onDone }: { user: User; onDone: () => void }) {
  const [pw, setPw] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault(); setErr(null);
    try { await patch(`/users/${user.id}`, { password: pw }); onDone(); }
    catch (e2) { setErr(e2 instanceof Error ? e2.message : String(e2)); }
  };
  return (
    <form onSubmit={submit} className="mt-2 flex flex-wrap items-start gap-2">
      <div className="min-w-56 flex-1"><PasswordInput value={pw} onChange={setPw} autoComplete="new-password" placeholder={`New password for ${user.username}`} /></div>
      <button className="btn-primary">Set password</button>
      <button type="button" onClick={onDone} className="btn-ghost">Cancel</button>
      {err && <div className="w-full"><ErrorBox>{err}</ErrorBox></div>}
    </form>
  );
}

export default function UsersPage() {
  const { user: me } = useAuth();
  const { data, error, reload } = useApi<{ users: User[]; roles: { id: Role; help: string }[] }>("/users", 15000);
  const { data: audit, reload: reloadAudit } = useApi<AuditEntry[]>("/audit?limit=60", 15000);
  const refresh = () => { reload(); reloadAudit(); };
  const { err, run } = useAction(refresh);
  const [resetting, setResetting] = useState<string | null>(null);

  const users = data?.users ?? [];
  const pending = users.filter((u) => !u.active && !u.last_login);
  const others = users.filter((u) => !pending.includes(u));

  return (
    <>
      <PageHeader title="Users" subtitle="Accounts on this instance, who may register, and an audit trail of sign-ins and changes." />
      {error && <div className="mb-4"><ErrorBox>{error}</ErrorBox></div>}
      {err && <div className="mb-4"><ErrorBox>{err}</ErrorBox></div>}

      {pending.length > 0 && (
        <Card className="mb-4 border-accent-2/40" title={<span className="text-accent-2">Waiting for approval · {pending.length}</span>}>
          <div className="divide-y divide-ink-700/60">
            {pending.map((u) => (
              <div key={u.id} className="flex flex-wrap items-center gap-3 py-2.5">
                <span className="font-mono">{u.username}</span>
                <span className="text-xs text-ink-400">signed up {u.created_at ? relTime(u.created_at) : ""}</span>
                <div className="ml-auto flex items-center gap-2">
                  {(["viewer", "analyst"] as Role[]).map((r) => (
                    <button key={r} onClick={() => run(() => patch(`/users/${u.id}`, { active: true, role: r }))} className="btn-ghost py-1.5 text-xs">
                      <Check className="size-3.5" /> Approve as {ROLE_LABEL[r]}
                    </button>
                  ))}
                  <button title="Reject" onClick={() => confirm(`Reject and delete ${u.username}?`) && run(() => api(`/users/${u.id}`, { method: "DELETE" }))}
                    className="btn-ghost py-1.5 text-xs hover:text-sev-critical"><X className="size-3.5" /> Reject</button>
                </div>
              </div>
            ))}
          </div>
        </Card>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="card lg:col-span-2">
          {!data ? <div className="flex justify-center p-10"><Spinner /></div> : !others.length ? (
            <Empty icon={<UsersIcon className="size-10" />} title="No users yet" />
          ) : (
            <table className="table-base">
              <thead><tr><th>User</th><th>Role</th><th>Last sign-in</th><th /></tr></thead>
              <tbody>
                {others.map((u) => {
                  const self = u.id === me.id;
                  return (
                    <tr key={u.id} className={u.active ? "" : "opacity-55"}>
                      <td>
                        <div className="flex items-center gap-2">
                          <span className="font-mono">{u.username}</span>
                          {self && <span className="text-[11px] text-ink-400">(you)</span>}
                          {!u.active && <span className="rounded border border-ink-600 px-1.5 text-[10.5px] text-ink-400">disabled</span>}
                        </div>
                        {resetting === u.id && <ResetPassword user={u} onDone={() => { setResetting(null); refresh(); }} />}
                      </td>
                      <td>
                        <select className="input w-auto py-1 text-xs" value={u.role}
                          onChange={(e) => run(() => patch(`/users/${u.id}`, { role: e.target.value }))}>
                          {ROLES.map((r) => <option key={r} value={r}>{ROLE_LABEL[r]}</option>)}
                        </select>
                      </td>
                      <td className="text-xs text-ink-400">{u.last_login ? relTime(u.last_login) : "never"}</td>
                      <td className="text-right whitespace-nowrap">
                        <button title="Reset password" onClick={() => setResetting(resetting === u.id ? null : u.id)} className="mr-3 text-ink-400 hover:text-ink-100"><KeyRound className="size-4" /></button>
                        {!self && (
                          <button title={u.active ? "Disable (signs them out)" : "Enable"} onClick={() => run(() => patch(`/users/${u.id}`, { active: !u.active }))}
                            className="mr-3 text-ink-400 hover:text-ink-100">{u.active ? <Lock className="size-4" /> : <LockOpen className="size-4" />}</button>
                        )}
                        {!self && (
                          <button title="Delete" onClick={() => confirm(`Delete ${u.username}? Their scans stay in history.`) && run(() => api(`/users/${u.id}`, { method: "DELETE" }))}
                            className="text-ink-400 hover:text-sev-critical"><Trash2 className="size-4" /></button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
          {data && (
            <div className="grid gap-2 border-t border-ink-700/60 p-4 sm:grid-cols-3">
              {data.roles.map((r) => (
                <div key={r.id} className="text-xs text-ink-400"><RoleBadge role={r.id} /> <span className="ml-1">{r.help}</span></div>
              ))}
            </div>
          )}
        </div>
        <div className="space-y-4">
          <AccessSettings />
          <AddUser onAdded={refresh} />
        </div>
      </div>

      <Card title="Audit log" className="mt-4" pad={false}>
        {!audit?.length ? <div className="p-5 text-sm text-ink-400">No activity yet.</div> : (
          <table className="table-base">
            <thead><tr><th>When</th><th>Who</th><th>What</th><th>Details</th></tr></thead>
            <tbody>
              {audit.map((a, i) => (
                <tr key={i}>
                  <td className="text-xs whitespace-nowrap text-ink-400" title={a.at}>{relTime(a.at)}</td>
                  <td className="font-mono text-xs">{a.actor}</td>
                  <td className={clsx("text-xs", a.action === "login_failed" && "text-sev-high")}>{ACTION_LABEL[a.action] ?? a.action}</td>
                  <td className="text-xs text-ink-400">{a.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}
