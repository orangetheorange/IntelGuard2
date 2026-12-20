import { CheckCircle2, LogOut } from "lucide-react";
import { type FormEvent, useState } from "react";
import { Card, ErrorBox, PageHeader } from "../components/ui";
import { post } from "../lib/api";
import { RoleBadge, useAuth } from "../lib/auth";
import { relTime } from "../lib/hooks";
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
      <PageHeader title="Your account" subtitle="Your profile, access level and password." />
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Profile">
          <div className="flex items-center gap-4">
            <div className="flex size-14 items-center justify-center rounded-2xl bg-gradient-to-br from-accent/30 to-accent-2/20 text-xl font-semibold uppercase">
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
            {done && <div className="flex items-center gap-2 text-sm text-accent"><CheckCircle2 className="size-4" /> Password changed. Your other sessions were signed out.</div>}
            <button className="btn-primary">Update password</button>
          </form>
        </Card>
      </div>
    </>
  );
}
