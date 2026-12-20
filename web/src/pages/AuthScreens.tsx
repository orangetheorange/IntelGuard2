import { CheckCircle2, Clock, Eye, EyeOff, ShieldCheck } from "lucide-react";
import { type FormEvent, type ReactNode, useState } from "react";
import { ErrorBox, Spinner } from "../components/ui";
import { post, type AuthStatus, type User } from "../lib/api";

type Mode = "setup" | "signin" | "register" | "pending";

function Frame({ title, subtitle, children, footer }: { title: string; subtitle: ReactNode; children: ReactNode; footer?: ReactNode }) {
  return (
    <div className="relative flex min-h-full items-center justify-center overflow-hidden p-6">
      <div className="pointer-events-none absolute -top-40 left-1/2 size-[640px] -translate-x-1/2 rounded-full bg-accent/5 blur-3xl" />
      <div className="relative w-full max-w-sm animate-pop">
        <div className="mb-6 flex flex-col items-center text-center">
          <img src="/logo.svg" className="size-12" alt="" />
          <div className="mt-3 text-xl font-semibold tracking-tight">{title}</div>
          <div className="mt-1 text-sm text-ink-400">{subtitle}</div>
        </div>
        <div className="card card-pad">{children}</div>
        {footer && <div className="mt-4 text-center text-sm text-ink-400">{footer}</div>}
      </div>
    </div>
  );
}

function Field({ label, hint, children }: { label: string; hint?: ReactNode; children: ReactNode }) {
  return (
    <label className="block">
      <span className="label">{label}</span>
      <div className="mt-1.5">{children}</div>
      {hint && <span className="mt-1 block text-[11.5px] text-ink-400">{hint}</span>}
    </label>
  );
}

export function PasswordInput({ value, onChange, autoComplete, placeholder }: {
  value: string; onChange: (v: string) => void; autoComplete: string; placeholder?: string;
}) {
  const [show, setShow] = useState(false);
  return (
    <div className="relative">
      <input type={show ? "text" : "password"} className="input pr-10" value={value} autoComplete={autoComplete}
        placeholder={placeholder} onChange={(e) => onChange(e.target.value)} required />
      <button type="button" tabIndex={-1} onClick={() => setShow(!show)} title={show ? "Hide" : "Show"}
        className="absolute inset-y-0 right-0 flex w-10 items-center justify-center text-ink-400 hover:text-ink-100">
        {show ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
      </button>
    </div>
  );
}

export function PasswordRules({ password, username }: { password: string; username: string }) {
  const rules = [
    { ok: password.length >= 10, text: "At least 10 characters" },
    { ok: !!password && (!username || !password.toLowerCase().includes(username.toLowerCase())), text: "Doesn't contain your username" },
  ];
  return (
    <ul className="mt-1.5 space-y-0.5">
      {rules.map((r) => (
        <li key={r.text} className={`flex items-center gap-1.5 text-[11.5px] ${r.ok ? "text-accent" : "text-ink-400"}`}>
          <CheckCircle2 className={`size-3.5 ${r.ok ? "" : "opacity-40"}`} /> {r.text}
        </li>
      ))}
    </ul>
  );
}

export default function AuthScreens({ status, onSignedIn }: { status: AuthStatus; onSignedIn: (u: User) => void }) {
  const [mode, setMode] = useState<Mode>(status.setup_required ? "setup" : "signin");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const canRegister = status.registration !== "closed";

  const go = (m: Mode) => { setMode(m); setErr(null); setPassword(""); setConfirm(""); };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    if (mode !== "signin" && password !== confirm) { setErr("The passwords don't match."); return; }
    setBusy(true);
    try {
      if (mode === "signin") {
        onSignedIn((await post<{ user: User }>("/auth/login", { username, password })).user);
      } else if (mode === "setup") {
        onSignedIn((await post<{ user: User }>("/auth/setup", { username, password })).user);
      } else {
        const r = await post<{ user: User | null; pending: boolean }>("/auth/register", { username, password });
        if (r.pending || !r.user) go("pending"); else onSignedIn(r.user);
      }
    } catch (e2) {
      setErr(e2 instanceof Error ? e2.message : String(e2));
    } finally {
      setBusy(false);
    }
  };

  if (mode === "pending") {
    return (
      <Frame title="Account requested" subtitle="Almost there."
        footer={<button className="text-accent hover:underline" onClick={() => go("signin")}>Back to sign in</button>}>
        <div className="flex flex-col items-center gap-3 py-2 text-center">
          <Clock className="size-10 text-accent-2" />
          <p className="text-sm leading-relaxed text-ink-300">
            Your account <span className="font-mono text-ink-100">{username}</span> was created and is waiting for an administrator to approve it.
            You can sign in once it's approved.
          </p>
        </div>
      </Frame>
    );
  }

  const copy = {
    setup: { title: "Welcome to IntelGuard2", subtitle: "Create the administrator account for this instance.", cta: "Create admin account" },
    signin: { title: "Sign in", subtitle: "to your IntelGuard2 instance", cta: "Sign in" },
    register: {
      title: "Create an account",
      subtitle: status.registration === "approval" ? "An administrator approves new accounts." : "Join this IntelGuard2 instance.",
      cta: "Create account",
    },
  }[mode];

  return (
    <Frame title={copy.title} subtitle={copy.subtitle} footer={
      mode === "signin" ? (canRegister && <>New here? <button className="text-accent hover:underline" onClick={() => go("register")}>Create an account</button></>)
        : mode === "register" ? <>Already have an account? <button className="text-accent hover:underline" onClick={() => go("signin")}>Sign in</button></>
          : <span className="inline-flex items-center gap-1.5 text-xs"><ShieldCheck className="size-3.5" /> This screen only appears until the first account exists.</span>
    }>
      <form onSubmit={submit} className="space-y-4">
        <Field label="Username" hint={mode !== "signin" ? "3–32 characters: letters, digits, '.', '_' or '-'" : undefined}>
          <input className="input" autoFocus autoComplete="username" value={username} required maxLength={32}
            onChange={(e) => setUsername(e.target.value)} />
        </Field>
        <Field label="Password">
          <PasswordInput value={password} onChange={setPassword} autoComplete={mode === "signin" ? "current-password" : "new-password"} />
          {mode !== "signin" && <PasswordRules password={password} username={username} />}
        </Field>
        {mode !== "signin" && (
          <Field label="Confirm password">
            <PasswordInput value={confirm} onChange={setConfirm} autoComplete="new-password" />
          </Field>
        )}
        {err && <ErrorBox>{err}</ErrorBox>}
        <button disabled={busy} className="btn-primary w-full py-2.5">{busy ? <Spinner className="size-4" /> : copy.cta}</button>
      </form>
    </Frame>
  );
}
