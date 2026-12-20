import clsx from "clsx";
import {
  Activity, Bot, CalendarClock, FileSearch, GitCompareArrows, History, LayoutDashboard, LogOut, Plus, Server, Settings as Cog,
} from "lucide-react";
import { type FormEvent, useEffect, useState } from "react";
import { NavLink, Route, Routes, useNavigate } from "react-router-dom";
import { Spinner } from "./components/ui";
import { api, onUnauthorized, post, type Overview, type SystemInfo } from "./lib/api";
import { useApi } from "./lib/hooks";
import Assets from "./pages/Assets";
import Compare from "./pages/Compare";
import NewScan from "./pages/NewScan";
import OverviewPage from "./pages/Overview";
import Planner from "./pages/Planner";
import ScanDetail from "./pages/ScanDetail";
import Scans from "./pages/Scans";
import Schedules from "./pages/Schedules";
import Settings from "./pages/Settings";
import Triage from "./pages/Triage";

const NAV = [
  { to: "/", label: "Overview", icon: LayoutDashboard, end: true },
  { to: "/assets", label: "Assets", icon: Server },
  { to: "/scans", label: "Scans", icon: History },
  { to: "/compare", label: "Compare", icon: GitCompareArrows },
  { to: "/schedules", label: "Monitoring", icon: CalendarClock },
  { to: "/triage", label: "File triage", icon: FileSearch },
  { to: "/planner", label: "Planner brain", icon: Bot },
  { to: "/settings", label: "Settings", icon: Cog },
];

function Login({ onDone }: { onDone: () => void }) {
  const [token, setToken] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try { await post("/auth/login", { token }); onDone(); } catch { setErr("That token is not valid."); }
  };
  return (
    <div className="flex min-h-full items-center justify-center p-6">
      <form onSubmit={submit} className="card card-pad w-full max-w-sm animate-pop space-y-4">
        <div className="flex items-center gap-3">
          <img src="/logo.svg" className="size-10" alt="" />
          <div><div className="text-lg font-semibold">IntelGuard2</div><div className="text-xs text-ink-400">Sign in to this instance</div></div>
        </div>
        <input type="password" autoFocus className="input" placeholder="Access token (INTELGUARD_TOKEN)" value={token} onChange={(e) => setToken(e.target.value)} />
        {err && <div className="text-sm text-sev-critical">{err}</div>}
        <button className="btn-primary w-full">Sign in</button>
      </form>
    </div>
  );
}

function Shell() {
  const navigate = useNavigate();
  const { data: ov } = useApi<Overview>("/overview", 5000);
  const { data: sys } = useApi<SystemInfo>("/system");
  const running = ov?.running.length ?? 0;
  return (
    <div className="flex h-full">
      <aside className="hidden w-60 shrink-0 flex-col border-r border-ink-700/70 bg-ink-900/70 backdrop-blur md:flex">
        <div className="flex items-center gap-2.5 px-5 py-5">
          <img src="/logo.svg" className="size-8" alt="" />
          <div>
            <div className="text-[17px] leading-none font-semibold tracking-tight">IntelGuard2</div>
            <div className="mt-1 text-[10.5px] tracking-wide text-ink-400">exposure intelligence</div>
          </div>
        </div>
        <div className="px-3">
          <button onClick={() => navigate("/scan/new")} className="btn-primary w-full"><Plus className="size-4" /> New scan</button>
        </div>
        <nav className="mt-4 flex flex-col gap-0.5 px-3">
          {NAV.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end} className={({ isActive }) => clsx(
              "flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition",
              isActive ? "bg-gradient-to-r from-accent/15 to-transparent text-ink-100 shadow-[inset_2px_0_0_var(--color-accent)]" : "text-ink-400 hover:bg-ink-800 hover:text-ink-100")}>
              <Icon className="size-4" /> {label}
            </NavLink>
          ))}
        </nav>
        <div className="mt-auto space-y-3 p-4">
          {running > 0 && (
            <button onClick={() => navigate(`/scans/${ov!.running[0]}`)} className="flex w-full items-center gap-2 rounded-lg border border-accent-2/30 bg-accent-2/10 px-3 py-2 text-xs text-accent-2">
              <Activity className="size-3.5 animate-pulse" /> {running} scan{running > 1 ? "s" : ""} running
            </button>
          )}
          <div className="flex items-center justify-between text-[11px] text-ink-400">
            <span>v{sys?.version ?? "…"} · {sys?.checks ?? "–"} checks</span>
            {sys?.auth && (
              <button title="Sign out" onClick={async () => { await post("/auth/logout", {}); location.reload(); }} className="hover:text-ink-100">
                <LogOut className="size-3.5" />
              </button>
            )}
          </div>
          <p className="text-[10.5px] leading-snug text-ink-600">Scan only systems you own or are authorized to test.</p>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-ink-700/70 px-4 py-3 md:hidden">
          <div className="flex items-center gap-2"><img src="/logo.svg" className="size-7" alt="" /><span className="font-semibold">IntelGuard2</span></div>
          <select className="input w-auto" onChange={(e) => navigate(e.target.value)} defaultValue="">
            <option value="" disabled>Navigate…</option>
            <option value="/scan/new">New scan</option>
            {NAV.map((n) => <option key={n.to} value={n.to}>{n.label}</option>)}
          </select>
        </header>
        <main className="min-w-0 flex-1 overflow-y-auto">
          <div className="mx-auto max-w-[1360px] px-5 py-7 md:px-9">
            <Routes>
              <Route path="/" element={<OverviewPage />} />
              <Route path="/assets" element={<Assets />} />
              <Route path="/scans" element={<Scans />} />
              <Route path="/scans/:id" element={<ScanDetail />} />
              <Route path="/scan/new" element={<NewScan />} />
              <Route path="/compare" element={<Compare />} />
              <Route path="/schedules" element={<Schedules />} />
              <Route path="/triage" element={<Triage />} />
              <Route path="/planner" element={<Planner />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="*" element={<OverviewPage />} />
            </Routes>
          </div>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  const [auth, setAuth] = useState<"checking" | "ok" | "login">("checking");
  const check = () => api<{ required: boolean; authenticated: boolean }>("/auth/status")
    .then((s) => setAuth(s.authenticated ? "ok" : "login"))
    .catch(() => setAuth("ok"));
  useEffect(() => { onUnauthorized.handler = () => setAuth("login"); check(); }, []);
  if (auth === "checking") return <div className="flex h-full items-center justify-center"><Spinner className="size-7" /></div>;
  if (auth === "login") return <Login onDone={() => setAuth("ok")} />;
  return <Shell />;
}
