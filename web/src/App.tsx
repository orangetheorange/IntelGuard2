import clsx from "clsx";
import {
  Activity, Bot, CalendarClock, FileSearch, GitCompareArrows, History, LayoutDashboard, LogOut, Plus, Server, Settings as Cog,
  Users as UsersIcon,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, NavLink, Route, Routes, useNavigate } from "react-router-dom";
import { Spinner } from "./components/ui";
import { api, onUnauthorized, post, type AuthStatus, type Overview, type SystemInfo, type User } from "./lib/api";
import { AuthProvider, RoleBadge, useAuth, usePermissions } from "./lib/auth";
import { useApi } from "./lib/hooks";
import Account from "./pages/Account";
import AuthScreens from "./pages/AuthScreens";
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
import UsersPage from "./pages/Users";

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

function Shell() {
  const navigate = useNavigate();
  const { user, signOut } = useAuth();
  const { canWrite, isAdmin } = usePermissions();
  const { data: ov } = useApi<Overview>("/overview", 5000);
  const { data: sys } = useApi<SystemInfo>("/system");
  const running = ov?.running.length ?? 0;
  const nav = isAdmin ? [...NAV.slice(0, -1), { to: "/users", label: "Users", icon: UsersIcon, end: false }, NAV[NAV.length - 1]] : NAV;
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
        {canWrite && (
          <div className="px-3">
            <button onClick={() => navigate("/scan/new")} className="btn-primary w-full"><Plus className="size-4" /> New scan</button>
          </div>
        )}
        <nav className="mt-4 flex flex-col gap-0.5 px-3">
          {nav.map(({ to, label, icon: Icon, end }) => (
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
          <div className="flex items-center gap-2.5 rounded-xl border border-ink-700/70 bg-ink-850 p-2">
            <Link to="/account" className="flex min-w-0 flex-1 items-center gap-2.5 rounded-lg hover:opacity-90" title="Your account">
              <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-accent/30 to-accent-2/20 text-xs font-semibold uppercase">{user.username.slice(0, 2)}</span>
              <span className="min-w-0">
                <span className="block truncate text-sm leading-tight">{user.username}</span>
                <RoleBadge role={user.role} />
              </span>
            </Link>
            <button title="Sign out" onClick={signOut} className="rounded-md p-1.5 text-ink-400 hover:bg-ink-800 hover:text-ink-100">
              <LogOut className="size-4" />
            </button>
          </div>
          <div className="text-[11px] text-ink-400">v{sys?.version ?? "…"} · {sys?.checks ?? "–"} checks</div>
          <p className="text-[10.5px] leading-snug text-ink-600">Scan only systems you own or are authorized to test.</p>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center justify-between border-b border-ink-700/70 px-4 py-3 md:hidden">
          <div className="flex items-center gap-2"><img src="/logo.svg" className="size-7" alt="" /><span className="font-semibold">IntelGuard2</span></div>
          <select className="input w-auto" onChange={(e) => navigate(e.target.value)} defaultValue="">
            <option value="" disabled>Navigate…</option>
            {canWrite && <option value="/scan/new">New scan</option>}
            {nav.map((n) => <option key={n.to} value={n.to}>{n.label}</option>)}
            <option value="/account">Your account</option>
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
              <Route path="/account" element={<Account />} />
              {isAdmin && <Route path="/users" element={<UsersPage />} />}
              <Route path="*" element={<OverviewPage />} />
            </Routes>
          </div>
        </main>
      </div>
    </div>
  );
}

export default function App() {
  const [status, setStatus] = useState<AuthStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const load = useCallback(async () => {
    try { setStatus(await api<AuthStatus>("/auth/status")); setFailed(false); } catch { setFailed(true); }
  }, []);
  useEffect(() => {
    onUnauthorized.handler = () => setStatus((s) => (s ? { ...s, user: null } : s));
    load();
  }, [load]);

  if (failed) return (
    <div className="flex h-full flex-col items-center justify-center gap-3 text-sm text-ink-400">
      Can't reach the IntelGuard2 server. <button className="btn-ghost" onClick={load}>Retry</button>
    </div>
  );
  if (!status) return <div className="flex h-full items-center justify-center"><Spinner className="size-7" /></div>;
  if (!status.user) return <AuthScreens key={String(status.setup_required)} status={status} onSignedIn={(u: User) => setStatus({ ...status, setup_required: false, user: u })} />;

  const value = {
    user: status.user,
    refresh: load,
    signOut: async () => { await post("/auth/logout", {}); await load(); },
  };
  return <AuthProvider value={value}><Shell /></AuthProvider>;
}
