import clsx from "clsx";
import { AlertTriangle, Loader2 } from "lucide-react";
import type { ReactNode } from "react";
import { riskColor, riskLabel } from "../lib/hooks";
import { SEVERITIES, type Severity, type SevCounts } from "../lib/api";

export const sevVar = (s: Severity) => `var(--color-sev-${s})`;

export function SeverityBadge({ s, className }: { s: Severity; className?: string }) {
  return (
    <span
      className={clsx("inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 font-mono text-[10.5px] font-bold uppercase tracking-wider", className)}
      style={{ color: sevVar(s), background: `color-mix(in srgb, ${sevVar(s)} 14%, transparent)` }}
    >
      <span className="size-1.5 rounded-full" style={{ background: sevVar(s) }} />
      {s}
    </span>
  );
}

export function KevBadge() {
  return (
    <span title="CISA Known Exploited Vulnerability" className="rounded bg-sev-critical px-1.5 py-px text-[10px] font-bold tracking-wide text-white">
      KEV
    </span>
  );
}

export function SevCountPills({ counts, compact }: { counts: SevCounts; compact?: boolean }) {
  const shown = SEVERITIES.filter((s) => counts[s] && s !== "info");
  if (!shown.length) return <span className="text-xs text-ink-400">none</span>;
  return (
    <div className="flex flex-wrap gap-1.5">
      {shown.map((s) => (
        <span key={s} className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-semibold"
          style={{ color: sevVar(s), background: `color-mix(in srgb, ${sevVar(s)} 13%, transparent)` }}>
          {counts[s]}{!compact && <span className="font-normal opacity-80">{s}</span>}
        </span>
      ))}
    </div>
  );
}

export function RiskGauge({ score, size = 168, label = true, animate = true }: { score: number | null; size?: number; label?: boolean; animate?: boolean }) {
  const r = 52, c = 2 * Math.PI * r, arc = c * 0.75;
  const v = score == null ? 0 : Math.min(score, 100);
  return (
    <div className="relative" style={{ width: size, height: size }}>
      <svg viewBox="0 0 120 120" className="size-full rotate-[135deg]">
        <circle cx="60" cy="60" r={r} fill="none" stroke="var(--color-ink-700)" strokeWidth="9" strokeLinecap="round" strokeDasharray={`${arc} ${c}`} />
        <circle cx="60" cy="60" r={r} fill="none" stroke={riskColor(v)} strokeWidth="9" strokeLinecap="round"
          strokeDasharray={`${(arc * v) / 100} ${c}`} style={{ transition: animate ? "stroke-dasharray 1.1s cubic-bezier(.2,.8,.2,1), stroke .4s" : undefined, filter: `drop-shadow(0 0 6px ${riskColor(v)})` }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <div className="font-mono text-4xl font-bold leading-none" style={{ fontSize: size / 4.4 }}>{score ?? "–"}</div>
        {label && <div className="mt-1 text-[11px] uppercase tracking-widest text-ink-400">{score == null ? "risk" : `${riskLabel(v)} risk`}</div>}
      </div>
    </div>
  );
}

export function Sparkline({ values, width = 96, height = 28 }: { values: number[]; width?: number; height?: number }) {
  if (values.length < 2) return <span className="text-xs text-ink-400">–</span>;
  const max = 100, step = width / (values.length - 1);
  const pts = values.map((v, i) => `${i * step},${height - (v / max) * (height - 4) - 2}`).join(" ");
  const last = values[values.length - 1];
  return (
    <svg width={width} height={height} className="overflow-visible">
      <polyline points={pts} fill="none" stroke={riskColor(last)} strokeWidth="1.8" strokeLinejoin="round" strokeLinecap="round" />
      <circle cx={(values.length - 1) * step} cy={height - (last / max) * (height - 4) - 2} r="2.6" fill={riskColor(last)} />
    </svg>
  );
}

export function Card({ title, action, children, className, pad = true }: { title?: ReactNode; action?: ReactNode; children: ReactNode; className?: string; pad?: boolean }) {
  return (
    <section className={clsx("card animate-pop", pad && "card-pad", className)}>
      {(title || action) && (
        <div className={clsx("mb-4 flex items-center justify-between gap-3", !pad && "px-5 pt-5")}>
          {title && <h2 className="label">{title}</h2>}
          {action}
        </div>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, sub, icon, tone }: { label: string; value: ReactNode; sub?: ReactNode; icon?: ReactNode; tone?: string }) {
  return (
    <div className="card card-pad animate-pop relative overflow-hidden">
      <div className="flex items-start justify-between">
        <div className="label">{label}</div>
        <div className="text-ink-400">{icon}</div>
      </div>
      <div className="mt-3 font-mono text-3xl font-bold" style={{ color: tone }}>{value}</div>
      {sub && <div className="mt-1 text-xs text-ink-400">{sub}</div>}
      <div className="pointer-events-none absolute -right-8 -bottom-10 size-28 rounded-full opacity-[.07]" style={{ background: tone ?? "var(--color-accent)" }} />
    </div>
  );
}

export function Empty({ icon, title, children }: { icon?: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-12 text-center">
      <div className="text-ink-600">{icon}</div>
      <div className="font-medium text-ink-300">{title}</div>
      {children && <div className="max-w-md text-sm text-ink-400">{children}</div>}
    </div>
  );
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={clsx("animate-spin text-accent", className ?? "size-5")} />;
}

export function ErrorBox({ children }: { children: ReactNode }) {
  return (
    <div className="flex items-start gap-2 rounded-xl border border-sev-critical/30 bg-sev-critical/10 px-4 py-3 text-sm text-sev-critical">
      <AlertTriangle className="mt-0.5 size-4 shrink-0" /> <div>{children}</div>
    </div>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: { tabs: { id: T; label: ReactNode }[]; value: T; onChange: (t: T) => void }) {
  return (
    <div className="flex gap-1 overflow-x-auto border-b border-ink-700">
      {tabs.map((t) => (
        <button key={t.id} onClick={() => onChange(t.id)}
          className={clsx("relative whitespace-nowrap px-4 py-2.5 text-sm transition",
            value === t.id ? "text-ink-100" : "text-ink-400 hover:text-ink-300")}>
          {t.label}
          {value === t.id && <span className="absolute inset-x-2 -bottom-px h-0.5 rounded-full bg-accent" />}
        </button>
      ))}
    </div>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: ReactNode; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-ink-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex gap-2">{actions}</div>}
    </div>
  );
}

export function Toggle({ checked, onChange, label, hint, tone }: { checked: boolean; onChange: (v: boolean) => void; label: ReactNode; hint?: ReactNode; tone?: "warn" }) {
  return (
    <label className={clsx("flex cursor-pointer items-start gap-3 rounded-xl border p-3.5 transition",
      checked ? (tone === "warn" ? "border-sev-high/50 bg-sev-high/5" : "border-accent/40 bg-accent/5") : "border-ink-700 bg-ink-900 hover:border-ink-600")}>
      <input type="checkbox" className="sr-only" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span className={clsx("mt-0.5 flex h-5 w-9 shrink-0 items-center rounded-full p-0.5 transition",
        checked ? (tone === "warn" ? "bg-sev-high" : "bg-accent") : "bg-ink-600")}>
        <span className={clsx("size-4 rounded-full bg-white shadow transition", checked && "translate-x-4")} />
      </span>
      <span>
        <span className="block text-sm font-medium">{label}</span>
        {hint && <span className="mt-0.5 block text-xs text-ink-400">{hint}</span>}
      </span>
    </label>
  );
}
