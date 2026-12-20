import { useMemo, useState } from "react";
import type { Finding, HostRole, Service, Severity } from "../lib/api";
import { SEVERITIES } from "../lib/api";
import { sevVar } from "./ui";

/**
 * Radial attack-surface map: the host in the middle, one node per exposed service on a ring,
 * edges and node glow colored by the worst finding on that port. Animates as services are
 * discovered during a live scan; a radar sweep runs while scanning.
 */
export function SurfaceGraph({ host, services, findings, roles, scanning }: {
  host: string; services: Service[]; findings: Finding[]; roles: HostRole[]; scanning: boolean;
}) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 640, H = 400, cx = W / 2, cy = H / 2;
  const worst = useMemo(() => {
    const m = new Map<number, Severity>();
    for (const f of findings) {
      if (f.port == null) continue;
      const cur = m.get(f.port);
      if (!cur || SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(cur)) m.set(f.port, f.severity);
    }
    return m;
  }, [findings]);
  const counts = useMemo(() => {
    const m = new Map<number, number>();
    findings.forEach((f) => f.port != null && m.set(f.port, (m.get(f.port) ?? 0) + 1));
    return m;
  }, [findings]);

  const sorted = [...services].sort((a, b) => a.port - b.port);
  const n = Math.max(sorted.length, 1);
  const rx = Math.min(265, 175 + n * 7), ry = Math.min(150, 118 + n * 3);
  const nodes = sorted.map((s, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    return { s, x: cx + rx * Math.cos(a), y: cy + ry * Math.sin(a) };
  });
  const hovered = nodes.find((nd) => nd.s.port === hover);

  return (
    <div className="relative">
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full" role="img" aria-label="Attack surface map">
        <defs>
          <radialGradient id="core" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#5eead4" stopOpacity=".35" />
            <stop offset="100%" stopColor="#5eead4" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="sweep" x1="0" x2="1">
            <stop offset="0" stopColor="#38bdf8" stopOpacity="0" />
            <stop offset="1" stopColor="#38bdf8" stopOpacity=".28" />
          </linearGradient>
          <pattern id="grid" width="32" height="32" patternUnits="userSpaceOnUse">
            <path d="M32 0H0V32" fill="none" stroke="#1b2432" strokeWidth=".6" />
          </pattern>
        </defs>
        <rect width={W} height={H} fill="url(#grid)" opacity=".55" />
        {[1, 0.66, 0.33].map((k) => (
          <ellipse key={k} cx={cx} cy={cy} rx={rx * k} ry={ry * k} fill="none" stroke="#1b2432" strokeDasharray="3 5" />
        ))}
        {scanning && (
          <g style={{ transformOrigin: `${cx}px ${cy}px`, animation: "radar 3.2s linear infinite" }}>
            <path d={`M${cx},${cy} L${cx + rx + 30},${cy} A${rx + 30},${rx + 30} 0 0,0 ${cx + (rx + 30) * Math.cos(-0.6)},${cy + (rx + 30) * Math.sin(-0.6)} Z`} fill="url(#sweep)" />
          </g>
        )}
        {nodes.map(({ s, x, y }) => {
          const sev = worst.get(s.port);
          const color = sev ? sevVar(sev) : "#2b3a4f";
          return (
            <line key={`e${s.port}`} x1={cx} y1={cy} x2={x} y2={y} stroke={color} strokeOpacity={sev ? 0.75 : 0.9}
              strokeWidth={sev ? 1.8 : 1} strokeDasharray="400" strokeDashoffset="400" style={{ animation: "dash .8s ease-out forwards" }} />
          );
        })}
        <circle cx={cx} cy={cy} r="70" fill="url(#core)" />
        {scanning && <circle cx={cx} cy={cy} r="30" fill="none" stroke="#5eead4" style={{ animation: "pulse-ring 2s ease-out infinite" }} />}
        <circle cx={cx} cy={cy} r="30" fill="#0f141d" stroke="#5eead4" strokeWidth="2" />
        <text x={cx} y={cy - 2} textAnchor="middle" className="fill-ink-100 font-mono text-[10px] font-semibold">{host.length > 18 ? host.slice(0, 17) + "…" : host}</text>
        <text x={cx} y={cy + 11} textAnchor="middle" className="fill-ink-400 text-[8.5px]">{services.length} open</text>
        {nodes.map(({ s, x, y }) => {
          const sev = worst.get(s.port);
          const color = sev ? sevVar(sev) : "#5eead4";
          const c = counts.get(s.port) ?? 0;
          return (
            <g key={s.port} transform={`translate(${x},${y})`} onMouseEnter={() => setHover(s.port)} onMouseLeave={() => setHover(null)} className="cursor-pointer">
             <g style={{ animation: "pop .45s ease-out both", transformBox: "fill-box", transformOrigin: "center" }}>
              {sev && <circle r="28" fill={color} opacity=".12" />}
              <circle r="20" fill="#0f141d" stroke={color} strokeWidth={hover === s.port ? 2.6 : 1.6} style={sev ? { filter: `drop-shadow(0 0 6px ${color})` } : undefined} />
              <text y="3.5" textAnchor="middle" className="fill-ink-100 font-mono text-[9.5px] font-bold">{s.port}</text>
              <text y="35" textAnchor="middle" className="fill-ink-300 text-[9px]">{s.name}</text>
              {c > 0 && (
                <g transform="translate(15,-15)">
                  <circle r="7" fill={color} />
                  <text y="3" textAnchor="middle" className="fill-ink-950 text-[8px] font-bold">{c}</text>
                </g>
              )}
             </g>
            </g>
          );
        })}
      </svg>
      {hovered && (
        <div className="pointer-events-none absolute top-3 left-3 max-w-xs rounded-xl border border-ink-700 bg-ink-900/95 px-3.5 py-2.5 text-xs shadow-xl">
          <div className="font-mono font-semibold">{hovered.s.port}/{hovered.s.protocol} · {hovered.s.name}{hovered.s.tls ? " · TLS" : ""}</div>
          <div className="mt-0.5 text-ink-300">{[hovered.s.product, hovered.s.version].filter(Boolean).join(" ") || "unidentified"}</div>
          {hovered.s.banner && <div className="mt-1.5 line-clamp-3 font-mono text-[10.5px] break-all text-ink-400">{hovered.s.banner}</div>}
        </div>
      )}
      {roles.length > 0 && (
        <div className="mt-2 flex flex-wrap justify-center gap-1.5">
          {roles.map((r) => (
            <span key={r.id} title={r.evidence.join(", ")} className="rounded-full border border-accent-2/30 bg-accent-2/10 px-2.5 py-0.5 text-[11px] text-accent-2">
              {r.name} · {Math.round(r.confidence * 100)}%
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
