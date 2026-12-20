export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Service {
  port: number; protocol: string; name: string; product?: string | null; version?: string | null;
  banner?: string | null; tls: boolean; extra: Record<string, unknown>;
}
export interface HostRole { id: string; name: string; confidence: number; evidence: string[] }
export interface PlannedCheck { check_id: string; title: string; priority: number; reasons: string[]; ports: number[]; active: boolean }
export interface ScanPlan { roles: HostRole[]; checks: PlannedCheck[]; skipped: PlannedCheck[]; nmap_command?: string | null }
export interface Finding {
  id: string; check_id: string; title: string; severity: Severity; description: string; remediation: string;
  port?: number | null; evidence?: string | null; cwe?: string | null; attack: string[]; cves: string[];
  kev: boolean; epss?: number | null; references: string[];
}
export interface Narrative {
  executive_summary: string; risk_rating: string; attack_narrative: string; generated_by: string;
  prioritized_actions: { title: string; rationale: string; finding_ids: string[]; effort: string }[];
}
export interface Target { raw: string; kind: string; host: string; url?: string | null; port?: number | null; is_private: boolean }
export interface Scan {
  id: string; target: Target; status: "queued" | "running" | "done" | "failed"; started_at: string; finished_at?: string | null;
  reachable?: boolean | null; services: Service[]; plan?: ScanPlan | null; findings: Finding[]; narrative?: Narrative | null;
  risk_score: number; error?: string | null; options: Record<string, unknown>; created_by?: string | null;
}
export type SevCounts = Record<Severity, number>;
export interface ScanSummary {
  id: string; target: string; raw: string; started_at: string; finished_at?: string | null; status: Scan["status"];
  risk_score: number; findings: SevCounts; services: number; kev: number; roles: string[]; created_by?: string | null;
}
export interface Asset extends ScanSummary {
  host: string; history: { id: string; at: string; risk: number }[]; ports: { port: number; name: string }[];
}
export interface Overview {
  assets: number; scans: number; avg_risk: number; kev: number; severity: SevCounts;
  trend: { day: string; avg_risk: number; scans: number }[];
  top_assets: { host: string; risk: number; id: string; history: number[] }[];
  top_findings: { title: string; severity: Severity; count: number }[];
  top_services: { service: string; count: number }[];
  running: string[];
}
export interface Diff {
  baseline: boolean; previous_scan?: string; opened_ports?: number[]; closed_ports?: number[];
  new_findings?: string[]; resolved_findings?: string[]; risk_delta?: number;
}
export interface Comparison {
  a: ScanSummary; b: ScanSummary; opened: Service[]; closed: Service[];
  changed: { port: number; before: string; after: string }[];
  new_findings: Finding[]; resolved_findings: Finding[]; persisting: Finding[]; risk_delta: number;
}
export interface Schedule {
  id: string; target: string; interval_hours: number; options: Record<string, unknown>;
  next_run: string; last_scan_id?: string | null; enabled: boolean; created_by?: string | null;
}
export type Role = "admin" | "analyst" | "viewer";
export type RegistrationMode = "open" | "approval" | "closed";
export interface User {
  id: string; username: string; role: Role; active: boolean; created_at: string | null; last_login: string | null;
}
export interface AuthStatus { setup_required: boolean; registration: RegistrationMode; user: User | null }
export interface InstanceSettings { registration: RegistrationMode; default_role: Role; modes: RegistrationMode[] }
export interface AuditEntry { at: string; actor: string; action: string; detail: string }
export interface Indicator { id: string; title: string; weight: number; detail: string; attack: string[] }
export interface BinaryReport {
  filename: string; size: number; md5: string; sha1: string; sha256: string; file_type: string; imphash?: string | null;
  entropy: number; signed?: boolean | null; score: number; verdict: string; indicators: Indicator[];
  sections: { name: string; virtual_size: number; raw_size: number; entropy: number; flags: string; entry_point: boolean }[];
  imports: Record<string, string[]>; yara_matches: string[]; strings_of_interest: string[];
}
export interface SystemInfo {
  version: string; nmap: boolean; nvd_api_key: boolean; data_dir: string; checks: number;
  auth: { users: number; api_token: boolean; registration: RegistrationMode };
  ai: AIStatus;
}
export type AIState = "active" | "needs_key" | "sdk_missing" | "off";
export interface AIStatus { state: AIState; source: "environment" | "settings" | null; key_hint: string | null; model: string; sdk_installed: boolean }
export interface ApiToken { id: string; name: string; prefix: string; created_at: string; last_used: string | null }
export const del = <T>(path: string) => api<T>(path, { method: "DELETE" });
export interface CheckInfo { id: string; title: string; summary: string; active: boolean; roles: string[] }
export interface LearningRow { role: string; check_id: string; runs: number; hits: number }
export type ScanEvent =
  | { type: "stage"; stage: string; total?: number }
  | { type: "reachability"; reachable: boolean }
  | { type: "service"; service: Service }
  | { type: "plan"; plan: ScanPlan }
  | { type: "check_start"; check_id: string }
  | { type: "check_done"; check_id: string; findings: number }
  | { type: "check_error"; check_id: string; error: string }
  | { type: "finding"; finding: Finding }
  | { type: "done"; status: string; risk_score: number; error?: string | null };

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

export const onUnauthorized = { handler: () => {} };

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api${path}`, {
    credentials: "same-origin",
    ...init,
    headers: init?.body && !(init.body instanceof FormData) ? { "Content-Type": "application/json", ...init.headers } : init?.headers,
  });
  if (res.status === 401 && !path.startsWith("/auth")) onUnauthorized.handler();
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).detail ?? msg; } catch { /* not JSON */ }
    throw new ApiError(res.status, typeof msg === "string" ? msg : JSON.stringify(msg));
  }
  return res.json() as Promise<T>;
}

export const post = <T>(path: string, body: unknown) => api<T>(path, { method: "POST", body: JSON.stringify(body) });
export const patch = <T>(path: string, body: unknown) => api<T>(path, { method: "PATCH", body: JSON.stringify(body) });
export const put = <T>(path: string, body: unknown) => api<T>(path, { method: "PUT", body: JSON.stringify(body) });
