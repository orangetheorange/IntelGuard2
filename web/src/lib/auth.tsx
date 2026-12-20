import { createContext, type ReactNode, useContext } from "react";
import type { Role, User } from "./api";

export interface AuthValue {
  user: User;
  refresh: () => Promise<void>;
  signOut: () => Promise<void>;
}

const AuthContext = createContext<AuthValue | null>(null);

export function AuthProvider({ value, children }: { value: AuthValue; children: ReactNode }) {
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthValue {
  const v = useContext(AuthContext);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}

/** What the signed-in user may do. The server enforces the same rules. */
export function usePermissions() {
  const { user } = useAuth();
  return { canWrite: user.role !== "viewer", isAdmin: user.role === "admin", role: user.role };
}

export const ROLE_LABEL: Record<Role, string> = { admin: "Admin", analyst: "Analyst", viewer: "Viewer" };
export const ROLE_TONE: Record<Role, string> = {
  admin: "border-accent/40 bg-accent/10 text-accent",
  analyst: "border-accent-2/40 bg-accent-2/10 text-accent-2",
  viewer: "border-ink-600 bg-ink-800 text-ink-400",
};

export function RoleBadge({ role }: { role: Role }) {
  return <span className={`inline-flex items-center rounded-md border px-1.5 py-0.5 text-[10.5px] font-medium uppercase tracking-wide ${ROLE_TONE[role]}`}>{ROLE_LABEL[role]}</span>;
}

export function ReadOnlyNotice({ what }: { what: string }) {
  return (
    <div className="card card-pad mx-auto mt-10 max-w-md text-center">
      <div className="text-base font-semibold">Read-only account</div>
      <p className="mt-2 text-sm leading-relaxed text-ink-400">
        Viewers can't {what}. Ask an administrator to make you an analyst.
      </p>
    </div>
  );
}
