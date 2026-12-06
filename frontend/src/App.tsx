import { createContext, useContext, useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, auth, onUnauthorized } from "./api";
import { Button, ErrorBox, inputClass } from "./components/ui";
import { Link, useLocation } from "./router";
import type { Me } from "./types";
import Agents from "./pages/Agents";
import Analysis from "./pages/Analysis";
import Comparison from "./pages/Comparison";
import Dashboard from "./pages/Dashboard";
import Discovery from "./pages/Discovery";
import Findings from "./pages/Findings";
import OpenApiImport from "./pages/OpenApiImport";
import Reports from "./pages/Reports";
import ScanDetail from "./pages/ScanDetail";
import Scans from "./pages/Scans";
import Targets from "./pages/Targets";
import Zap from "./pages/Zap";

const MeContext = createContext<Me | null>(null);
export const useMe = (): Me => useContext(MeContext)!;

const NAV: { to: string; label: string; icon: string }[] = [
  { to: "/", label: "Dashboard", icon: "▦" },
  { to: "/targets", label: "Target Management", icon: "◎" },
  { to: "/import", label: "OpenAPI Import", icon: "⇪" },
  { to: "/discovery", label: "API Discovery", icon: "⌕" },
  { to: "/agents", label: "AI Agent Monitoring", icon: "◈" },
  { to: "/analysis", label: "Security Analysis", icon: "⚑" },
  { to: "/scans", label: "Security Scans", icon: "▶" },
  { to: "/findings", label: "Vulnerability Findings", icon: "⚠" },
  { to: "/zap", label: "OWASP ZAP Results", icon: "⚡" },
  { to: "/comparison", label: "AI vs ZAP Comparison", icon: "⇄" },
  { to: "/reports", label: "Reports", icon: "▤" },
];

function route(path: string): ReactNode {
  if (path.startsWith("/scans/")) return <ScanDetail scanId={decodeURIComponent(path.slice(7))} />;
  switch (path) {
    case "/": return <Dashboard />;
    case "/targets": return <Targets />;
    case "/import": return <OpenApiImport />;
    case "/discovery": return <Discovery />;
    case "/agents": return <Agents />;
    case "/analysis": return <Analysis />;
    case "/scans": return <Scans />;
    case "/findings": return <Findings />;
    case "/zap": return <Zap />;
    case "/comparison": return <Comparison />;
    case "/reports": return <Reports />;
    default: return <div className="p-6 text-sm text-zinc-600">Page not found. <Link className="text-blue-700 underline" to="/">Dashboard</Link></div>;
  }
}

function Login({ onLogin, error }: { onLogin: (token: string) => void; error?: Error }) {
  const [token, setToken] = useState("");
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (token.trim()) onLogin(token.trim());
  };
  return (
    <div className="flex min-h-screen items-center justify-center p-6">
      <form onSubmit={submit} className="w-full max-w-md space-y-4 rounded-xl border border-zinc-200 bg-white p-6 shadow-sm">
        <div>
          <h1>AI-Assisted API Security Testing</h1>
          <p className="mt-1 text-sm text-zinc-600">Sign in with your API token. It is kept in this browser tab only (sessionStorage) and sent as a bearer token to the platform API.</p>
        </div>
        <input type="password" autoComplete="off" spellCheck={false} placeholder="aisec_…" value={token}
          onChange={(e) => setToken(e.target.value)} className={inputClass} aria-label="API token" />
        <ErrorBox error={error} />
        <Button type="submit" tone="primary" disabled={!token.trim()}>Sign in</Button>
        <p className="text-xs text-zinc-500">Tokens are issued by an administrator: <code>make api-token USER=&lt;name&gt; ROLE=viewer|analyst|approver</code>.</p>
      </form>
    </div>
  );
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<Error>();
  const [checking, setChecking] = useState(Boolean(auth.get()));
  const { path } = useLocation();

  const check = () => {
    if (!auth.get()) return setChecking(false);
    setChecking(true);
    api<Me>("/api/v1/me")
      .then((value) => { setMe(value); setError(undefined); })
      .catch((e: Error) => { auth.clear(); setMe(null); setError(e); })
      .finally(() => setChecking(false));
  };
  useEffect(check, []);
  useEffect(() => onUnauthorized(() => { auth.clear(); setMe(null); }), []);

  if (checking) return <p className="p-6 text-sm text-zinc-500">Connecting…</p>;
  if (!me) return <Login error={error} onLogin={(t) => { auth.set(t); check(); }} />;

  return (
    <MeContext.Provider value={me}>
      <div className="flex min-h-screen">
        <aside className="sticky top-0 flex h-screen w-60 shrink-0 flex-col bg-zinc-900 text-zinc-200">
          <div className="border-b border-zinc-800 px-4 py-4">
            <div className="text-sm font-semibold text-white">AISec Platform</div>
            <div className="text-xs text-zinc-400">AI-assisted API security testing</div>
          </div>
          <nav className="flex-1 overflow-y-auto py-2" aria-label="Main">
            {NAV.map((n) => {
              const active = n.to === "/" ? path === "/" : path === n.to || path.startsWith(n.to + "/");
              return (
                <Link key={n.to} to={n.to} aria-current={active ? "page" : undefined}
                  className={`flex items-center gap-2.5 px-4 py-2 text-sm ${active ? "bg-zinc-800 font-medium text-white" : "text-zinc-300 hover:bg-zinc-800/60 hover:text-white"}`}>
                  <span aria-hidden className="w-4 text-center text-zinc-400">{n.icon}</span>{n.label}
                </Link>
              );
            })}
          </nav>
          <div className="border-t border-zinc-800 px-4 py-3 text-xs">
            <div className="text-zinc-300">{me.username} <span className="text-zinc-500">· {me.role}</span></div>
            <button className="mt-1 text-zinc-400 underline hover:text-white" onClick={() => { auth.clear(); setMe(null); }}>Sign out</button>
          </div>
        </aside>
        <main className="min-w-0 flex-1">{route(path)}</main>
      </div>
    </MeContext.Provider>
  );
}
