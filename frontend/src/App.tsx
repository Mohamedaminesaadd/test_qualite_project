import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, auth, onUnauthorized } from "./api";
import { Icon, Logo } from "./components/icons";
import { AppLayout, ThemeSwitcher } from "./components/layout";
import { ToastProvider } from "./components/overlay";
import { Button, Empty, ErrorBox, inputClass, LinkButton, Spinner } from "./components/ui";
import { MeContext, SessionProvider, useMe } from "./context";
import { navigate, useLocation } from "./router";
import { ThemeProvider } from "./theme";
import type { Me } from "./types";
import Agents from "./pages/Agents";
import Analysis from "./pages/Analysis";
import Approvals from "./pages/Approvals";
import AuditLog from "./pages/AuditLog";
import Comparison from "./pages/Comparison";
import Dashboard from "./pages/Dashboard";
import Evidence from "./pages/Evidence";
import Findings from "./pages/Findings";
import NewScan from "./pages/NewScan";
import OpenApiImport from "./pages/OpenApiImport";
import Reports from "./pages/Reports";
import ScanDetail from "./pages/ScanDetail";
import Scans from "./pages/Scans";
import Specifications from "./pages/Specifications";
import SystemHealth from "./pages/SystemHealth";
import Targets from "./pages/Targets";
import Workflow from "./pages/Workflow";
import Zap from "./pages/Zap";

export { useMe };

/** Old URLs keep working: they are mapped onto the reorganized pages. */
function Redirect({ to }: { to: string }) {
  useEffect(() => navigate(to, true), [to]);
  return null;
}

function NotFound() {
  return (
    <div className="mx-auto max-w-xl px-6 py-24">
      <Empty icon="search" title="Page not found" action={<LinkButton to="/" tone="primary" icon="dashboard">Go to the dashboard</LinkButton>}>
        This address does not match any page of the platform.
      </Empty>
    </div>
  );
}

function route(path: string, search: string): ReactNode {
  if (path === "/scans/new") return <NewScan />;
  if (path.startsWith("/scans/")) return <ScanDetail key={path} scanId={decodeURIComponent(path.slice(7))} />;
  switch (path) {
    case "/": return <Dashboard />;
    case "/system": return <SystemHealth />;
    case "/targets": return <Targets />;
    case "/specifications": return <Specifications />;
    case "/specifications/import": return <OpenApiImport />;
    case "/import": return <Redirect to={`/specifications/import${search}`} />;
    case "/discovery": return <Redirect to={`/specifications${search}`} />;
    case "/scans": return <Scans />;
    case "/workflow": return <Workflow />;
    case "/agents": return <Agents />;
    case "/analysis": return <Analysis />;
    case "/approvals": return <Approvals />;
    case "/findings": return <Findings />;
    case "/evidence": return <Evidence />;
    case "/zap": return <Zap />;
    case "/comparison": return <Comparison />;
    case "/reports": return <Reports />;
    case "/audit": return <AuditLog />;
    default: return <NotFound />;
  }
}

function Login({ onLogin, error, notice }: { onLogin: (token: string) => void; error?: Error; notice?: string }) {
  const [token, setToken] = useState("");
  const [show, setShow] = useState(false);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (token.trim()) onLogin(token.trim());
  };
  return (
    <div className="relative flex min-h-dvh items-center justify-center px-5 py-10">
      <div className="absolute top-4 right-4"><ThemeSwitcher /></div>
      <form onSubmit={submit} className="w-full max-w-[420px] animate-enter rounded-[28px] border border-line bg-surface/80 p-8 shadow-pop backdrop-blur-xl">
        <Logo className="size-14" />
        <h1 className="mt-6 text-[28px] leading-tight font-semibold tracking-[-0.022em]">Sign in to AISec</h1>
        <p className="mt-2 text-[15px] leading-relaxed text-fg-muted">AI-assisted API security testing for authorized laboratory targets.</p>

        {notice && !error && (
          <div className="mt-5 flex items-start gap-2.5 rounded-2xl border border-warning/30 bg-warning/10 px-3.5 py-2.5 text-sm text-fg">
            <Icon name="clock" className="mt-0.5 size-4 text-warning" />{notice}
          </div>
        )}

        <label className="mt-6 block">
          <span className="text-[13px] font-medium text-fg">API token</span>
          <span className="relative mt-1.5 block">
            <Icon name="key" className="pointer-events-none absolute top-1/2 left-3.5 size-4 -translate-y-1/2 text-fg-subtle" />
            <input type={show ? "text" : "password"} autoComplete="off" spellCheck={false} autoFocus placeholder="aisec_…" value={token}
              onChange={(e) => setToken(e.target.value)} className={`${inputClass} h-12 rounded-2xl pr-12 pl-10 font-mono text-[14px]`} aria-label="API token" />
            <button type="button" onClick={() => setShow(!show)} aria-label={show ? "Hide token" : "Show token"} aria-pressed={show}
              className="absolute top-1/2 right-2 flex size-8 -translate-y-1/2 items-center justify-center rounded-full text-fg-subtle hover:bg-fg/[0.07] hover:text-fg">
              <Icon name="eye" className="size-4" />
            </button>
          </span>
        </label>

        <div className="mt-4"><ErrorBox error={error} /></div>
        <Button type="submit" tone="primary" size="lg" disabled={!token.trim()} className="mt-4 w-full">Sign in</Button>

        <div className="mt-6 space-y-2 border-t border-line pt-5 text-[13px] leading-relaxed text-fg-subtle">
          <p className="flex gap-2"><Icon name="lock" className="mt-0.5 size-3.5" />The token stays in this browser tab only (sessionStorage) and is sent as a bearer token to the platform API.</p>
          <p className="flex gap-2"><Icon name="users" className="mt-0.5 size-3.5" /><span>Tokens are issued by an administrator: <code className="text-fg-muted">make api-token USER=&lt;name&gt; ROLE=viewer|analyst|approver</code></span></p>
        </div>
      </form>
    </div>
  );
}

function Authenticated() {
  const { path } = useLocation();
  return <>{route(path, location.search)}</>;
}

export default function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<Error>();
  const [notice, setNotice] = useState<string>();
  const [checking, setChecking] = useState(Boolean(auth.get()));

  const check = () => {
    if (!auth.get()) return setChecking(false);
    setChecking(true);
    api<Me>("/api/v1/me")
      .then((value) => { setMe(value); setError(undefined); setNotice(undefined); })
      .catch((e: Error) => {
        auth.clear();
        setMe(null);
        setError(e instanceof ApiError && e.status === 401 ? new ApiError(401, e.code, "This token is not valid, has expired or was revoked.", e.requestId) : e);
      })
      .finally(() => setChecking(false));
  };
  useEffect(check, []);
  useEffect(() => onUnauthorized(() => {
    auth.clear();
    setMe(null);
    setNotice("Your session ended: the token expired or was revoked. Sign in again to continue.");
  }), []);

  const signOut = () => { auth.clear(); setMe(null); setError(undefined); setNotice(undefined); };

  let body: ReactNode;
  if (checking) {
    body = (
      <div className="flex min-h-dvh flex-col items-center justify-center gap-4 text-fg-muted">
        <Logo className="size-12" /><span className="flex items-center gap-2 text-sm"><Spinner />Connecting…</span>
      </div>
    );
  } else if (!me) {
    body = <Login error={error} notice={notice} onLogin={(t) => { auth.set(t); check(); }} />;
  } else {
    body = (
      <MeContext.Provider value={me}>
        <SessionProvider>
          <AppLayout onSignOut={signOut}><Authenticated /></AppLayout>
        </SessionProvider>
      </MeContext.Provider>
    );
  }
  return (
    <ThemeProvider>
      <ToastProvider>{body}</ToastProvider>
    </ThemeProvider>
  );
}
