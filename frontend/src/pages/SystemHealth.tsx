import { useCallback, useEffect, useState, type ReactNode } from "react";
import { probe } from "../api";
import { Icon, type IconName } from "../components/icons";
import { Button, Card, CodeBlock, cx, ErrorBox, KeyValue, Notice, Page, RelTime, StatusBadge } from "../components/ui";
import { healthOf, useSystem, type Health } from "../context";
import { useApi, useNow } from "../hooks";
import type { Readiness, ZapHealth } from "../types";

type ProbeResult<T> = { status: number; body: T | null; ms: number; at: number };

const STATE: Record<Health, { label: string; icon: IconName; cls: string; text: string }> = {
  healthy: { label: "Healthy", icon: "checkCircle", cls: "bg-success/10 border-success/30", text: "text-success" },
  degraded: { label: "Degraded", icon: "alert", cls: "bg-warning/10 border-warning/30", text: "text-warning" },
  unavailable: { label: "Unavailable", icon: "xCircle", cls: "bg-danger/10 border-danger/30", text: "text-danger" },
  unknown: { label: "Unknown", icon: "clock", cls: "bg-surface-2 border-line", text: "text-fg-subtle" },
};

function StateTile({ state, title, children }: { state: Health; title: string; children?: ReactNode }) {
  const s = STATE[state];
  return (
    <div className={cx("rounded-2xl border p-4", s.cls)}>
      <div className="flex items-center gap-2 text-[13px] font-medium text-fg-muted"><Icon name={s.icon} className={cx("size-4", s.text)} />{title}</div>
      <div className={cx("mt-1 text-xl font-semibold", s.text)}>{s.label}</div>
      {children && <div className="mt-1 text-[12.5px] text-fg-muted">{children}</div>}
    </div>
  );
}

function Dependency({ icon, name, state, detail, role }: { icon: IconName; name: string; state: Health; detail: string; role: string }) {
  const s = STATE[state];
  return (
    <li className="flex items-start gap-3 py-3">
      <span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-fg/[0.06] text-fg-muted"><Icon name={icon} className="size-5" /></span>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold text-fg">{name}</span>
          <span className={cx("inline-flex items-center gap-1 text-[12.5px] font-medium", s.text)}><Icon name={s.icon} className="size-3.5" />{s.label}</span>
        </div>
        <div className="text-[13px] text-fg-muted">{detail}</div>
        <div className="text-[12px] text-fg-subtle">{role}</div>
      </div>
    </li>
  );
}

export default function SystemHealth() {
  const system = useSystem();
  const [live, setLive] = useState<ProbeResult<{ status: string }> | null>(null);
  const [ready, setReady] = useState<ProbeResult<Readiness> | null>(null);
  const [busy, setBusy] = useState(false);
  const zap = useApi<ZapHealth>("/api/v1/zap/health", 30000);
  useNow(5000);

  const check = useCallback(async () => {
    setBusy(true);
    try {
      const [l, r] = await Promise.all([probe<{ status: string }>("/health"), probe<Readiness>("/ready")]);
      setLive({ ...l, at: Date.now() });
      setReady({ ...r, at: Date.now() });
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void check();
    const id = window.setInterval(() => { if (document.visibilityState === "visible") void check(); }, 15000);
    return () => window.clearInterval(id);
  }, [check]);

  const isLive = live ? live.status === 200 : null;
  const readiness = ready?.body && typeof ready.body === "object" && "ready" in ready.body ? ready.body : null;
  const overall = healthOf(isLive, readiness);
  const livenessState: Health = isLive === null ? "unknown" : isLive ? "healthy" : "unavailable";
  const readinessState: Health = !ready ? "unknown" : ready.status === 0 ? "unavailable" : readiness ? (readiness.ready ? "healthy" : "degraded") : "unknown";
  const c = readiness?.checks;

  return (
    <Page title="System Health" subtitle="Liveness says whether the API process answers. Readiness says whether the dependencies it needs are ready. Checked every 15 seconds while this page is open."
      actions={<Button icon="refresh" busy={busy} onClick={() => { void check(); zap.reload(); system.refresh(); }}>Check now</Button>}>
      <div className="grid gap-3 md:grid-cols-3">
        <StateTile state={overall} title="Overall">
          {overall === "degraded" && readiness?.ready ? "Ready, but Ollama did not answer: agents cannot run." : overall === "degraded" ? "The API answers but a required dependency is not ready." : null}
        </StateTile>
        <StateTile state={livenessState} title="Liveness · GET /health">
          {live ? <>HTTP {live.status || "no answer"} · {Math.round(live.ms)} ms · <RelTime value={new Date(live.at).toISOString()} /></> : "checking…"}
        </StateTile>
        <StateTile state={readinessState} title="Readiness · GET /ready">
          {ready ? <>HTTP {ready.status || "no answer"} · {Math.round(ready.ms)} ms · <RelTime value={new Date(ready.at).toISOString()} /></> : "checking…"}
        </StateTile>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Dependencies" icon="server" className="xl:col-span-2" subtitle="As reported by GET /ready">
          {!ready ? <p className="text-sm text-fg-subtle">Checking…</p> : !readiness ? (
            <Notice tone="red" title="No readiness answer">{ready.status === 0 ? "The API could not be reached." : `The API answered HTTP ${ready.status} without readiness details.`}</Notice>
          ) : (
            <ul className="divide-y divide-line">
              <Dependency icon="database" name="PostgreSQL" state={c?.database ? "healthy" : "unavailable"} detail={c?.database ? "Connection ping succeeded" : "Ping failed"} role="Required for readiness: scans, results and the audit journal." />
              <Dependency icon="bolt" name="OWASP ZAP" state={c?.zap ? "healthy" : "unavailable"} detail={c?.zap ? `Reachable${c.zap_mode ? ` · ${c.zap_mode} mode` : ""}` : "Not reachable"} role="Required for readiness: passive scans and the lab proxy." />
              <Dependency icon="sparkles" name="Ollama" state={c?.ollama ? "healthy" : "degraded"} detail={c?.ollama ? `Version ${String(c.ollama)}` : "Did not answer"} role="Serves the local model used by the seven agents (not part of readiness)." />
            </ul>
          )}
        </Card>
        <Card title="OWASP ZAP details" icon="bolt" subtitle="GET /api/v1/zap/health">
          {zap.error ? <ErrorBox error={zap.error} onRetry={zap.reload} /> : !zap.data ? <p className="text-sm text-fg-subtle">Checking…</p> : (
            <KeyValue rows={[
              ["Reachable", <StatusBadge key="r" status={zap.data.reachable ? "succeeded" : "failed"} label={zap.data.reachable ? "Reachable" : "Unreachable"} />],
              ["Version", zap.data.version ?? "—"],
              ["Mode", String(zap.data.mode ?? "—")],
              ["Safe mode", zap.data.safe_mode == null ? "—" : zap.data.safe_mode ? "on" : "off"],
              ["Passive scan only in scope", zap.data.passive_scan_only_in_scope == null ? "—" : String(zap.data.passive_scan_only_in_scope)],
              ["Records to scan", String(zap.data.records_to_scan ?? "—")],
              ...(zap.data.error ? [["Error", String(zap.data.error)] as [string, string]] : []),
            ]} />
          )}
        </Card>
      </div>

      {ready?.body != null && (
        <Card title="Raw readiness answer" icon="code">
          <CodeBlock label={`GET /ready · HTTP ${ready.status}`}>{JSON.stringify(ready.body, null, 2)}</CodeBlock>
        </Card>
      )}
    </Page>
  );
}
