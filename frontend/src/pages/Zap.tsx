import { useMemo, useState } from "react";
import { api, enc } from "../api";
import { CountBars } from "../components/charts";
import { Icon } from "../components/icons";
import { useToast } from "../components/overlay";
import { TargetPicker, useSelectedTarget } from "../components/pickers";
import {
  Badge, Button, Card, CodeBlock, cx, Disclosure, Empty, ErrorBox, inputClass, KeyValue, Loading, Mono, Notice, Page, Segmented, StatusBadge, Table, Td, type Tone,
} from "../components/ui";
import { useMe } from "../context";
import { fmtDateLong, fmtDuration, fmtRelative } from "../format";
import { useAction, useApi } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { Target, ZapAlert, ZapHealth, ZapRun, ZapRunSummary, ZapTargetStatus } from "../types";

const DEFAULT_PATHS: Record<string, string> = {
  "library-lab": "/api/books\n/api/books?search=dune\n/api/books?limit=10000\n/api/members/1\n/api/admin/reports",
  "juice-shop": "/\n/rest/languages\n/rest/products/search?q=apple\n/api/Products/1\n/ftp\n/robots.txt",
  dvwa: "/login.php\n/index.php",
};
const MAX_PATHS = 50;
const RISK_ORDER = ["high", "medium", "low", "informational"];
const RISK_TONE: Record<string, Tone> = { high: "red", medium: "amber", low: "blue", informational: "gray" };

function AlertRow({ a }: { a: ZapAlert }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="flex w-full flex-wrap items-center gap-x-3 gap-y-1 px-5 py-2.5 text-left transition hover:bg-fg/[0.03]">
        <Badge tone={RISK_TONE[a.risk] ?? "gray"}>{a.risk}</Badge>
        <span className="min-w-0 flex-1 basis-56"><span className="block font-medium text-fg">{a.name}</span>
          <span className="block font-mono text-[12px] break-all text-fg-subtle">{a.method} {a.path}{a.param ? ` · ${a.param}` : ""}</span></span>
        <span className="text-[12.5px] text-fg-muted">{a.confidence} confidence</span>
        {a.cwe_id != null && <Badge>CWE-{a.cwe_id}</Badge>}
        <span className="w-10 text-right text-[12.5px] text-fg-subtle tabular-nums" title="occurrences">×{a.occurrences}</span>
        <Icon name="chevronDown" className={cx("size-4 text-fg-subtle transition", open && "rotate-180")} />
      </button>
      {open && (
        <div className="space-y-3 border-t border-line bg-surface-2/40 px-5 py-3 text-[13.5px]">
          <KeyValue rows={[["Alert ref", <Mono key="r">{a.alert_ref}</Mono>], ["Plugin", a.plugin_id ?? "—"], ["CWE / WASC", `${a.cwe_id ?? "—"} / ${a.wasc_id ?? "—"}`]]} />
          {a.description && <p className="leading-relaxed text-fg-muted">{a.description}</p>}
          {a.solution && <p className="leading-relaxed"><span className="font-medium text-fg">Solution: </span><span className="text-fg-muted">{a.solution}</span></p>}
          {a.evidence_snippet && <CodeBlock label="Evidence excerpt" collapsedLines={8}>{a.evidence_snippet}</CodeBlock>}
        </div>
      )}
    </li>
  );
}

function RunDetail({ targetId, runId }: { targetId: string; runId: string }) {
  const { data, error, reload } = useApi<ZapRun>(`/api/v1/zap/targets/${enc(targetId)}/runs/${enc(runId)}`);
  const [risk, setRisk] = useState("all");
  const alerts = useMemo(() => (data?.alerts ?? []).filter((a) => risk === "all" || a.risk === risk)
    .sort((a, b) => RISK_ORDER.indexOf(a.risk) - RISK_ORDER.indexOf(b.risk)), [data, risk]);
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return <Card><Loading rows={4} /></Card>;
  const byRisk = RISK_ORDER.map((r) => ({ label: r, value: data.alerts.filter((a) => a.risk === r).length }));
  return (
    <>
      <Card title={<span className="flex flex-wrap items-center gap-2">Run <Mono>{data.run_id}</Mono><Badge tone="cyan">{data.kind}</Badge></span>}
        subtitle={`${fmtDateLong(data.started_at)} · ${fmtDuration(data.duration_s)}`} icon="radar">
        <div className="grid gap-5 lg:grid-cols-3">
          <KeyValue rows={[["Requested", String(data.requested)], ["Sent through ZAP", String(data.sent)], ["Refused by policy", String(data.refused)], ["Failed", String(data.failed)], ["Alerts (normalized)", String(data.alerts.length)]]} />
          <div className="lg:col-span-2"><CountBars label="ZAP alerts by risk" rows={byRisk} series="zap" /></div>
        </div>
      </Card>
      <section className="rounded-2xl border border-line bg-surface shadow-card">
        <header className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3">
          <h2 className="mr-auto text-[15px] font-semibold text-fg">Alerts</h2>
          <Segmented label="Risk" value={risk} onChange={setRisk} options={[{ value: "all", label: "All", count: data.alerts.length }, ...RISK_ORDER.map((r) => ({ value: r, label: r, count: byRisk.find((x) => x.label === r)?.value }))]} />
        </header>
        {alerts.length ? <ul className="divide-y divide-line">{alerts.map((a) => <AlertRow key={a.alert_ref} a={a} />)}</ul>
          : <div className="p-5"><Empty icon="checkCircle">{data.alerts.length ? "No alert at this risk level." : "ZAP raised no alert in this run."}</Empty></div>}
      </section>
      <Disclosure title={`Observed requests (${data.observations.length})`} icon="eye">
        <Table head={["Item", "Outcome", "HTTP", "Rule"]} dense>
          {data.observations.map((o, i) => (
            <tr key={i}><Td><Mono className="break-all">{o.item}</Mono></Td><Td><StatusBadge status={o.outcome} /></Td><Td>{o.status_code ?? "—"}</Td><Td><Mono>{o.rule ?? ""}</Mono></Td></tr>
          ))}
        </Table>
      </Disclosure>
    </>
  );
}

function TargetStatus({ targetId }: { targetId: string }) {
  const { data, error, reload, loading } = useApi<ZapTargetStatus>(`/api/v1/zap/targets/${enc(targetId)}/status`);
  return (
    <Card title="Live ZAP state for this target" icon="pulse" actions={<Button size="sm" tone="ghost" icon="refresh" busy={loading} onClick={reload}>Refresh</Button>}>
      {error ? <ErrorBox error={error} onRetry={reload} /> : !data ? <Loading rows={3} /> : (
        <div className="space-y-3">
          <KeyValue rows={[
            ["Mode", data.mode ?? "—"],
            ["Passive records to scan", data.passive_records_to_scan == null ? "—" : String(data.passive_records_to_scan)],
            ["Passive scan only in scope", data.passive_scan_only_in_scope == null ? "—" : data.passive_scan_only_in_scope ? "yes" : "no"],
            ["Alerts for target (in ZAP)", data.alerts_for_target == null ? "—" : String(data.alerts_for_target)],
            ["Active scans", String(data.active_scans?.length ?? 0)],
            ["Spider scans", String(data.spider_scans?.length ?? 0)],
          ]} />
          <Disclosure title="Raw status" icon="code"><CodeBlock>{JSON.stringify(data, null, 2)}</CodeBlock></Disclosure>
        </div>
      )}
    </Card>
  );
}

export default function Zap() {
  const me = useMe();
  const toast = useToast();
  const { query } = useLocation();
  const targetId = useSelectedTarget();
  const health = useApi<ZapHealth>("/api/v1/zap/health", 30000);
  const runs = useApi<ZapRunSummary[]>(targetId ? `/api/v1/zap/targets/${enc(targetId)}/runs` : null);
  const runId = query.get("run") ?? runs.data?.[0]?.run_id ?? null;
  const [paths, setPaths] = useState<string | null>(null);
  const text = paths ?? DEFAULT_PATHS[targetId ?? ""] ?? "/";
  const lines = text.split("\n").map((s) => s.trim()).filter(Boolean);
  const scan = useAction(async () => {
    const result = await api<{ run_id: string; alerts?: { alerts?: unknown[] } }>(`/api/v1/zap/targets/${enc(targetId!)}/passive-scan`, {
      json: { paths: lines.slice(0, MAX_PATHS), fresh_session: true },
    });
    toast({ tone: "success", title: "Passive scan finished", description: `Run ${result.run_id} stored.` });
    runs.reload();
    setQuery("run", result.run_id);
  });
  const h = health.data;

  return (
    <Page title="OWASP ZAP"
      subtitle="The baseline scanner the agents are compared with. ZAP runs inside the isolated lab in safe mode, with contexts restricted to the registered targets.">
      <div className="grid items-start gap-4 lg:grid-cols-3">
        <Card title="ZAP status" icon="server">
          {health.error ? <ErrorBox error={health.error} onRetry={health.reload} /> : !h ? <Loading /> : (
            <div className="space-y-3">
              <div className="flex items-center gap-3">
                <span className={cx("flex size-10 items-center justify-center rounded-full", h.reachable ? "bg-success/12 text-success" : "bg-danger/12 text-danger")}><Icon name={h.reachable ? "checkCircle" : "xCircle"} className="size-5" /></span>
                <div><div className="font-semibold text-fg">{h.reachable ? "Reachable" : "Unreachable"}</div><div className="text-[12.5px] text-fg-subtle">read {fmtRelative(health.updatedAt ?? Date.now())}</div></div>
              </div>
              <KeyValue rows={[
                ["Version", h.version ?? "—"],
                ["Mode", <span key="m" className="inline-flex items-center gap-2">{String(h.mode ?? "—")}{h.safe_mode != null && (h.safe_mode ? <Badge tone="green">safe</Badge> : <Badge tone="red">not safe</Badge>)}</span>],
                ["Passive scan in scope only", h.passive_scan_only_in_scope == null ? "—" : String(h.passive_scan_only_in_scope)],
                ["Records to scan", h.records_to_scan == null ? "—" : String(h.records_to_scan)],
                ...(h.error ? [["Error", String(h.error)] as [string, string]] : []),
              ]} />
            </div>
          )}
        </Card>

        <Card title="Passive scan" icon="eye" className="lg:col-span-2" subtitle="Sends the listed read-only requests through ZAP's proxy, after the same scope checks as the agents, and stores ZAP's normalized alerts">
          <div className="space-y-3">
            <TargetPicker filter={(t: Target) => t.execution_mode === "lab"} label="Lab target" />
            <label className="block">
              <span className="mb-1.5 flex items-center justify-between text-[13px] font-medium text-fg">Paths to observe <span className={cx("font-normal tabular-nums", lines.length > MAX_PATHS ? "text-danger" : "text-fg-subtle")}>{lines.length}/{MAX_PATHS}</span></span>
              <textarea className={cx(inputClass, "h-36 py-2 font-mono text-[12.5px]")} value={text} onChange={(e) => setPaths(e.target.value)} spellCheck={false} />
            </label>
            <p className="text-[12.5px] text-fg-subtle">One path per line, relative to the target's registered base URL. Only the first {MAX_PATHS} are sent. Each run starts a fresh ZAP session, so its alerts come from this run only. Avoid running it while an approved lab scan executes: both use ZAP's proxy.</p>
            <ErrorBox error={scan.error} />
            {me.can_start_scans ? (
              <Button tone="primary" icon="play" busy={scan.busy} disabled={!targetId || !lines.length} onClick={() => void scan.run()}>{scan.busy ? "Scanning… (up to 2 min)" : "Run passive scan"}</Button>
            ) : <Notice tone="gray" icon="lock">Your role ({me.role}) can view ZAP results but not start scans.</Notice>}
          </div>
        </Card>
      </div>

      <Notice tone="blue" icon="info" title="Passive and active scanning">
        A passive scan only observes ordinary requests and responses. Active scanning (ZAP sending its own attack payloads) is disabled unless a separately reviewed configuration is pinned; it is not available from this interface.
      </Notice>

      {targetId && <TargetStatus key={targetId} targetId={targetId} />}

      <Card title={`Runs for ${targetId ?? "…"}`} icon="layers" padded={false}>
        {runs.error ? <div className="p-5"><ErrorBox error={runs.error} onRetry={runs.reload} /></div>
          : !runs.data ? <div className="p-5"><Loading rows={3} /></div>
            : !runs.data.length ? <div className="p-5"><Empty icon="radar">No ZAP run stored for this target yet.</Empty></div> : (
              <ul className="divide-y divide-line">
                {runs.data.map((r) => (
                  <li key={r.run_id}>
                    <button type="button" onClick={() => setQuery("run", r.run_id)} aria-current={r.run_id === runId || undefined}
                      className={cx("flex w-full flex-wrap items-center gap-x-4 gap-y-1 px-5 py-2.5 text-left transition", r.run_id === runId ? "bg-accent-fg/[0.07]" : "hover:bg-fg/[0.03]")}>
                      <Mono className="min-w-0 flex-1 truncate text-fg">{r.run_id}</Mono>
                      <Badge tone="cyan">{r.kind}</Badge>
                      <span className="text-[12.5px] text-fg-muted">{fmtDateLong(r.started_at)}</span>
                      <span className="text-[12.5px] text-fg-subtle tabular-nums">{r.sent}/{r.requested} sent · {r.refused} refused · {r.failed} failed</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
      </Card>

      {targetId && runId && <RunDetail key={runId} targetId={targetId} runId={runId} />}
    </Page>
  );
}
