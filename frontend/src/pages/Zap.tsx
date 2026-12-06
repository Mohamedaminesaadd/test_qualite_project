import { Fragment, useState } from "react";
import { useMe } from "../App";
import { api, enc } from "../api";
import { CountBars } from "../components/charts";
import { TargetPicker, useSelectedTarget } from "../components/pickers";
import { Badge, Button, Card, Empty, ErrorBox, inputClass, KeyValue, Loading, Notice, Page, Pre, StatusBadge, Table, Td } from "../components/ui";
import { fmtDate, fmtDuration } from "../format";
import { useAction, useApi } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { Target, ZapHealth, ZapRun, ZapRunSummary } from "../types";

const DEFAULT_PATHS: Record<string, string> = {
  "library-lab": "/api/books\n/api/books?search=dune\n/api/books?limit=10000\n/api/members/1\n/api/admin/reports",
  "juice-shop": "/\n/rest/languages\n/rest/products/search?q=apple\n/api/Products/1\n/ftp\n/robots.txt",
  dvwa: "/login.php\n/index.php",
};
const RISK_ORDER = ["high", "medium", "low", "informational"];

function RunDetail({ targetId, runId }: { targetId: string; runId: string }) {
  const { data, error } = useApi<ZapRun>(`/api/v1/zap/targets/${enc(targetId)}/runs/${enc(runId)}`);
  const [open, setOpen] = useState<string | null>(null);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const byRisk = RISK_ORDER.map((r) => ({ label: r, value: data.alerts.filter((a) => a.risk === r).length }));
  return (
    <Card title={<>Run <code>{data.run_id}</code> <span className="text-sm font-normal text-zinc-500">{data.kind} · {fmtDate(data.started_at)} · {fmtDuration(data.duration_s)}</span></>}>
      <div className="grid gap-4 lg:grid-cols-3">
        <KeyValue rows={[["Requested", data.requested], ["Sent through ZAP", data.sent], ["Refused by policy", data.refused], ["Failed", data.failed], ["Alerts (normalized)", data.alerts.length]]} />
        <div className="lg:col-span-2"><CountBars rows={byRisk} color="#f47230" /></div>
      </div>
      <h3 className="mt-4 mb-1 text-sm font-semibold">Alerts</h3>
      {data.alerts.length ? (
        <Table head={["Ref", "Alert", "Risk", "Confidence", "CWE", "Plugin", "Endpoint", "Param", "×"]} dense>
          {data.alerts.map((a) => (
            <Fragment key={a.alert_ref}>
              <tr className="cursor-pointer hover:bg-zinc-50" onClick={() => setOpen(open === a.alert_ref ? null : a.alert_ref)}>
                <Td className="font-mono">{a.alert_ref}</Td>
                <Td className="font-medium text-blue-800">{a.name}</Td>
                <Td><Badge tone={a.risk === "high" ? "red" : a.risk === "medium" ? "amber" : a.risk === "low" ? "blue" : "gray"}>{a.risk}</Badge></Td>
                <Td>{a.confidence}</Td>
                <Td>{a.cwe_id ?? "—"}</Td>
                <Td className="font-mono">{a.plugin_id}</Td>
                <Td className="font-mono">{a.method} {a.path}</Td>
                <Td className="font-mono">{a.param ?? ""}</Td>
                <Td className="tabular-nums">{a.occurrences}</Td>
              </tr>
              {open === a.alert_ref && (
                <tr><Td colSpan={9}>
                  <div className="space-y-2 text-xs">
                    {a.description && <p>{a.description}</p>}
                    {a.solution && <p><strong>Solution:</strong> {a.solution}</p>}
                    {a.evidence_snippet && <Pre>{a.evidence_snippet}</Pre>}
                  </div>
                </Td></tr>
              )}
            </Fragment>
          ))}
        </Table>
      ) : <Empty>No alerts in this run.</Empty>}
      <h3 className="mt-4 mb-1 text-sm font-semibold">Observed requests</h3>
      <Table head={["Item", "Outcome", "HTTP", "Rule"]} dense>
        {data.observations.map((o, i) => (
          <tr key={i}><Td className="font-mono">{o.item}</Td><Td><StatusBadge status={o.outcome} /></Td><Td>{o.status_code ?? "—"}</Td><Td className="font-mono">{o.rule ?? ""}</Td></tr>
        ))}
      </Table>
    </Card>
  );
}

export default function Zap() {
  const me = useMe();
  const { query } = useLocation();
  const targetId = useSelectedTarget();
  const health = useApi<ZapHealth>("/api/v1/zap/health", 30000);
  const runs = useApi<ZapRunSummary[]>(targetId ? `/api/v1/zap/targets/${enc(targetId)}/runs` : null);
  const runId = query.get("run") ?? runs.data?.[0]?.run_id ?? null;
  const [paths, setPaths] = useState<string | null>(null);
  const text = paths ?? DEFAULT_PATHS[targetId ?? ""] ?? "/";
  const scan = useAction(async () => {
    const result = await api<{ run_id: string }>(`/api/v1/zap/targets/${enc(targetId!)}/passive-scan`, {
      json: { paths: text.split("\n").map((s) => s.trim()).filter(Boolean).slice(0, 50), fresh_session: true },
    });
    runs.reload();
    setQuery("run", result.run_id);
  });

  return (
    <Page title="OWASP ZAP Results"
      subtitle="ZAP runs inside the isolated lab in safe mode, with contexts restricted to the registered targets. Passive scans send the listed read-only requests through ZAP's proxy (after the same scope checks as the agents) and store ZAP's normalized alerts. Active scanning is disabled unless a separately reviewed configuration is pinned.">
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="ZAP status">
          {health.error ? <ErrorBox error={health.error} /> : !health.data ? <Loading /> : (
            <KeyValue rows={[
              ["Reachable", health.data.reachable ? <StatusBadge key="r" status="succeeded" /> : <StatusBadge key="r" status="failed" />],
              ["Version", health.data.version ?? "—"],
              ["Mode", <span key="m">{String(health.data.mode ?? "—")} {health.data.safe_mode ? <Badge tone="green">safe</Badge> : <Badge tone="red">not safe</Badge>}</span>],
              ["Passive scan in scope only", String(health.data.passive_scan_only_in_scope ?? "—")],
              ["Records to scan", String(health.data.records_to_scan ?? "—")],
              ...(health.data.error ? [["Error", String(health.data.error)] as [string, string]] : []),
            ]} />
          )}
        </Card>
        <Card title="Passive scan" className="lg:col-span-2">
          <div className="space-y-3">
            <TargetPicker filter={(t: Target) => t.execution_mode === "lab"} />
            <textarea className={`${inputClass} h-32 font-mono text-xs`} value={text} onChange={(e) => setPaths(e.target.value)} spellCheck={false} aria-label="Paths to observe" />
            <p className="text-xs text-zinc-500">One path per line (max 50), relative to the target's registered base URL. Each run starts a fresh ZAP session so its alerts come from this run only. Do not run it while an approved lab scan is executing (both use ZAP's proxy).</p>
            <ErrorBox error={scan.error} />
            {me.can_start_scans ? (
              <Button tone="primary" disabled={scan.busy || !targetId} onClick={() => void scan.run()}>{scan.busy ? "Scanning… (up to 2 min)" : "Run passive scan"}</Button>
            ) : <Notice tone="gray">Your role ({me.role}) can view ZAP results but not start scans.</Notice>}
          </div>
        </Card>
      </div>
      <Card title={`Runs for ${targetId ?? "…"}`}>
        <ErrorBox error={runs.error} />
        {runs.data?.length ? (
          <Table head={["Run", "Kind", "Started", "Requested", "Sent", "Refused", "Failed"]} dense>
            {runs.data.map((r) => (
              <tr key={r.run_id} className={r.run_id === runId ? "bg-orange-50" : "cursor-pointer hover:bg-zinc-50"} onClick={() => setQuery("run", r.run_id)}>
                <Td className="font-mono">{r.run_id}</Td><Td>{r.kind}</Td><Td>{fmtDate(r.started_at)}</Td>
                <Td className="tabular-nums">{r.requested}</Td><Td className="tabular-nums">{r.sent}</Td><Td className="tabular-nums">{r.refused}</Td><Td className="tabular-nums">{r.failed}</Td>
              </tr>
            ))}
          </Table>
        ) : runs.data ? <Empty>No ZAP run stored for this target yet.</Empty> : <Loading />}
      </Card>
      {targetId && runId && <RunDetail targetId={targetId} runId={runId} />}
    </Page>
  );
}
