import { CountBars } from "../components/charts";
import { Card, Empty, ErrorBox, Loading, ModeBadge, Notice, Page, Stat, StatusBadge, Table, Td } from "../components/ui";
import { fmtDate, fmtDuration, sum } from "../format";
import { useApi } from "../hooks";
import { Link } from "../router";
import type { Dashboard as DashboardData, ZapHealth } from "../types";

const SEVERITIES = ["critical", "high", "medium", "low"];

export default function Dashboard() {
  const { data, error } = useApi<DashboardData>("/api/v1/dashboard", 10000);
  const zap = useApi<ZapHealth>("/api/v1/zap/health", 30000);

  if (error) return <Page title="Dashboard"><ErrorBox error={error} /></Page>;
  if (!data) return <Page title="Dashboard"><Loading /></Page>;
  const lab = data.findings_by_severity.lab ?? {};
  const simulated = data.findings_by_severity.simulated ?? {};
  const agentRuns = sum(Object.values(data.agent_executions).map((a) => a.count));
  const agentSeconds = sum(Object.values(data.agent_executions).map((a) => a.total_seconds));

  return (
    <Page title="Dashboard" subtitle="State of the platform: registered lab targets, scans, the seven-agent workflow and OWASP ZAP. Everything shown is read from the database; simulated results are labelled.">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">
        <Stat label="Targets" value={data.targets} />
        <Stat label="Specifications" value={data.specifications} />
        <Stat label="Scans" value={data.scans.total} hint={`${data.scans.by_status.WAITING_FOR_APPROVAL ?? 0} awaiting approval`} />
        <Stat label="Agent runs" value={agentRuns} hint={fmtDuration(agentSeconds)} />
        <Stat label="LLM calls" value={data.llm_calls} />
        <Stat label="ZAP runs / alerts" value={`${data.zap.runs} / ${data.zap.alerts}`} />
      </div>

      {(data.scans.by_status.WAITING_FOR_APPROVAL ?? 0) > 0 && (
        <Notice>
          ⏸ {data.scans.by_status.WAITING_FOR_APPROVAL} scan(s) are waiting for a human decision before any test is executed.{" "}
          <Link className="font-medium underline" to="/scans">Review in Security Scans</Link>
        </Notice>
      )}

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Scans by status">
          <CountBars rows={Object.entries(data.scans.by_status).map(([label, value]) => ({ label: label.replaceAll("_", " ").toLowerCase(), value }))} />
        </Card>
        <Card title="Findings by severity (lab targets)">
          {sum(Object.values(lab)) ? (
            <CountBars rows={SEVERITIES.map((s) => ({ label: s, value: lab[s] ?? 0 }))} />
          ) : (
            <Empty>No findings from lab scans yet.</Empty>
          )}
          {sum(Object.values(simulated)) > 0 && (
            <p className="mt-3 text-xs text-red-800">
              ⚠ Plus {sum(Object.values(simulated))} SIMULATED finding(s) from the mock lab — demonstrations only, not experimental results.
            </p>
          )}
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Recent scans" className="lg:col-span-2">
          {data.recent_scans.length ? (
            <Table head={["Scan", "Target", "Mode", "Status", "Phase", "Created"]}>
              {data.recent_scans.map((s) => (
                <tr key={s.scan_id}>
                  <Td><Link className="font-mono text-xs text-blue-700 hover:underline" to={`/scans/${s.scan_id}`}>{s.scan_id}</Link></Td>
                  <Td>{s.target_id}</Td>
                  <Td><ModeBadge mode={s.execution_mode} /></Td>
                  <Td><StatusBadge status={s.status} /></Td>
                  <Td className="text-zinc-600">{s.phase}</Td>
                  <Td className="whitespace-nowrap text-zinc-600">{fmtDate(s.created_at)} · {s.created_by}</Td>
                </tr>
              ))}
            </Table>
          ) : (
            <Empty>No scans yet. <Link className="underline" to="/import">Import a specification</Link>, then start a scan.</Empty>
          )}
        </Card>
        <Card title="Services">
          <dl className="space-y-2 text-sm">
            <div className="flex justify-between gap-2"><dt className="text-zinc-500">OWASP ZAP</dt>
              <dd>{zap.data ? (zap.data.reachable ? <StatusBadge status="succeeded" /> : <StatusBadge status="failed" />) : zap.error ? <StatusBadge status="failed" /> : "…"}</dd></div>
            {zap.data?.version && <div className="flex justify-between gap-2"><dt className="text-zinc-500">ZAP version / mode</dt><dd>{zap.data.version} · {String(zap.data.mode)}</dd></div>}
            <div className="flex justify-between gap-2"><dt className="text-zinc-500">Audit events</dt><dd className="tabular-nums">{data.audit_events}</dd></div>
            {Object.entries(data.agent_executions).map(([status, a]) => (
              <div key={status} className="flex justify-between gap-2"><dt className="text-zinc-500">Agent runs {status}</dt><dd className="tabular-nums">{a.count} · {fmtDuration(a.total_seconds)}</dd></div>
            ))}
          </dl>
        </Card>
      </div>
    </Page>
  );
}
