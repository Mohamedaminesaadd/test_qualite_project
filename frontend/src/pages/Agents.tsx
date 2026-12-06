import { useEffect, useState } from "react";
import { ScanPicker, useSelectedScan } from "../components/pickers";
import { Card, Empty, ErrorBox, Loading, ModeBadge, Page, SimulatedBanner, StatusBadge, Table, Td } from "../components/ui";
import { AgentRow } from "../components/workflow";
import { fmtDate, fmtDuration } from "../format";
import { useApi } from "../hooks";
import type { AgentDefinition, AgentRun, Workflow } from "../types";

const LIVE = new Set(["PENDING", "RUNNING"]);

export default function Agents() {
  const scanId = useSelectedScan();
  const catalog = useApi<AgentDefinition[]>("/api/v1/agents");
  const flowPath = scanId ? `/api/v1/scans/${encodeURIComponent(scanId)}/workflow` : null;
  const [live, setLive] = useState(true);
  const poll = live ? 3000 : 15000; // fast while agents run; slow otherwise (approval by others)
  const flow = useApi<Workflow>(flowPath, poll);
  const runs = useApi<AgentRun[]>(scanId ? `/api/v1/scans/${encodeURIComponent(scanId)}/agents` : null, poll);
  useEffect(() => {
    if (flow.data) setLive(LIVE.has(flow.data.status));
  }, [flow.data]);

  return (
    <Page title="AI Agent Monitoring"
      subtitle="The seven CrewAI agents of a scan: role, status, current task, start time, duration, output summary and errors. The page refreshes every 3 s while the scan runs; the backend never blocks on the agents (they run in the worker).">
      <div className="flex flex-wrap items-center gap-3">
        <ScanPicker />
        {flow.data && <><StatusBadge status={flow.data.status} /><ModeBadge mode={flow.data.execution_mode} /></>}
        {flow.loading && <span className="text-xs text-zinc-400">refreshing…</span>}
      </div>
      {flow.data && <SimulatedBanner show={flow.data.simulated} />}
      <ErrorBox error={flow.error} />

      {!scanId && <Empty>No scan selected.</Empty>}
      {scanId && !flow.data && !flow.error && <Loading />}
      {flow.data && (
        <div className="grid gap-3 xl:grid-cols-2">
          {flow.data.agents.map((a) => <AgentRow key={a.key} a={a} />)}
        </div>
      )}

      {runs.data && (
        <Card title={`Agent executions (${runs.data.length})`}>
          {runs.data.length ? (
            <Table head={["#", "Agent", "Stage / unit", "Status", "Started", "Duration", "LLM calls", "Tokens", "Model", "Error"]} dense>
              {runs.data.map((r) => (
                <tr key={r.id}>
                  <Td className="tabular-nums text-zinc-500">{r.id}</Td>
                  <Td className="font-medium">{r.agent_title}</Td>
                  <Td className="font-mono">{r.stage}{r.unit ? ` / ${r.unit}` : ""}</Td>
                  <Td><StatusBadge status={r.status} /></Td>
                  <Td className="whitespace-nowrap">{fmtDate(r.started_at)}</Td>
                  <Td className="tabular-nums">{fmtDuration(r.duration_s)}</Td>
                  <Td className="tabular-nums">{r.metrics.llm_calls ?? 0}</Td>
                  <Td className="tabular-nums">{(r.metrics.prompt_tokens ?? 0) + (r.metrics.completion_tokens ?? 0)}</Td>
                  <Td>{r.models.join(", ")}</Td>
                  <Td className="max-w-xs break-words text-red-800">{r.error_code ? `${r.error_code}: ${r.error_message ?? ""}` : ""}</Td>
                </tr>
              ))}
            </Table>
          ) : <Empty>No agent has run yet for this scan.</Empty>}
        </Card>
      )}

      <Card title="Agent definitions">
        {catalog.data ? (
          <div className="grid gap-3 md:grid-cols-2">
            {catalog.data.map((a) => (
              <div key={a.key} className="rounded-md border border-zinc-200 p-3 text-sm">
                <div className="font-semibold">{a.step}. {a.title}</div>
                <div className="text-xs text-zinc-500">{a.role} · stage <code>{a.stage}</code></div>
                {a.goal && <p className="mt-1 text-xs text-zinc-700">{a.goal}</p>}
              </div>
            ))}
          </div>
        ) : <Loading />}
        <p className="mt-3 text-xs text-zinc-500">Agents only read untrusted data and return validated JSON; they have no shell, no network tool and no way to change the scope, the catalogue or the approval. Last refreshed {fmtDate(new Date().toISOString())}.</p>
      </Card>
    </Page>
  );
}
