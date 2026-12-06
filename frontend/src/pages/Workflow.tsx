import { useState } from "react";
import { enc } from "../api";
import { Icon } from "../components/icons";
import { InspectPanel } from "../components/inspect";
import { ScanContextBar, useSelectedScan } from "../components/pickers";
import { buildNodes, StageList, WorkflowGraph } from "../components/workflow";
import { Card, Empty, ErrorBox, LinkButton, Page, SimulatedBanner, Skeleton, StatusBadge } from "../components/ui";
import { useMe } from "../context";
import { fmtRelative } from "../format";
import { useApi, useNow } from "../hooks";
import type { AgentDefinition, Workflow as WorkflowData } from "../types";

const TERMINAL = new Set(["COMPLETED", "FAILED", "CANCELLED"]);

function Legend() {
  const item = "flex items-center gap-2.5 text-[13px] text-fg-muted";
  return (
    <div className="grid gap-x-6 gap-y-2.5 sm:grid-cols-2 xl:grid-cols-4">
      <span className={item}><span className="flex size-6 items-center justify-center rounded-full bg-fg/[0.07] text-[11px] font-bold text-fg">1</span>AI agent (CrewAI, local model)</span>
      <span className={item}><span className="flex size-6 items-center justify-center rounded-md border-2 border-dashed border-line-strong text-fg-subtle"><Icon name="shield" className="size-3.5" /></span>Deterministic code (not an agent)</span>
      <span className={item}><span className="inline-flex items-center gap-1 rounded-full border border-warning/50 px-2 py-0.5 text-[11.5px] font-semibold text-warning"><Icon name="user" className="size-3" />Human</span>Approval by a person, outside any LLM</span>
      <span className={item}><svg width="34" height="8" aria-hidden><line x1="0" y1="4" x2="34" y2="4" className="stroke-accent-fg edge-active" strokeWidth="2.25" /></svg>Active path</span>
    </div>
  );
}

export default function Workflow() {
  const me = useMe();
  const scanId = useSelectedScan();
  const catalog = useApi<AgentDefinition[]>("/api/v1/agents");
  const [poll, setPoll] = useState<number | false>(3000);
  const flow = useApi<WorkflowData>(scanId ? `/api/v1/scans/${enc(scanId)}/workflow` : null, poll);
  const wanted = flow.data ? (TERMINAL.has(flow.data.status) ? false : flow.data.status === "WAITING_FOR_APPROVAL" ? 10000 : 3000) : 3000;
  if (wanted !== poll) setPoll(wanted);
  const [selected, setSelected] = useState<string | null>(null);
  useNow(5000);

  const nodes = buildNodes(flow.data, catalog.data);
  const running = flow.data?.agents.filter((a) => a.status === "running") ?? [];

  return (
    <Page title="Agent Workflow"
      subtitle="How a scan moves through the seven AI agents and the deterministic security gates. Select any step to inspect it. The graph follows the backend's real state.">
      <ScanContextBar />

      <section className="flex flex-wrap items-center gap-4 rounded-2xl border border-accent-fg/20 bg-linear-to-r from-accent-fg/[0.08] to-purple/[0.06] px-5 py-4">
        <span className="flex size-10 items-center justify-center rounded-full bg-accent-fg/15 text-accent-fg"><Icon name="shieldCheck" className="size-5" /></span>
        <div className="min-w-0 flex-1">
          <div className="text-[15px] font-semibold text-fg">The LLM proposes. Deterministic code decides.</div>
          <div className="text-[13px] text-fg-muted">Agents only read data and return validated JSON. They cannot change the scope, the catalogue or the approval. The policy gate and the execution authorization are ordinary code, and nothing runs before a human signs the exact plan.</div>
        </div>
      </section>

      {flow.data && <SimulatedBanner show={flow.data.simulated} />}
      {flow.error && <ErrorBox error={flow.error} onRetry={flow.reload} />}
      {catalog.error && <ErrorBox error={catalog.error} onRetry={catalog.reload} />}

      <Card padded={false}
        title={<span className="flex flex-wrap items-center gap-2">Workflow graph {flow.data && <StatusBadge status={flow.data.status} />}</span>}
        subtitle={flow.data ? (poll ? `Live · refreshed ${fmtRelative(flow.updatedAt ?? Date.now())}` : `Finished · last read ${fmtRelative(flow.updatedAt ?? Date.now())}`) : scanId ? "Loading the scan's state…" : "No scan selected: showing the workflow structure only"}
        actions={scanId && <LinkButton size="sm" icon="radar" to={`/scans/${enc(scanId)}`}>Scan overview</LinkButton>}>
        <div className="space-y-4 p-4 pt-3 sm:p-5 sm:pt-3">
          {running.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {running.map((a) => (
                <span key={a.key} className="inline-flex items-center gap-2 rounded-full bg-accent-fg/10 px-3 py-1 text-[12.5px] font-medium text-accent-fg">
                  <span className="size-1.5 animate-breathe rounded-full bg-accent-fg" />{a.title}{a.current_task ? <span className="font-mono font-normal">· {a.current_task}</span> : null}
                </span>
              ))}
            </div>
          )}
          {!catalog.data && !catalog.error ? <Skeleton className="h-[420px] rounded-2xl lg:h-[560px]" /> : (
            <WorkflowGraph nodes={nodes} approvalStatus={flow.data?.approval.status} selected={selected} onSelect={setSelected} className="h-[420px] lg:h-[560px]" />
          )}
          <Legend />
        </div>
      </Card>

      <div className="grid items-start gap-4 xl:grid-cols-3">
        <Card title="Steps in order" icon="checklist" className="xl:col-span-2" subtitle="The same workflow as a list: a keyboard- and screen-reader-friendly view">
          <StageList nodes={nodes} onSelect={setSelected} selected={selected} />
        </Card>
        <Card title="Reading the statuses" icon="info">
          <ul className="space-y-2.5 text-[13px] text-fg-muted">
            <li className="flex items-start gap-2"><StatusBadge status="succeeded" /><span>The agent's runs finished and their output passed validation.</span></li>
            <li className="flex items-start gap-2"><StatusBadge status="running" /><span>Working now. With the local CPU model this can take minutes.</span></li>
            <li className="flex items-start gap-2"><StatusBadge status="waiting" /><span>Execution agents wait until a human decides.</span></li>
            <li className="flex items-start gap-2"><StatusBadge status="skipped" /><span>The stage completed without this agent (e.g. the deterministic runner replaced the executor).</span></li>
            <li className="flex items-start gap-2"><StatusBadge status="not_run" /><span>The scan ended before this step.</span></li>
            <li className="flex items-start gap-2"><StatusBadge status="failed" /><span>Too many failed runs, or a refusal. Open the step for the error.</span></li>
          </ul>
          {!scanId && (
            <div className="mt-4"><Empty icon="radar" action={me.can_start_scans && <LinkButton tone="primary" size="sm" icon="plus" to="/scans/new">New scan</LinkButton>}>Start a scan to watch the agents work.</Empty></div>
          )}
        </Card>
      </div>

      <InspectPanel node={nodes.find((n) => n.def.stage === selected) ?? null} nodes={nodes} flow={flow.data} scanId={scanId} onClose={() => setSelected(null)} />
    </Page>
  );
}
