// Detail panel for one workflow step: an agent or a deterministic gate. Only data returned by
// the API is shown; agent outputs are loaded on demand (GET .../agents?include_output=true).
import { useMemo, useState } from "react";
import { enc } from "../api";
import { fmtDateLong, fmtDuration, fmtInt, since } from "../format";
import { useApi, useNow } from "../hooks";
import { Link } from "../router";
import type { AgentRun, Analysis, Workflow } from "../types";
import { Icon } from "./icons";
import { Drawer } from "./overlay";
import { agentNumber, downstreamOf, nodeTitle, STAGE_BY_NAME, type GraphNode } from "./workflow";
import {
  Badge, Button, CategoryBadge, CodeBlock, CopyButton, Disclosure, Empty, ErrorBox, KeyValue, LinkButton, Loading, Mono, Notice, StatusBadge, Table, Td,
} from "./ui";

function DependencyList({ stages, nodes, label }: { stages: string[]; nodes: GraphNode[]; label: string }) {
  if (!stages.length) return <p className="text-sm text-fg-subtle">{label}: none</p>;
  return (
    <div>
      <div className="mb-1.5 text-[12px] font-medium tracking-wide text-fg-subtle uppercase">{label}</div>
      <ul className="space-y-1.5">
        {stages.map((s) => {
          const n = nodes.find((x) => x.def.stage === s);
          const def = STAGE_BY_NAME[s];
          return (
            <li key={s} className="flex flex-wrap items-center gap-2 text-sm">
              {def.agent ? <Badge tone="blue">Agent {agentNumber(def.agent)}</Badge> : <Badge>code</Badge>}
              <span className="text-fg">{n ? nodeTitle(n) : def.label}</span>
              {n?.status && <StatusBadge status={n.status} />}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function RunsTable({ runs }: { runs: AgentRun[] }) {
  if (!runs.length) return <Empty icon="cpu">This agent has not run for this scan yet.</Empty>;
  return (
    <Table head={["#", "Unit", "Status", "Started", "Duration", "LLM", "Tokens"]} dense>
      {runs.map((r) => (
        <tr key={r.id}>
          <Td className="text-fg-subtle tabular-nums">{r.id}</Td>
          <Td className="font-mono">{r.unit ?? "—"}</Td>
          <Td><StatusBadge status={r.status} />{r.error_code && <div className="mt-1 max-w-[16rem] text-[12px] text-danger"><code>{r.error_code}</code> {r.error_message}</div>}</Td>
          <Td className="whitespace-nowrap">{fmtDateLong(r.started_at)}</Td>
          <Td className="tabular-nums">{fmtDuration(r.duration_s)}</Td>
          <Td className="tabular-nums">{r.metrics.llm_calls ?? 0}</Td>
          <Td className="tabular-nums">{fmtInt((r.metrics.prompt_tokens ?? 0) + (r.metrics.completion_tokens ?? 0))}</Td>
        </tr>
      ))}
    </Table>
  );
}

function AgentOutputs({ scanId, agentKey }: { scanId: string; agentKey: string }) {
  const [load, setLoad] = useState(false);
  const runs = useApi<AgentRun[]>(load ? `/api/v1/scans/${enc(scanId)}/agents?include_output=true` : null);
  if (!load) {
    return (
      <div className="flex flex-wrap items-center gap-3">
        <Button size="sm" icon="code" onClick={() => setLoad(true)}>Load validated output</Button>
        <span className="text-[12.5px] text-fg-subtle">The structured output stored for each run of this agent.</span>
      </div>
    );
  }
  if (runs.error) return <ErrorBox error={runs.error} onRetry={runs.reload} />;
  if (!runs.data) return <Loading what="Loading agent outputs" />;
  const mine = runs.data.filter((r) => r.agent_key === agentKey && r.output);
  if (!mine.length) return <p className="text-sm text-fg-subtle">No stored output for this agent.</p>;
  return (
    <div className="space-y-3">
      {mine.map((r) => (
        <CodeBlock key={r.id} label={`run #${r.id}${r.unit ? ` · ${r.unit}` : ""}`}>{JSON.stringify(r.output, null, 2)}</CodeBlock>
      ))}
    </div>
  );
}

function PolicyDecisions({ scanId }: { scanId: string }) {
  const analysis = useApi<Analysis>(`/api/v1/scans/${enc(scanId)}/analysis`);
  if (analysis.error) return <ErrorBox error={analysis.error} onRetry={analysis.reload} />;
  if (!analysis.data) return <Loading />;
  const sc = analysis.data.scenarios;
  if (!sc.length) return <Empty icon="checklist">No test scenario has reached the policy gate yet.</Empty>;
  const allowed = sc.filter((s) => s.policy_allowed === true).length;
  const blocked = sc.filter((s) => s.policy_allowed === false).length;
  const pending = sc.length - allowed - blocked;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        <Badge tone="green"><Icon name="check" className="size-3.5" />{allowed} allowed</Badge>
        <Badge tone="red"><Icon name="close" className="size-3.5" />{blocked} blocked</Badge>
        {pending > 0 && <Badge>{pending} not evaluated</Badge>}
      </div>
      <Table head={["Test", "Endpoint", "Category", "Validator agent", "Policy decision"]} dense>
        {sc.map((s) => (
          <tr key={s.ref}>
            <Td className="font-mono">{s.ref}</Td>
            <Td className="font-mono">{s.endpoint_ref}</Td>
            <Td><CategoryBadge category={s.category} /></Td>
            <Td>{s.validation_status.replaceAll("_", " ")}</Td>
            <Td>{s.policy_allowed == null ? <span className="text-fg-subtle">—</span> : s.policy_allowed
              ? <Badge tone="green">allowed</Badge>
              : <Badge tone="red" title={s.rule_ids.join(", ")}>blocked{s.rule_ids.length ? ` · ${s.rule_ids.join(", ")}` : ""}</Badge>}</Td>
          </tr>
        ))}
      </Table>
    </div>
  );
}

export function InspectPanel({ node, nodes, flow, scanId, onClose }: {
  node: GraphNode | null;
  nodes: GraphNode[];
  flow?: Workflow;
  scanId: string | null;
  onClose: () => void;
}) {
  const open = Boolean(node);
  const agentKey = node?.def.agent ?? null;
  const runs = useApi<AgentRun[]>(open && scanId && agentKey ? `/api/v1/scans/${enc(scanId)}/agents` : null, node?.status === "running" ? 5000 : false);
  const mine = useMemo(() => (runs.data ?? []).filter((r) => r.agent_key === agentKey), [runs.data, agentKey]);
  useNow(1000, node?.status === "running");
  if (!node) return <Drawer open={false} onClose={onClose} title="">{null}</Drawer>;

  const def = node.def;
  const a = node.agent;
  const deps = def.dependsOn;
  const feeds = downstreamOf(def.stage).map((s) => s.stage);
  const title = def.agent ? `Agent ${agentNumber(def.agent)} · ${nodeTitle(node)}` : `Step ${def.step} · ${def.label}`;
  const subtitle = def.agent ? (a?.role ?? node.catalog?.role ?? "") : "Deterministic code — not an AI agent. The LLM proposes; this code decides.";

  return (
    <Drawer open={open} onClose={onClose} title={title} subtitle={subtitle}>
      <div className="space-y-4">
        {!scanId && <Notice tone="gray">Select a scan to see this step's execution state.</Notice>}

        {/* overview */}
        <section className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            {node.status && <StatusBadge status={node.status} />}
            <Badge>stage <code className="ml-1">{def.stage}</code></Badge>
            <Badge>workflow step {def.step}</Badge>
            {def.agent ? <Badge tone="blue">{def.flow} flow</Badge> : <Badge tone="violet"><Icon name="shield" className="size-3.5" />deterministic</Badge>}
          </div>
          {def.agent ? (
            node.catalog?.goal && <p className="text-[14px] leading-relaxed text-fg-muted"><span className="font-medium text-fg">Responsibility. </span>{node.catalog.goal}</p>
          ) : <p className="text-[14px] leading-relaxed text-fg-muted">{def.description}</p>}
          {a?.current_task && <Notice tone="blue" icon="cpu" title="Current task"><Mono>{a.current_task}</Mono></Notice>}
          {a?.output_summary && <Notice tone="gray" icon="checklist" title="Output summary">{a.output_summary}{a.stage_note ? ` · ${a.stage_note}` : ""}</Notice>}
          {a?.error && <Notice tone="red" title={`Error${a.error.code ? ` · ${a.error.code}` : ""}`}>{a.error.message ?? "No message recorded."}</Notice>}
          {node.gate?.error_code && <Notice tone="red" title="Stage error">{node.gate.error_code}</Notice>}
        </section>

        {/* execution details */}
        {(a || node.gate) && (
          <Disclosure title="Execution details" icon="clock" defaultOpen>
            {a ? (
              <KeyValue rows={[
                ["Scan", scanId ? <Link key="s" to={`/scans/${enc(scanId)}`} className="font-mono text-accent-fg hover:underline">{scanId}</Link> : "—"],
                ["Started", fmtDateLong(a.started_at)],
                ["Finished", fmtDateLong(a.finished_at)],
                ["Duration", a.status === "running" ? `${fmtDuration(since(a.started_at))} (running)` : fmtDuration(a.duration_s)],
                ["Runs", a.runs ? `${a.runs}${a.failed_runs ? ` (${a.failed_runs} failed)` : ""}` : "none yet"],
                ["LLM calls", fmtInt(a.llm_calls)],
                ["Tokens", a.llm_calls ? `${fmtInt(a.tokens.prompt)} in · ${fmtInt(a.tokens.completion)} out` : "—"],
                ["Models", a.models.length ? a.models.join(", ") : "—"],
              ]} />
            ) : node.gate && (
              <KeyValue rows={[
                ["Status", <StatusBadge key="s" status={node.gate.status} />],
                ["Started", fmtDateLong(node.gate.started_at)],
                ["Finished", fmtDateLong(node.gate.finished_at)],
                ["Duration", fmtDuration(node.gate.duration_s)],
                ["Note", node.gate.note ?? "—"],
                ["Error code", node.gate.error_code ?? "—"],
              ]} />
            )}
          </Disclosure>
        )}

        {/* deterministic enforcement detail */}
        {def.stage === "policy_gate" && scanId && (
          <Disclosure title="Policy evaluation of each test" icon="shield" defaultOpen>
            <PolicyDecisions scanId={scanId} />
            <p className="mt-3 text-[12.5px] text-fg-subtle">Payloads come only from the reviewed safe testing catalogue. The gate re-validates every scenario by code, whatever the validator agent said.</p>
          </Disclosure>
        )}
        {def.stage === "approval_request" && flow && (
          <Disclosure title="Approval request" icon="shieldCheck" defaultOpen>
            {flow.approval.request ? (
              <div className="space-y-3">
                <KeyValue rows={[
                  ["Approval", <StatusBadge key="a" status={flow.approval.status} />],
                  ["Plan hash", <span key="h" className="flex flex-wrap items-center gap-1"><Mono className="break-all">{flow.approval.request.plan_sha256}</Mono><CopyButton text={flow.approval.request.plan_sha256} /></span>],
                  ["Tests", `${flow.approval.request.test_refs.length} (${Object.entries(flow.approval.request.counts_by_priority).filter(([, n]) => n).map(([p, n]) => `${p}: ${n}`).join(", ")})`],
                  ["Categories", <span key="c" className="flex flex-wrap gap-1">{flow.approval.request.categories.map((c) => <CategoryBadge key={c} category={c} />)}</span>],
                  ["Endpoints", flow.approval.request.endpoints.join(", ")],
                  ["Requested", fmtDateLong(flow.approval.request.requested_at)],
                  ["Expires", fmtDateLong(flow.approval.request.expires_at)],
                  ...(flow.approval.decision ? [["Decision", `${flow.approval.decision.decision} by ${flow.approval.decision.approver} · ${fmtDateLong(flow.approval.decision.decided_at)}`] as [string, string]] : []),
                ]} />
                {scanId && <LinkButton to={`/approvals?scan=${enc(scanId)}`} icon="shieldCheck" size="sm">Open in the Approval Center</LinkButton>}
              </div>
            ) : <p className="text-sm text-fg-subtle">No approval has been requested for this scan.</p>}
          </Disclosure>
        )}
        {def.stage === "execution_authorization" && flow?.executor_fallback && (
          <Notice tone="gray" title="Executor fallback">The deterministic runner executed the approved tests ({flow.executor_fallback}).</Notice>
        )}

        {/* inputs and outputs */}
        <Disclosure title="Inputs and outputs" icon="layers" defaultOpen={Boolean(def.agent)}>
          <div className="space-y-4">
            <DependencyList label="Typed input built from" stages={deps} nodes={nodes} />
            {def.agent && scanId && (
              <div className="space-y-2">
                <div className="text-[12px] font-medium tracking-wide text-fg-subtle uppercase">Output</div>
                <AgentOutputs key={scanId + def.agent} scanId={scanId} agentKey={def.agent} />
              </div>
            )}
            <DependencyList label="Feeds" stages={feeds} nodes={nodes} />
          </div>
        </Disclosure>

        {/* runs = the recorded execution log of this agent */}
        {def.agent && scanId && (
          <Disclosure title="Executions and errors" icon="cpu" meta={runs.data ? `${mine.length} run(s)` : undefined} defaultOpen={Boolean(a?.failed_runs)}>
            {runs.error ? <ErrorBox error={runs.error} onRetry={runs.reload} /> : !runs.data ? <Loading /> : <RunsTable runs={mine} />}
            <p className="mt-3 text-[12.5px] text-fg-subtle">These are the executions recorded by the worker. Raw worker logs are not exposed by the API.</p>
          </Disclosure>
        )}
      </div>
    </Drawer>
  );
}
