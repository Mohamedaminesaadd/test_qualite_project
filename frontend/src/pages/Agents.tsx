import { useMemo, useState } from "react";
import { enc } from "../api";
import { Icon } from "../components/icons";
import { Drawer } from "../components/overlay";
import { ScanContextBar, useSelectedScan } from "../components/pickers";
import { agentNumber } from "../components/workflow";
import {
  Badge, Button, Card, CodeBlock, CopyButton, Disclosure, Empty, ErrorBox, KeyValue, LinkButton, Loading, Mono, Notice, Page, Segmented, Select, SimulatedBanner, Stat, StatusBadge,
} from "../components/ui";
import { fmtBytes, fmtDateLong, fmtDuration, fmtInt, humanize, shortHash, since, sum } from "../format";
import { useApi, useNow } from "../hooks";
import type { AgentDefinition, AgentRun, Scan } from "../types";

const LIVE = new Set(["PENDING", "RUNNING"]);

function RunOutput({ scanId, runId }: { scanId: string; runId: number }) {
  const [load, setLoad] = useState(false);
  const runs = useApi<AgentRun[]>(load ? `/api/v1/scans/${enc(scanId)}/agents?include_output=true` : null);
  if (!load) return <Button size="sm" icon="code" onClick={() => setLoad(true)}>Load validated output</Button>;
  if (runs.error) return <ErrorBox error={runs.error} onRetry={runs.reload} />;
  if (!runs.data) return <Loading rows={2} />;
  const run = runs.data.find((r) => r.id === runId);
  return run?.output ? <CodeBlock label={`run #${runId} output`}>{JSON.stringify(run.output, null, 2)}</CodeBlock> : <p className="text-sm text-fg-subtle">No output was stored for this run.</p>;
}

function RunDetail({ run, scanId }: { run: AgentRun; scanId: string }) {
  useNow(1000, run.status === "running");
  const metrics = Object.entries(run.metrics ?? {});
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-2"><StatusBadge status={run.status} /><Badge tone="blue">Agent {agentNumber(run.agent_key) || "?"}</Badge><Badge>stage <code className="ml-1">{run.stage ?? "—"}</code></Badge>{run.unit && <Badge>{run.unit}</Badge>}</div>
      {run.error_code && <Notice tone="red" title={run.error_code}>{run.error_message ?? "No message recorded."}</Notice>}
      <Disclosure title="Execution" icon="clock" defaultOpen>
        <KeyValue rows={[
          ["Started", fmtDateLong(run.started_at)],
          ["Finished", fmtDateLong(run.finished_at)],
          ["Duration", run.status === "running" ? `${fmtDuration(since(run.started_at))} (running)` : fmtDuration(run.duration_s)],
          ["Run id", run.run_id ? <Mono key="r">{run.run_id}</Mono> : "—"],
          ["Models", run.models.join(", ") || "—"],
        ]} />
      </Disclosure>
      <Disclosure title="Input" icon="layers" defaultOpen>
        <KeyValue rows={[
          ["Input size", fmtBytes(run.input_bytes)],
          ["Input SHA-256", run.input_sha256 ? <span key="h" className="inline-flex items-center gap-1"><Mono>{shortHash(run.input_sha256, 16)}</Mono><CopyButton text={run.input_sha256} /></span> : "—"],
        ]} />
        <p className="mt-2 text-[12.5px] text-fg-subtle">The API stores the size and hash of each agent input, not its content.</p>
      </Disclosure>
      <Disclosure title="Metrics" icon="gauge" defaultOpen={metrics.length > 0}>
        {metrics.length ? <KeyValue rows={metrics.map(([k, v]) => [humanize(k), typeof v === "number" ? fmtInt(v) : String(v)])} /> : <p className="text-sm text-fg-subtle">No metrics recorded.</p>}
      </Disclosure>
      <Disclosure title="Output" icon="code">
        <RunOutput scanId={scanId} runId={run.id} />
      </Disclosure>
      <LinkButton size="sm" icon="workflow" to={`/workflow?scan=${enc(scanId)}`}>See it in the workflow</LinkButton>
    </div>
  );
}

export default function Agents() {
  const scanId = useSelectedScan();
  const catalog = useApi<AgentDefinition[]>("/api/v1/agents");
  const scan = useApi<Scan>(scanId ? `/api/v1/scans/${enc(scanId)}` : null, 10000);
  const live = scan.data ? LIVE.has(scan.data.status) : true;
  const runs = useApi<AgentRun[]>(scanId ? `/api/v1/scans/${enc(scanId)}/agents` : null, live ? 3000 : false);
  const [agent, setAgent] = useState("");
  const [status, setStatus] = useState("all");
  const [openId, setOpenId] = useState<number | null>(null);
  useNow(1000, live);

  const all = runs.data ?? [];
  const shown = useMemo(() => all.filter((r) => (!agent || r.agent_key === agent) && (status === "all" || r.status === status)), [all, agent, status]);
  const open = all.find((r) => r.id === openId) ?? null;
  const statuses = [...new Set(all.map((r) => r.status))];

  return (
    <Page title="Agent Executions" subtitle="Every recorded run of the seven CrewAI agents for a scan, with duration, LLM usage and errors. Refreshed every 3 s while the scan runs; the agents run in the worker, never in an API request.">
      <ScanContextBar />
      <SimulatedBanner show={scan.data?.execution_mode === "simulated"} />
      {runs.error && <ErrorBox error={runs.error} onRetry={runs.reload} />}

      {scanId && runs.data && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Stat label="Runs" value={all.length} icon="cpu" hint={`${all.filter((r) => r.status === "running").length} running now`} />
          <Stat label="Failed runs" value={all.filter((r) => r.status === "failed").length} icon="xCircle" tone="red" hint="retried within limits" />
          <Stat label="Agent time" value={fmtDuration(sum(all.map((r) => r.duration_s ?? 0)))} icon="clock" tone="violet" />
          <Stat label="LLM calls" value={fmtInt(sum(all.map((r) => Number(r.metrics.llm_calls ?? 0))))} icon="sparkles" tone="cyan"
            hint={`${fmtInt(sum(all.map((r) => Number(r.metrics.prompt_tokens ?? 0) + Number(r.metrics.completion_tokens ?? 0))))} tokens`} />
        </div>
      )}

      {scanId && (
        <section className="rounded-2xl border border-line bg-surface shadow-card">
          <header className="flex flex-wrap items-center gap-3 border-b border-line px-5 py-3">
            <h2 className="mr-auto text-[15px] font-semibold text-fg">Runs {runs.data && <span className="font-normal text-fg-subtle">({shown.length})</span>}</h2>
            <Select label="Agent" value={agent} onChange={setAgent}>
              <option value="">All agents</option>
              {catalog.data?.map((a) => <option key={a.key} value={a.key}>{agentNumber(a.key)}. {a.title}</option>)}
            </Select>
            {statuses.length > 1 && <Segmented label="Status" value={status} onChange={setStatus} options={[{ value: "all", label: "All" }, ...statuses.map((s) => ({ value: s, label: humanize(s) }))]} />}
          </header>
          {!runs.data ? <div className="p-5"><Loading rows={4} /></div> : !shown.length ? (
            <div className="p-5"><Empty icon="cpu">{all.length ? "No run matches these filters." : "No agent has run yet for this scan."}</Empty></div>
          ) : (
            <ul className="divide-y divide-line">
              {shown.map((r) => (
                <li key={r.id}>
                  <button type="button" onClick={() => setOpenId(r.id)} className="flex w-full flex-wrap items-center gap-x-4 gap-y-1.5 px-5 py-3 text-left transition hover:bg-fg/[0.03]">
                    <span className="flex size-8 shrink-0 items-center justify-center rounded-full bg-fg/[0.07] text-[12px] font-bold text-fg">{agentNumber(r.agent_key) || "?"}</span>
                    <span className="min-w-0 flex-1 basis-56">
                      <span className="block truncate font-medium text-fg">{r.agent_title}</span>
                      <span className="block font-mono text-[12px] text-fg-subtle">#{r.id} · {r.stage}{r.unit ? ` / ${r.unit}` : ""}</span>
                    </span>
                    <StatusBadge status={r.status} />
                    <span className="w-28 text-[12.5px] text-fg-muted tabular-nums">{r.status === "running" ? fmtDuration(since(r.started_at)) : fmtDuration(r.duration_s)}</span>
                    <span className="hidden w-32 text-[12.5px] text-fg-subtle tabular-nums lg:block">{fmtInt(Number(r.metrics.llm_calls ?? 0))} calls · {fmtInt(Number(r.metrics.prompt_tokens ?? 0) + Number(r.metrics.completion_tokens ?? 0))} tok</span>
                    <span className="hidden w-40 text-[12.5px] text-fg-subtle xl:block">{fmtDateLong(r.started_at)}</span>
                    {r.error_code ? <span className="text-danger" title={`${r.error_code}: ${r.error_message ?? ""}`}><Icon name="alert" className="size-4" /></span> : <span className="w-4" />}
                    <Icon name="chevronRight" className="size-4 text-fg-subtle" />
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      <Card title="The seven agents" icon="sparkles" subtitle="Definitions from GET /api/v1/agents">
        {catalog.error ? <ErrorBox error={catalog.error} /> : !catalog.data ? <Loading /> : (
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {catalog.data.map((a) => (
              <div key={a.key} className="rounded-2xl border border-line bg-surface-2/50 p-4">
                <div className="flex items-center gap-2.5">
                  <span className="flex size-8 items-center justify-center rounded-full bg-accent-fg/12 text-[13px] font-bold text-accent-fg">{agentNumber(a.key)}</span>
                  <div className="min-w-0"><div className="truncate font-semibold text-fg">{a.title}</div><div className="text-[12px] text-fg-subtle">{a.role} · step {a.step}</div></div>
                </div>
                {a.goal && <p className="mt-2.5 line-clamp-4 text-[13px] leading-relaxed text-fg-muted" title={a.goal}>{a.goal}</p>}
              </div>
            ))}
          </div>
        )}
        <p className="mt-4 text-[12.5px] text-fg-subtle">Agents only read untrusted data and return validated JSON. They have no shell, no network tool, and no way to change the scope, the catalogue or the approval.</p>
      </Card>

      <Drawer open={Boolean(open)} onClose={() => setOpenId(null)} title={open ? `${open.agent_title}` : ""} subtitle={open ? `Run #${open.id}` : undefined}>
        {open && scanId && <RunDetail run={open} scanId={scanId} />}
      </Drawer>
    </Page>
  );
}
