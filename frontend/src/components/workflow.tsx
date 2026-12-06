// The seven-agent workflow of one scan: shared by Security Scans and AI Agent Monitoring.
import { Fragment } from "react";
import { Badge, StatusBadge, cx } from "./ui";
import { fmtDate, fmtDuration, since } from "../format";
import type { Workflow, WorkflowAgent } from "../types";

function duration(a: WorkflowAgent): string {
  if (a.status === "running") return `${fmtDuration(since(a.started_at))} (running)`;
  return fmtDuration(a.duration_s);
}

export function AgentRow({ a }: { a: WorkflowAgent }) {
  return (
    <div className={cx("rounded-lg border p-3", a.status === "running" ? "border-blue-300 bg-blue-50/40" : a.status === "failed" ? "border-red-200 bg-red-50/40" : "border-zinc-200 bg-white")}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="flex h-6 w-6 items-center justify-center rounded-full bg-zinc-900 text-xs font-semibold text-white">{a.step}</span>
            <span className="font-semibold">{a.title}</span>
            <StatusBadge status={a.status} />
            {a.runs > 1 && <Badge>{a.runs} runs{a.failed_runs ? `, ${a.failed_runs} failed` : ""}</Badge>}
          </div>
          {a.role && <div className="mt-0.5 text-xs text-zinc-500">{a.role} · stage <code>{a.stage}</code></div>}
        </div>
        <div className="text-right text-xs text-zinc-600">
          <div>started {fmtDate(a.started_at)}</div>
          <div>duration <span className="font-medium text-zinc-900">{duration(a)}</span></div>
        </div>
      </div>
      <dl className="mt-2 grid gap-x-4 gap-y-1 text-xs md:grid-cols-[max-content_1fr]">
        {a.current_task && (<><dt className="text-zinc-500">Current task</dt><dd className="font-mono text-blue-800">{a.current_task}</dd></>)}
        <dt className="text-zinc-500">Output</dt>
        <dd className="text-zinc-800">{a.output_summary ?? (a.status === "skipped" ? a.stage_note ?? "stage completed without this agent" : "—")}</dd>
        {(a.llm_calls > 0 || a.models.length > 0) && (
          <>
            <dt className="text-zinc-500">LLM</dt>
            <dd className="text-zinc-700">{a.llm_calls} calls · {a.tokens.prompt + a.tokens.completion} tokens ({a.tokens.prompt} in / {a.tokens.completion} out){a.models.length ? ` · ${a.models.join(", ")}` : ""}</dd>
          </>
        )}
        {a.error && (
          <>
            <dt className="text-red-700">Error</dt>
            <dd className="break-words text-red-800"><code>{a.error.code}</code> {a.error.message}</dd>
          </>
        )}
      </dl>
    </div>
  );
}

/** Steps 1-4 (planning), the deterministic gate + human approval, steps 5-7 (execution). */
export function WorkflowView({ flow }: { flow: Workflow }) {
  const planning = flow.agents.filter((a) => a.step <= 4);
  const execution = flow.agents.filter((a) => a.step > 4);
  const gate = flow.deterministic_steps;
  return (
    <div className="space-y-3">
      {planning.map((a) => <AgentRow key={a.key} a={a} />)}
      <div className="rounded-lg border-2 border-dashed border-amber-300 bg-amber-50/60 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="font-semibold">Deterministic policy gate and human approval</span>
          <StatusBadge status={flow.approval.status} />
        </div>
        <p className="mt-1 text-xs text-zinc-600">Ordinary code, not an agent: scope and authorization re-checked, every test validated against the safe catalogue, and nothing is executed until a human approver signs the exact plan (content hash).</p>
        <div className="mt-2 flex flex-wrap gap-2 text-xs">
          {gate.map((g) => (
            <Fragment key={g.stage}><span className="inline-flex items-center gap-1"><code>{g.stage}</code> <StatusBadge status={g.status} /></span></Fragment>
          ))}
        </div>
        {flow.approval.decision && (
          <p className="mt-2 text-xs text-zinc-700">Decision: <strong>{flow.approval.decision.decision}</strong> by {flow.approval.decision.approver} at {fmtDate(flow.approval.decision.decided_at)}{flow.approval.decision.comment ? ` — “${flow.approval.decision.comment}”` : ""}</p>
        )}
      </div>
      {execution.map((a) => <AgentRow key={a.key} a={a} />)}
      {flow.executor_fallback && <p className="text-xs text-zinc-600">Executor: deterministic runner used ({flow.executor_fallback}).</p>}
    </div>
  );
}
