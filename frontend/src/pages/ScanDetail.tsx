import { useState, type ReactNode } from "react";
import { api, enc } from "../api";
import { Icon, type IconName } from "../components/icons";
import { InspectPanel } from "../components/inspect";
import { ConfirmDialog, useToast } from "../components/overlay";
import { buildNodes, StageList } from "../components/workflow";
import {
  Badge, Button, Card, CategoryBadge, Disclosure, ErrorBox, KeyValue, LinkButton, Loading, ModeBadge, Mono, Notice, Page, RelTime, SimulatedBanner, StatusBadge, Table, Td,
} from "../components/ui";
import { useMe, usePendingApprovals } from "../context";
import { fmtDateLong, fmtDuration, humanize, plural, since } from "../format";
import { useAction, useApi, useNow } from "../hooks";
import { Link } from "../router";
import type { AgentDefinition, Scan, Workflow } from "../types";

const TERMINAL = new Set(["COMPLETED", "FAILED", "CANCELLED"]);

function ResultTile({ to, icon, label, value }: { to: string; icon: IconName; label: string; value?: number }) {
  return (
    <Link to={to} className="group flex items-center gap-3 rounded-2xl border border-line bg-surface-2/50 p-3 transition hover:border-line-strong hover:bg-surface-2">
      <span className="flex size-9 items-center justify-center rounded-xl bg-accent-fg/10 text-accent-fg"><Icon name={icon} className="size-[18px]" /></span>
      <span className="min-w-0 flex-1"><span className="block text-[12.5px] text-fg-subtle">{label}</span><span className="block text-lg leading-tight font-semibold text-fg tabular-nums">{value ?? "—"}</span></span>
      <Icon name="chevronRight" className="size-4 text-fg-subtle transition group-hover:translate-x-0.5" />
    </Link>
  );
}

export default function ScanDetail({ scanId }: { scanId: string }) {
  const me = useMe();
  const toast = useToast();
  const pending = usePendingApprovals();
  const [poll, setPoll] = useState<number | false>(3000);
  const scan = useApi<Scan>(`/api/v1/scans/${enc(scanId)}`, poll);
  const flow = useApi<Workflow>(`/api/v1/scans/${enc(scanId)}/workflow`, poll);
  const catalog = useApi<AgentDefinition[]>("/api/v1/agents");
  const [inspect, setInspect] = useState<string | null>(null);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const s = scan.data;
  const wanted = s ? (TERMINAL.has(s.status) ? false : s.status === "WAITING_FOR_APPROVAL" ? 10000 : 3000) : 3000;
  if (s && wanted !== poll) setPoll(wanted);
  useNow(1000, Boolean(s && !TERMINAL.has(s.status) && s.started_at));

  const cancel = useAction(async () => {
    const updated = await api<Scan>(`/api/v1/scans/${enc(scanId)}/cancel`, { method: "POST" });
    setConfirmCancel(false);
    toast({ tone: "success", title: "Cancellation requested", description: `The scan is now ${humanize(updated.status).toLowerCase()}${updated.status === "RUNNING" ? "; the worker stops before the next agent runs" : ""}.` });
    scan.reload(); flow.reload(); pending.reload();
  });

  const nodes = buildNodes(flow.data, catalog.data);
  const canCancel = s && me.can_start_scans && !TERMINAL.has(s.status) && (me.is_admin || me.username === s.created_by);
  const elapsed = s?.started_at ? fmtDuration(since(s.started_at, s.finished_at)) : "—";
  const req = s?.approval_request;

  return (
    <Page eyebrow="Security scan" title={<span className="font-mono text-[22px] sm:text-[26px]">{scanId}</span>}
      subtitle={s ? <>Target <Link to={`/targets?target=${enc(s.target_id)}`} className="font-medium text-fg hover:underline">{s.target_id}</Link> · specification <Link to={`/specifications?spec=${s.specification_id}`} className="font-medium text-fg hover:underline">#{s.specification_id}</Link> · started by {s.created_by} <RelTime value={s.created_at} /></> : undefined}
      actions={s && <>
        <LinkButton to={`/workflow?scan=${enc(scanId)}`} icon="workflow">Workflow</LinkButton>
        {canCancel && <Button tone="danger" icon="stop" disabled={s.cancel_requested} onClick={() => { cancel.clearError(); setConfirmCancel(true); }}>{s.cancel_requested ? "Cancelling…" : "Cancel scan"}</Button>}
      </>}>
      {scan.error && <ErrorBox error={scan.error} onRetry={scan.reload} />}
      {!s && !scan.error && <Card><Loading rows={5} /></Card>}
      {s && (
        <>
          <SimulatedBanner show={s.execution_mode === "simulated"} />

          <section className="flex flex-wrap items-center gap-x-8 gap-y-4 rounded-3xl border border-line bg-surface p-5 shadow-card sm:p-6">
            <div>
              <div className="text-[12.5px] font-medium text-fg-subtle">Status</div>
              <div className="mt-1.5 flex flex-wrap items-center gap-2"><StatusBadge status={s.status} /><ModeBadge mode={s.execution_mode} /></div>
            </div>
            <div><div className="text-[12.5px] font-medium text-fg-subtle">Phase</div><div className="mt-1 text-[17px] font-semibold text-fg">{humanize(s.phase)}</div></div>
            <div><div className="text-[12.5px] font-medium text-fg-subtle">Elapsed</div><div className="mt-1 text-[17px] font-semibold text-fg tabular-nums">{elapsed}</div></div>
            <div><div className="text-[12.5px] font-medium text-fg-subtle">Campaign</div><div className="mt-1 text-[17px] font-semibold text-fg">{s.options.campaign_max_endpoints ?? "?"} endpoints × {s.options.campaign_tests_per_endpoint ?? "?"} tests</div></div>
            <div className="ml-auto text-right text-[12px] text-fg-subtle">
              {poll ? <span className="inline-flex items-center gap-1.5"><span className="size-1.5 animate-breathe rounded-full bg-accent-fg" />Live · every {poll / 1000} s</span> : "Finished · not refreshing"}
            </div>
          </section>

          {s.status === "FAILED" && (
            <Notice tone="red" title={`Failed${s.error_code ? `: ${s.error_code}` : ""}`}>
              {s.error_message ?? "No error message was recorded."}
              {s.error_message?.includes("LAB-") && <span className="mt-1 block text-[12.5px]">Fail-closed refusal by the lab execution gate (see docs/INSTALL.md, lab execution). No request reached the target.</span>}
            </Notice>
          )}
          {s.status === "CANCELLED" && s.approval_decision?.decision === "rejected" && (
            <Notice tone="gray" icon="xCircle" title="Plan rejected">
              Rejected by {s.approval_decision.approver} {fmtDateLong(s.approval_decision.decided_at)}{s.approval_decision.comment ? ` · “${s.approval_decision.comment}”` : ""}. Nothing was executed.
            </Notice>
          )}
          {s.status === "WAITING_FOR_APPROVAL" && req && (
            <Notice tone="amber" icon="shieldCheck" title="Waiting for a human decision"
              action={<LinkButton to={`/approvals?scan=${enc(scanId)}`} tone="primary" size="sm" icon="shieldCheck">{me.can_approve ? "Review the plan" : "View the plan"}</LinkButton>}>
              Agents 1–4 produced {plural(req.test_refs.length, "test")} that passed the deterministic policy gate. <strong>Nothing has been sent to the target.</strong>{" "}
              {Date.parse(req.expires_at) <= Date.now()
                ? <>The request <strong>expired</strong> {fmtDateLong(req.expires_at)}: the backend refuses a decision now, so start a new scan for a fresh plan.</>
                : <>Request expires {fmtDateLong(req.expires_at)}.</>}
              <span className="mt-2 flex flex-wrap gap-1">{req.categories.map((c) => <CategoryBadge key={c} category={c} />)}</span>
            </Notice>
          )}
          {s.approval_decision?.decision === "approved" && (
            <Notice tone="green" icon="shieldCheck" title="Plan approved">
              By {s.approval_decision.approver} {fmtDateLong(s.approval_decision.decided_at)}{s.approval_decision.comment ? ` · “${s.approval_decision.comment}”` : ""}.
            </Notice>
          )}

          <div className="grid items-start gap-4 xl:grid-cols-3">
            <Card title="Workflow" icon="workflow" className="xl:col-span-2" subtitle="Seven agents and the deterministic gates, in order. Select a step for details."
              actions={<Link to={`/workflow?scan=${enc(scanId)}`} className="text-[13px] font-medium text-accent-fg hover:underline">Interactive graph</Link>}>
              {flow.error ? <ErrorBox error={flow.error} onRetry={flow.reload} /> : !flow.data ? <Loading rows={6} /> : <StageList nodes={nodes} onSelect={setInspect} selected={inspect} />}
              {flow.data?.executor_fallback && <p className="mt-3 text-[12.5px] text-fg-subtle">Executor: the deterministic runner was used ({flow.data.executor_fallback}).</p>}
            </Card>

            <div className="space-y-4">
              <Card title="Results" icon="layers">
                <div className="grid gap-2">
                  <ResultTile to={`/agents?scan=${enc(scanId)}`} icon="cpu" label="Agent executions" value={s.counts.agent_executions} />
                  <ResultTile to={`/analysis?scan=${enc(scanId)}`} icon="checklist" label="Test scenarios" value={s.counts.test_scenarios} />
                  <ResultTile to={`/evidence?scan=${enc(scanId)}`} icon="evidence" label="Test results · evidence" value={s.counts.test_results} />
                  <ResultTile to={`/findings?scan=${enc(scanId)}`} icon="bug" label="Findings" value={s.counts.vulnerabilities} />
                </div>
                <div className="mt-3 flex flex-wrap gap-2">
                  <LinkButton size="sm" icon="report" to={`/reports?scan=${enc(scanId)}`}>Report</LinkButton>
                  <LinkButton size="sm" icon="compare" to={`/comparison?target=${enc(s.target_id)}&scan=${enc(scanId)}`}>Compare with ZAP</LinkButton>
                </div>
              </Card>
              <Card title="Details" icon="info">
                <KeyValue rows={[
                  ["Created", fmtDateLong(s.created_at)],
                  ["Started", fmtDateLong(s.started_at)],
                  ["Finished", fmtDateLong(s.finished_at)],
                  ["Updated", <RelTime key="u" value={s.updated_at} />],
                  ["Created by", s.created_by],
                  ["Approval", s.approval_decision ? <StatusBadge key="a" status={s.approval_decision.decision} /> : s.status === "WAITING_FOR_APPROVAL" ? <StatusBadge key="a" status="awaiting_human_approval" /> : "—"],
                  ...(req ? [["Plan hash", <Mono key="h" className="break-all text-[11.5px]">{req.plan_sha256}</Mono>] as [string, ReactNode]] : []),
                ]} />
              </Card>
            </div>
          </div>

          <Disclosure title="Stage records" icon="clock" meta={`${s.stages.length} recorded`}>
            {s.stages.length ? (
              <Table head={["Stage", "Status", "Attempts", "Started", "Duration", "Note"]} dense>
                {s.stages.map((st) => (
                  <tr key={st.stage}>
                    <Td className="font-mono">{st.stage}</Td>
                    <Td><StatusBadge status={st.status} />{st.error_code && <div className="mt-1 font-mono text-[11.5px] text-danger">{st.error_code}</div>}</Td>
                    <Td className="tabular-nums">{st.attempts ?? ""}</Td>
                    <Td className="whitespace-nowrap">{fmtDateLong(st.started_at)}</Td>
                    <Td className="tabular-nums">{fmtDuration(st.duration_s)}</Td>
                    <Td className="text-fg-muted">{st.note ?? ""}</Td>
                  </tr>
                ))}
              </Table>
            ) : <p className="text-sm text-fg-subtle">No stage has started yet.</p>}
          </Disclosure>

          <ConfirmDialog open={confirmCancel} onClose={() => setConfirmCancel(false)} onConfirm={() => void cancel.run()} busy={cancel.busy} error={cancel.error}
            tone="red" icon="stop" title="Cancel this scan?" confirmLabel="Cancel scan"
            description={<>Scan <Mono>{scanId}</Mono> on <strong>{s.target_id}</strong>.</>}>
            <ul className="space-y-1.5 text-sm text-fg-muted">
              <li className="flex gap-2"><Icon name="info" className="mt-0.5 size-4 text-fg-subtle" />{s.status === "RUNNING" ? "The worker stops before the next agent runs and marks the scan cancelled." : "The scan is cancelled immediately and its queued jobs are dropped."}</li>
              <li className="flex gap-2"><Icon name="scroll" className="mt-0.5 size-4 text-fg-subtle" />The request is recorded in the audit journal. A cancelled scan cannot be resumed.</li>
            </ul>
            {s.status === "WAITING_FOR_APPROVAL" && <Badge tone="amber">The pending approval request is withdrawn with the scan.</Badge>}
          </ConfirmDialog>
        </>
      )}
      <InspectPanel node={nodes.find((n) => n.def.stage === inspect) ?? null} nodes={nodes} flow={flow.data} scanId={scanId} onClose={() => setInspect(null)} />
    </Page>
  );
}
