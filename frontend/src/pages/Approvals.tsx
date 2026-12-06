import { useState } from "react";
import { api, enc } from "../api";
import { Icon } from "../components/icons";
import { ConfirmDialog, useToast } from "../components/overlay";
import { useSelectedScan } from "../components/pickers";
import {
  Badge, Button, Card, CategoryBadge, CodeBlock, CopyButton, cx, Empty, ErrorBox, inputClass, KeyValue, LinkButton, Loading, MethodBadge,
  ModeBadge, Mono, Notice, Page, Segmented, SimulatedBanner, StatusBadge,
} from "../components/ui";
import { useMe, usePendingApprovals } from "../context";
import { fmtDateLong, fmtRelative, plural } from "../format";
import { useAction, useApi, useNow } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { Analysis, Scan, ScanList, Workflow } from "../types";

type Decision = "approved" | "rejected";
type Tab = "pending" | "decided" | "all";

const expired = (s: Scan) => Boolean(s.approval_request && Date.parse(s.approval_request.expires_at) <= Date.now());

function ScanItem({ scan, active, onClick }: { scan: Scan; active: boolean; onClick: () => void }) {
  const r = scan.approval_request;
  return (
    <li>
      <button type="button" onClick={onClick} aria-current={active || undefined}
        className={cx("w-full rounded-2xl border px-4 py-3 text-left transition",
          active ? "border-accent-fg bg-accent-fg/[0.07] ring-2 ring-accent-fg/20" : "border-line hover:border-line-strong hover:bg-fg/[0.02]")}>
        <div className="flex items-center gap-2">
          <Mono className="min-w-0 flex-1 truncate text-fg">{scan.scan_id}</Mono>
          {scan.status === "WAITING_FOR_APPROVAL" ? (expired(scan) ? <Badge tone="red">expired</Badge> : <Badge tone="amber">pending</Badge>)
            : scan.approval_decision ? <Badge tone={scan.approval_decision.decision === "approved" ? "green" : "red"}>{scan.approval_decision.decision}</Badge> : <StatusBadge status={scan.status} />}
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-x-2 text-[12.5px] text-fg-muted">
          <span>{scan.target_id}</span><span aria-hidden>·</span><span>by {scan.created_by}</span>
          {r && <><span aria-hidden>·</span><span>{plural(r.test_refs.length, "test")}</span></>}
        </div>
        <div className="mt-0.5 text-[12px] text-fg-subtle">
          {scan.approval_decision ? `decided ${fmtRelative(scan.approval_decision.decided_at)} by ${scan.approval_decision.approver}` : r ? `requested ${fmtRelative(r.requested_at)}` : ""}
        </div>
      </button>
    </li>
  );
}

function Consequences({ decision, scan }: { decision: Decision; scan: Scan }) {
  return decision === "approved" ? (
    <ul className="space-y-2 text-[13.5px] text-fg-muted">
      <li className="flex gap-2"><Icon name="check" className="mt-0.5 size-4 text-success" />The scan returns to <strong className="text-fg">PENDING</strong> and an execution job is queued for the worker.</li>
      <li className="flex gap-2"><Icon name="hash" className="mt-0.5 size-4 text-fg-subtle" />The approval is bound to this exact plan hash. Only these {plural(scan.approval_request?.test_refs.length ?? 0, "test")} can run.</li>
      <li className="flex gap-2"><Icon name="shield" className="mt-0.5 size-4 text-fg-subtle" />Before sending anything, the execution authorization checks the scope, the payload policy and the rate limits again, in code.</li>
      {scan.execution_mode === "lab"
        ? <li className="flex gap-2"><Icon name="target" className="mt-0.5 size-4 text-warning" />Real requests will reach the lab target <strong className="text-fg">{scan.target_id}</strong>, through the controlled executor and the lab ZAP proxy, if the lab execution gate is open. Otherwise the scan fails closed.</li>
        : <li className="flex gap-2"><Icon name="info" className="mt-0.5 size-4 text-fg-subtle" />Simulated target: execution uses the mock lab and contacts no system.</li>}
      <li className="flex gap-2"><Icon name="scroll" className="mt-0.5 size-4 text-fg-subtle" />Your name, the decision and your comment are written to the audit journal.</li>
    </ul>
  ) : (
    <ul className="space-y-2 text-[13.5px] text-fg-muted">
      <li className="flex gap-2"><Icon name="xCircle" className="mt-0.5 size-4 text-danger" />The scan ends as <strong className="text-fg">CANCELLED</strong> with the phase <Mono>rejected</Mono>. Nothing is sent to the target.</li>
      <li className="flex gap-2"><Icon name="info" className="mt-0.5 size-4 text-fg-subtle" />This cannot be undone. To test again, start a new scan.</li>
      <li className="flex gap-2"><Icon name="scroll" className="mt-0.5 size-4 text-fg-subtle" />Your name, the decision and your comment are written to the audit journal.</li>
    </ul>
  );
}

function DecisionPanel({ scan, onDecided }: { scan: Scan; onDecided: (result: Scan) => void }) {
  const me = useMe();
  const toast = useToast();
  const [comment, setComment] = useState("");
  const [confirm, setConfirm] = useState<Decision | null>(null);
  const request = scan.approval_request!;
  const decide = useAction(async (decision: Decision) => {
    // The exact plan hash from the approval request: the backend refuses any other.
    const result = await api<Scan>(`/api/v1/scans/${enc(scan.scan_id)}/approval`, {
      json: { decision, plan_sha256: request.plan_sha256, comment: comment.trim() },
    });
    setConfirm(null);
    toast({ tone: decision === "approved" ? "success" : "info", title: decision === "approved" ? "Plan approved" : "Plan rejected", description: `${scan.scan_id} is now ${result.status}.` });
    onDecided(result);
  });

  if (!me.can_approve) {
    return <Notice tone="gray" icon="lock" title="You cannot decide on this plan">Your role ({me.role}) can review plans but not approve them. A user with the approver or administrator role must decide.</Notice>;
  }
  if (me.separate_approver_required && me.username === scan.created_by) {
    return <Notice tone="gray" icon="users" title="Separation of duties">You started this scan, so a different approver must decide. The backend enforces this rule.</Notice>;
  }
  return (
    <div className="space-y-4">
      <label className="block">
        <span className="mb-1.5 flex items-center justify-between text-[13px] font-medium text-fg">Comment <span className="font-normal text-fg-subtle tabular-nums">{comment.length}/500</span></span>
        <textarea className={cx(inputClass, "h-24 py-2")} maxLength={500} value={comment} onChange={(e) => setComment(e.target.value)}
          placeholder="Why you approve or reject this plan. Recorded in the audit journal." />
      </label>
      <div className="flex flex-wrap gap-2">
        <Button tone="approve" size="lg" icon="checkCircle" onClick={() => { decide.clearError(); setConfirm("approved"); }}>Approve plan…</Button>
        <Button tone="danger" size="lg" icon="xCircle" onClick={() => { decide.clearError(); setConfirm("rejected"); }}>Reject plan…</Button>
      </div>
      <ConfirmDialog open={confirm !== null} onClose={() => setConfirm(null)} onConfirm={() => confirm && void decide.run(confirm)}
        tone={confirm === "approved" ? "green" : "red"} icon={confirm === "approved" ? "shieldCheck" : "xCircle"} busy={decide.busy} error={decide.error}
        title={confirm === "approved" ? "Approve this test plan?" : "Reject this test plan?"}
        description={<>Scan <Mono>{scan.scan_id}</Mono> · plan <Mono>{request.plan_sha256.slice(0, 16)}…</Mono></>}
        confirmLabel={confirm === "approved" ? "Approve and queue execution" : "Reject plan"}>
        {confirm && <Consequences decision={confirm} scan={scan} />}
        {comment.trim() ? <p className="rounded-xl bg-fg/[0.04] px-3 py-2 text-[13px] text-fg-muted">“{comment.trim()}”</p> : <p className="text-[12.5px] text-fg-subtle">No comment.</p>}
      </ConfirmDialog>
    </div>
  );
}

function Review({ scanId, onChanged }: { scanId: string; onChanged: () => void }) {
  const pending = usePendingApprovals();
  const scan = useApi<Scan>(`/api/v1/scans/${enc(scanId)}`, 15000);
  const flow = useApi<Workflow>(`/api/v1/scans/${enc(scanId)}/workflow`, 15000);
  const analysis = useApi<Analysis>(`/api/v1/scans/${enc(scanId)}/analysis`);
  const [result, setResult] = useState<Scan | null>(null);
  useNow(30000);

  if (scan.error) return <ErrorBox error={scan.error} onRetry={scan.reload} />;
  if (!scan.data) return <Card><Loading rows={6} /></Card>;
  const s = scan.data;
  const r = s.approval_request;
  const inventory = new Map((analysis.data?.inventory ?? []).map((e) => [String(e.ref), e as { method?: string; path?: string }]));
  const planned = new Set(r?.test_refs ?? []);
  const scenarios = (analysis.data?.scenarios ?? []).filter((x) => planned.has(x.ref));
  const gate = flow.data?.deterministic_steps.find((d) => d.stage === "policy_gate");
  const planningAgents = flow.data?.agents.filter((a) => a.step <= 4) ?? [];
  const isExpired = expired(s);

  return (
    <div className="space-y-4">
      <section className="rounded-3xl border border-line bg-surface p-5 shadow-card sm:p-6">
        <div className="flex flex-wrap items-start gap-3">
          <div className="min-w-0 flex-1 basis-72">
            <div className="text-[12px] font-semibold tracking-wide text-fg-subtle uppercase">Plan review</div>
            <h2 className="mt-0.5 font-mono text-[17px] font-semibold break-all text-fg">{s.scan_id}</h2>
            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[13px] text-fg-muted">
              <StatusBadge status={s.status} /><ModeBadge mode={s.execution_mode} /><span>target <strong className="font-medium text-fg">{s.target_id}</strong></span><span>started by <strong className="font-medium text-fg">{s.created_by}</strong></span>
            </div>
          </div>
          <div className="flex gap-2">
            <LinkButton size="sm" icon="workflow" to={`/workflow?scan=${enc(s.scan_id)}`}>Workflow</LinkButton>
            <LinkButton size="sm" icon="radar" to={`/scans/${enc(s.scan_id)}`}>Scan</LinkButton>
          </div>
        </div>
        <SimulatedBanner show={s.execution_mode === "simulated"} />
      </section>

      {result && (
        <Card title="Backend response" icon="server" subtitle="What POST /api/v1/scans/{id}/approval returned">
          <div className="mb-3 flex flex-wrap items-center gap-2 text-[13.5px]">
            <StatusBadge status={result.status} /><span className="text-fg-muted">phase <Mono>{result.phase}</Mono></span>
          </div>
          <CodeBlock label="approval_decision">{JSON.stringify({ status: result.status, phase: result.phase, approval_decision: result.approval_decision }, null, 2)}</CodeBlock>
        </Card>
      )}

      {!r ? (
        <Empty icon="checklist" title="No approval request">This scan has not reached the approval step{s.status === "FAILED" ? " (it failed during planning)" : ""}.</Empty>
      ) : (
        <>
          {s.status === "WAITING_FOR_APPROVAL" && (
            isExpired ? (
              <Notice tone="red" icon="clock" title="This approval request has expired">
                It expired {fmtRelative(r.expires_at)} ({fmtDateLong(r.expires_at)}). The backend refuses decisions on expired requests (<Mono>approval_expired</Mono>), so start a new scan to get a fresh plan.
              </Notice>
            ) : (
              <Notice tone="amber" icon="pause" title="Pending human approval">
                Nothing has been sent to the target. This request expires {fmtRelative(r.expires_at)} ({fmtDateLong(r.expires_at)}).
              </Notice>
            )
          )}

          <Card title="What you are approving" icon="hash">
            <div className="space-y-4">
              <div>
                <div className="mb-1 text-[13px] font-medium text-fg">Plan SHA-256</div>
                <div className="flex items-center gap-2 rounded-xl bg-fg/[0.04] px-3 py-2"><Mono className="min-w-0 flex-1 break-all text-fg">{r.plan_sha256}</Mono><CopyButton text={r.plan_sha256} /></div>
                <p className="mt-1.5 text-[12.5px] text-fg-subtle">A decision is bound to this exact hash. If the plan were different, the backend would refuse to execute it.</p>
              </div>
              <KeyValue rows={[
                ["Tests", <span key="t" className="inline-flex flex-wrap items-center gap-1.5">{r.test_refs.length}{Object.entries(r.counts_by_priority).filter(([, n]) => n).map(([p, n]) => <Badge key={p} tone={p === "P1" ? "red" : p === "P2" ? "amber" : "gray"}>{p}: {n}</Badge>)}</span>],
                ["Requested", fmtDateLong(r.requested_at)],
                ["Expires", fmtDateLong(r.expires_at)],
              ]} />
              <div>
                <div className="mb-1.5 text-[13px] font-medium text-fg">OWASP API categories</div>
                <div className="flex flex-wrap gap-1.5">{r.categories.map((c) => <CategoryBadge key={c} category={c} long />)}</div>
              </div>
              <div>
                <div className="mb-1.5 text-[13px] font-medium text-fg">Endpoints ({r.endpoints.length})</div>
                <ul className="space-y-1">
                  {r.endpoints.map((ref) => {
                    const e = inventory.get(ref);
                    return <li key={ref} className="flex flex-wrap items-center gap-2 text-[13px]">{e?.method && <MethodBadge method={e.method} />}<Mono className="break-all text-fg">{e?.path ?? ref}</Mono>{e?.path && <Mono className="text-fg-subtle">{ref}</Mono>}</li>;
                  })}
                </ul>
              </div>
            </div>
          </Card>

          <Card title={`Planned tests (${r.test_refs.length})`} icon="checklist" subtitle="Each test with the Payload Validator's verdict (agent 4) and the policy gate's decision (code)">
            {analysis.error ? <ErrorBox error={analysis.error} onRetry={analysis.reload} /> : !analysis.data ? <Loading rows={3} /> : (
              <ul className="divide-y divide-line">
                {(scenarios.length ? scenarios : []).map((x) => (
                  <li key={x.ref} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 py-2.5">
                    <Mono className="text-fg-subtle">{x.ref}</Mono>
                    <span className="min-w-0 flex-1 basis-48"><span className="block font-medium text-fg">{x.technique_id}</span><span className="block text-[12px] text-fg-subtle">{inventory.get(x.endpoint_ref)?.path ?? x.endpoint_ref} · {x.auth_profile}</span></span>
                    <CategoryBadge category={x.category} />
                    <Badge tone={x.priority === "P1" ? "red" : x.priority === "P2" ? "amber" : "gray"}>{x.priority}</Badge>
                    <Badge tone={x.validation_status.startsWith("approve") ? "green" : "amber"}>validator: {x.validation_status.replaceAll("_", " ")}</Badge>
                    <Badge tone={x.policy_allowed ? "green" : "red"}><Icon name="shield" className="size-3" />{x.policy_allowed ? "allowed" : "blocked"}</Badge>
                  </li>
                ))}
                {!scenarios.length && <li className="py-2 text-[13px] text-fg-muted">Test refs: <Mono>{r.test_refs.join(", ")}</Mono></li>}
              </ul>
            )}
            <LinkButton className="mt-3" size="sm" icon="code" to={`/analysis?scan=${enc(s.scan_id)}&tab=scenarios`}>See the test inputs</LinkButton>
          </Card>

          <div className="grid items-start gap-4 lg:grid-cols-2">
            <Card title="Policy evaluation" icon="shield" subtitle="Deterministic code, not an agent">
              {flow.error ? <ErrorBox error={flow.error} /> : !flow.data ? <Loading rows={2} /> : (
                <div className="space-y-3 text-[13.5px]">
                  <div className="flex items-center gap-2"><span className="text-fg-muted">Policy gate</span><StatusBadge status={gate?.status ?? "pending"} /></div>
                  {gate?.note && <p className="text-fg-muted">{gate.note}</p>}
                  {analysis.data && (
                    <p className="text-fg-muted">
                      {analysis.data.scenarios.filter((x) => x.policy_allowed).length} scenario(s) allowed, {analysis.data.scenarios.filter((x) => x.policy_allowed === false).length} blocked. Only allowed scenarios enter the plan.
                    </p>
                  )}
                </div>
              )}
            </Card>
            <Card title="Planning agents" icon="sparkles" subtitle="Agents 1–4 produced this plan">
              {!flow.data ? <Loading rows={3} /> : (
                <ul className="space-y-2.5">
                  {planningAgents.map((a) => (
                    <li key={a.key} className="flex items-start gap-2.5">
                      <span className="flex size-6 shrink-0 items-center justify-center rounded-full bg-fg/[0.07] text-[11px] font-bold text-fg">{a.step}</span>
                      <span className="min-w-0 flex-1"><span className="flex flex-wrap items-center gap-2 text-[13.5px] font-medium text-fg">{a.title}<StatusBadge status={a.status} /></span>
                        {a.output_summary && <span className="mt-0.5 block text-[12.5px] text-fg-muted">{a.output_summary}</span>}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>

          {s.approval_decision && (
            <Card title="Decision" icon="user">
              <KeyValue rows={[
                ["Decision", <Badge key="d" tone={s.approval_decision.decision === "approved" ? "green" : "red"}>{s.approval_decision.decision}</Badge>],
                ["Approver", s.approval_decision.approver],
                ["Decided", fmtDateLong(s.approval_decision.decided_at)],
                ["Comment", s.approval_decision.comment || "—"],
              ]} />
            </Card>
          )}

          {s.status === "WAITING_FOR_APPROVAL" && (
            <Card title="Your decision" icon="user" subtitle="A person decides here; no LLM is involved in this step">
              <DecisionPanel scan={s} onDecided={(res) => { setResult(res); scan.reload(); flow.reload(); pending.reload(); onChanged(); }} />
            </Card>
          )}
        </>
      )}
    </div>
  );
}

export default function Approvals() {
  const { query } = useLocation();
  const selected = useSelectedScan();
  const tab = (query.get("tab") ?? "pending") as Tab;
  const waiting = useApi<ScanList>("/api/v1/scans?status=WAITING_FOR_APPROVAL&limit=100", 15000);
  const recent = useApi<ScanList>(tab === "pending" ? null : "/api/v1/scans?limit=100", 30000);
  const reload = () => { waiting.reload(); recent.reload(); };

  const list = tab === "pending" ? waiting.data?.items
    : tab === "decided" ? recent.data?.items.filter((s) => s.approval_decision)
      : recent.data?.items.filter((s) => s.approval_request);
  const error = tab === "pending" ? waiting.error : recent.error;

  return (
    <Page title="Human Approval Center"
      subtitle="Review the test plans the agents produced and decide whether they may run. No request reaches a target before a person approves the exact plan.">
      <section className="flex flex-wrap items-center gap-4 rounded-2xl border border-warning/25 bg-warning/[0.06] px-5 py-4">
        <span className="flex size-10 items-center justify-center rounded-full bg-warning/15 text-warning"><Icon name="user" className="size-5" /></span>
        <div className="min-w-0 flex-1 text-[13px] text-fg-muted">
          <div className="text-[15px] font-semibold text-fg">The human signs the plan, not the agents</div>
          The backend checks your role, the separation of duties, the expiry and the plan hash. This page only shows what it decided.
        </div>
      </section>

      <div className="grid items-start gap-4 lg:grid-cols-[minmax(280px,360px)_1fr]">
        <div className={cx("space-y-3", selected && "hidden lg:block")}>
          <Segmented label="Requests" value={tab} onChange={(v) => setQuery("tab", v === "pending" ? null : v)} options={[
            { value: "pending", label: "Pending", count: waiting.data?.total },
            { value: "decided", label: "Decided" },
            { value: "all", label: "All requests" },
          ]} />
          {error && <ErrorBox error={error} onRetry={reload} />}
          {!list ? <Loading rows={3} /> : !list.length ? (
            <Empty icon="checkCircle" title={tab === "pending" ? "Nothing to approve" : "No requests"}>
              {tab === "pending" ? "No scan is waiting for a human decision." : "No scan among the latest 100 reached the approval step."}
            </Empty>
          ) : (
            <ul className="space-y-2">{list.map((s) => <ScanItem key={s.scan_id} scan={s} active={s.scan_id === selected} onClick={() => setQuery("scan", s.scan_id)} />)}</ul>
          )}
          {tab !== "pending" && <p className="text-[12px] text-fg-subtle">Searches the latest 100 scans.</p>}
        </div>

        <div className="min-w-0">
          {selected ? (
            <>
              <Button className="mb-3 lg:hidden" size="sm" icon="chevronLeft" onClick={() => setQuery("scan", null)}>All requests</Button>
              <Review key={selected} scanId={selected} onChanged={reload} />
            </>
          ) : (
            <Card className="hidden lg:block"><Empty icon="checklist" title="Select a request">Choose a plan on the left to review its tests, the policy evaluation and the agents that produced it.</Empty></Card>
          )}
        </div>
      </div>
    </Page>
  );
}
