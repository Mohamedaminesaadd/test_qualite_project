import { enc } from "../api";
import { CountBars } from "../components/charts";
import { Icon, type IconName } from "../components/icons";
import { HEALTH_SPEC } from "../components/layout";
import { buildNodes, nodeTitle, phaseOf, agentNumber } from "../components/workflow";
import {
  Badge, Card, cx, Empty, ErrorBox, LinkButton, Loading, ModeBadge, Notice, Page, RelTime, SeverityBadge, severityRank, Skeleton, Stat, StatusBadge,
} from "../components/ui";
import { useMe, useSystem } from "../context";
import { fmtDuration, fmtInt, plural, sum } from "../format";
import { useApi } from "../hooks";
import { Link } from "../router";
import type { Dashboard as DashboardData, Findings, ScanList, ScanStatus, Workflow } from "../types";

const SEVERITIES = ["critical", "high", "medium", "low"];
const LIVE: ScanStatus[] = ["PENDING", "RUNNING", "WAITING_FOR_APPROVAL"];

function greeting(): string {
  const h = new Date().getHours();
  return h < 5 ? "Good evening" : h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening";
}

function SystemHero() {
  const me = useMe();
  const { health, readiness, live } = useSystem();
  const spec = HEALTH_SPEC[health];
  const checks: { label: string; ok: boolean | null; detail?: string }[] = [
    { label: "API", ok: live },
    { label: "Database", ok: readiness ? Boolean(readiness.checks.database) : null },
    { label: "OWASP ZAP", ok: readiness ? Boolean(readiness.checks.zap) : null, detail: readiness?.checks.zap_mode ? `${readiness.checks.zap_mode} mode` : undefined },
    { label: "Ollama", ok: readiness ? Boolean(readiness.checks.ollama) : null, detail: readiness?.checks.ollama ? `v${readiness.checks.ollama}` : undefined },
  ];
  return (
    <section className="relative overflow-hidden rounded-3xl border border-line bg-surface p-6 shadow-card sm:p-7">
      <div className="pointer-events-none absolute -top-24 -right-16 size-72 rounded-full bg-accent/20 blur-3xl" aria-hidden />
      <div className="pointer-events-none absolute -bottom-28 left-1/3 size-64 rounded-full bg-[#30c8e8]/10 blur-3xl" aria-hidden />
      <div className="relative flex flex-wrap items-center justify-between gap-6">
        <div className="min-w-0">
          <div className="text-[13px] font-medium text-fg-subtle">{greeting()}, {me.username}</div>
          <h2 className="mt-1 flex items-center gap-3 text-[24px] font-semibold tracking-[-0.02em] text-fg sm:text-[28px]">
            <span className={cx("size-3 rounded-full", spec.dot)} aria-hidden />{spec.label}
          </h2>
          <p className="mt-1.5 max-w-xl text-[14px] text-fg-muted">
            Seven agents plan the tests, deterministic code enforces scope and payload policy, and a human approves every plan before anything runs.
          </p>
        </div>
        <Link to="/system" className="grid w-full grid-cols-2 gap-2 sm:w-auto sm:grid-cols-4">
          {checks.map((c) => (
            <span key={c.label} className="rounded-2xl border border-line bg-surface-2/70 px-3.5 py-2.5 transition hover:border-line-strong">
              <span className="flex items-center gap-1.5 text-[12px] font-medium text-fg-muted">
                <Icon name={c.ok === null ? "clock" : c.ok ? "checkCircle" : "xCircle"} className={cx("size-3.5", c.ok === null ? "text-fg-subtle" : c.ok ? "text-success" : "text-danger")} />{c.label}
              </span>
              <span className="mt-0.5 block text-[13px] font-semibold text-fg">{c.ok === null ? "Checking" : c.ok ? (c.detail ?? "Ready") : "Unavailable"}</span>
            </span>
          ))}
        </Link>
      </div>
    </section>
  );
}

function PipelineStrip({ flow }: { flow: Workflow }) {
  const nodes = buildNodes(flow, undefined);
  return (
    <div className="-mx-1 overflow-x-auto px-1 pb-1">
      <ol className="flex min-w-[720px] items-start">
        {nodes.map((n, i) => {
          const phase = n.status ? phaseOf(n.status) : "idle";
          const agent = Boolean(n.def.agent);
          return (
            <li key={n.def.stage} className="relative flex flex-1 flex-col items-center text-center">
              {i > 0 && <span className={cx("absolute top-[13px] right-1/2 h-0.5 w-full", phase === "idle" || phase === "waiting" ? "bg-line-strong" : phase === "failed" ? "bg-danger/50" : "bg-accent-fg/60")} aria-hidden />}
              <span title={`${nodeTitle(n)}: ${n.status ?? "unknown"}`}
                className={cx("relative z-[1] flex size-7 items-center justify-center text-[11px] font-bold ring-2 ring-surface",
                  agent ? "rounded-full" : "rounded-lg",
                  phase === "done" ? "bg-success text-white" : phase === "running" ? "bg-accent text-white" : phase === "failed" ? "bg-danger text-white" : phase === "waiting" ? "bg-warning text-black" : "bg-surface-3 text-fg-subtle")}>
                {phase === "running" && <span className="absolute inset-0 animate-ping rounded-full bg-accent/40" aria-hidden />}
                {agent ? agentNumber(n.def.agent!) : <Icon name="shield" className="size-3.5" />}
              </span>
              <span className="mt-1.5 line-clamp-2 px-0.5 text-[11px] leading-tight text-fg-muted">{agent ? nodeTitle(n).replace(" Agent", "") : n.def.label}</span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}

function QuickAction({ to, icon, title, text }: { to: string; icon: IconName; title: string; text: string }) {
  return (
    <Link to={to} className="group flex items-center gap-3 rounded-2xl border border-line bg-surface-2/50 p-3 transition hover:border-line-strong hover:bg-surface-2 active:scale-[0.99]">
      <span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-accent-fg/12 text-accent-fg"><Icon name={icon} className="size-5" /></span>
      <span className="min-w-0 flex-1">
        <span className="block text-sm font-semibold text-fg">{title}</span>
        <span className="block truncate text-[12.5px] text-fg-subtle">{text}</span>
      </span>
      <Icon name="chevronRight" className="size-4 text-fg-subtle transition group-hover:translate-x-0.5" />
    </Link>
  );
}

export default function Dashboard() {
  const me = useMe();
  const { data, error, reload } = useApi<DashboardData>("/api/v1/dashboard", 10000);
  const pending = useApi<ScanList>("/api/v1/scans?status=WAITING_FOR_APPROVAL&limit=5", 20000);
  const latest = data?.recent_scans[0];
  const latestLive = latest ? LIVE.includes(latest.status) : false;
  const flow = useApi<Workflow>(latest ? `/api/v1/scans/${enc(latest.scan_id)}/workflow` : null, latestLive ? 5000 : false);
  const completed = useApi<ScanList>("/api/v1/scans?status=COMPLETED&limit=1", 60000);
  const lastDone = completed.data?.items[0];
  const findings = useApi<Findings>(lastDone ? `/api/v1/scans/${enc(lastDone.scan_id)}/findings` : null);

  const subtitle = "A summary of targets, scans, agents and findings. Open any card for the full details.";
  if (error && !data) return <Page title="Dashboard" subtitle={subtitle}><SystemHero /><ErrorBox error={error} onRetry={reload} /></Page>;
  if (!data) {
    return (
      <Page title="Dashboard" subtitle={subtitle}>
        <SystemHero />
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">{Array.from({ length: 6 }, (_, i) => <Skeleton key={i} className="h-[104px] rounded-2xl" />)}</div>
      </Page>
    );
  }

  const s = data.scans.by_status;
  const active = (s.PENDING ?? 0) + (s.RUNNING ?? 0);
  const lab = data.findings_by_severity.lab ?? {};
  const simulated = data.findings_by_severity.simulated ?? {};
  const labTotal = sum(Object.values(lab));
  const simTotal = sum(Object.values(simulated));
  const agentRuns = sum(Object.values(data.agent_executions).map((a) => a.count));
  const agentSeconds = sum(Object.values(data.agent_executions).map((a) => a.total_seconds));
  const reported = (findings.data?.findings ?? []).filter((f) => ["confirmed", "potential"].includes(f.classification)).sort((a, b) => severityRank(a.severity) - severityRank(b.severity));

  return (
    <Page title="Dashboard" subtitle={subtitle}
      actions={me.can_start_scans && <LinkButton to="/scans/new" tone="primary" icon="plus">New scan</LinkButton>}>
      <SystemHero />
      {error && <ErrorBox error={error} onRetry={reload} />}

      {(s.WAITING_FOR_APPROVAL ?? 0) > 0 && (
        <Notice tone="amber" icon="pause" title={`${plural(s.WAITING_FOR_APPROVAL, "test plan")} waiting for a human decision`}
          action={<LinkButton to="/approvals" size="sm" icon="shieldCheck">Review</LinkButton>}>
          No test is executed before an approver signs the exact plan.
        </Notice>
      )}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <Stat label="Targets" value={data.targets} icon="target" tone="violet" to="/targets" hint="registered lab targets" />
        <Stat label="API specifications" value={data.specifications} icon="file" tone="cyan" to="/specifications" hint="imported OpenAPI documents" />
        <Stat label="Active scans" value={active} icon="radar" tone="blue" to="/scans?status=RUNNING" hint={`${s.RUNNING ?? 0} running · ${s.PENDING ?? 0} pending`} />
        <Stat label="Awaiting approval" value={s.WAITING_FOR_APPROVAL ?? 0} icon="pause" tone="amber" to="/approvals" hint="human decisions" />
        <Stat label="Completed scans" value={s.COMPLETED ?? 0} icon="checkCircle" tone="green" to="/scans?status=COMPLETED" hint={`of ${data.scans.total} in total`} />
        <Stat label="Failed scans" value={s.FAILED ?? 0} icon="xCircle" tone="red" to="/scans?status=FAILED" hint={`${s.CANCELLED ?? 0} cancelled`} />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Recent scans" icon="radar" className="xl:col-span-2" actions={<Link to="/scans" className="text-[13px] font-medium text-accent-fg hover:underline">All scans</Link>}>
          {data.recent_scans.length ? (
            <ul className="-mx-2 divide-y divide-line">
              {data.recent_scans.map((r) => (
                <li key={r.scan_id}>
                  <Link to={`/scans/${enc(r.scan_id)}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 rounded-xl px-2 py-2.5 transition hover:bg-fg/[0.04]">
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-mono text-[13px] text-fg">{r.scan_id}</span>
                      <span className="block text-[12.5px] text-fg-subtle">{r.target_id} · {r.created_by} · <RelTime value={r.created_at} /></span>
                    </span>
                    <ModeBadge mode={r.execution_mode} />
                    <StatusBadge status={r.status} />
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <Empty icon="radar" title="No scans yet" action={me.can_start_scans && <LinkButton to="/scans/new" tone="primary" icon="plus">Start the first scan</LinkButton>}>
              Import an OpenAPI specification for a target, then start a scan.
            </Empty>
          )}
        </Card>

        <Card title="Pending approvals" icon="shieldCheck" actions={<Link to="/approvals" className="text-[13px] font-medium text-accent-fg hover:underline">Approval Center</Link>}>
          {pending.error ? <ErrorBox error={pending.error} /> : !pending.data ? <Loading rows={2} /> : pending.data.items.length ? (
            <ul className="space-y-2">
              {pending.data.items.map((p) => {
                const expired = p.approval_request ? new Date(p.approval_request.expires_at).getTime() < Date.now() : false;
                return (
                  <li key={p.scan_id}>
                    <Link to={`/approvals?scan=${enc(p.scan_id)}`} className="block rounded-2xl border border-warning/30 bg-warning/[0.06] p-3 transition hover:bg-warning/10">
                      <div className="flex items-center justify-between gap-2">
                        <span className="truncate font-mono text-[12.5px] text-fg">{p.scan_id}</span>
                        {expired ? <Badge tone="red">expired</Badge> : <Badge tone="amber">awaiting</Badge>}
                      </div>
                      <div className="mt-1 text-[12.5px] text-fg-muted">
                        {p.target_id} · {p.approval_request ? plural(p.approval_request.test_refs.length, "test") : "plan"} · requested <RelTime value={p.approval_request?.requested_at} />
                      </div>
                    </Link>
                  </li>
                );
              })}
            </ul>
          ) : <Empty icon="checkCircle" title="Nothing to review">No plan is waiting for a decision.</Empty>}
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Latest scan · agent workflow" icon="workflow" className="xl:col-span-2"
          subtitle={latest ? <span className="font-mono">{latest.scan_id}</span> : undefined}
          actions={latest && <Link to={`/workflow?scan=${enc(latest.scan_id)}`} className="text-[13px] font-medium text-accent-fg hover:underline">Open workflow</Link>}>
          {!latest ? <Empty icon="workflow">The workflow of the most recent scan appears here.</Empty>
            : flow.error ? <ErrorBox error={flow.error} /> : !flow.data ? <Loading rows={2} /> : (
              <div className="space-y-4">
                <PipelineStrip flow={flow.data} />
                <div className="flex flex-wrap items-center gap-2 text-[13px] text-fg-muted">
                  <StatusBadge status={flow.data.status} />
                  <span>phase <span className="font-medium text-fg">{flow.data.phase.replaceAll("_", " ")}</span></span>
                  <span aria-hidden>·</span>
                  <span>approval <StatusBadge status={flow.data.approval.status} /></span>
                  {flow.data.agents.filter((a) => a.status === "running").map((a) => (
                    <span key={a.key} className="font-mono text-[12px] text-accent-fg">▸ {a.title}{a.current_task ? `: ${a.current_task}` : ""}</span>
                  ))}
                </div>
              </div>
            )}
        </Card>

        <Card title="Agent activity" icon="cpu" actions={<Link to="/agents" className="text-[13px] font-medium text-accent-fg hover:underline">Executions</Link>}>
          <dl className="grid grid-cols-2 gap-3">
            <div className="rounded-2xl bg-surface-2/70 p-3"><dt className="text-[12px] text-fg-subtle">Agent runs</dt><dd className="mt-0.5 text-xl font-semibold text-fg">{fmtInt(agentRuns)}</dd><dd className="text-[11.5px] text-fg-subtle">{fmtDuration(agentSeconds)} in total</dd></div>
            <div className="rounded-2xl bg-surface-2/70 p-3"><dt className="text-[12px] text-fg-subtle">LLM calls</dt><dd className="mt-0.5 text-xl font-semibold text-fg">{fmtInt(data.llm_calls)}</dd><dd className="text-[11.5px] text-fg-subtle">local model</dd></div>
            <div className="rounded-2xl bg-surface-2/70 p-3"><dt className="text-[12px] text-fg-subtle">ZAP runs</dt><dd className="mt-0.5 text-xl font-semibold text-fg">{fmtInt(data.zap.runs)}</dd><dd className="text-[11.5px] text-fg-subtle">{fmtInt(data.zap.alerts)} alerts stored</dd></div>
            <div className="rounded-2xl bg-surface-2/70 p-3"><dt className="text-[12px] text-fg-subtle">Audit events</dt><dd className="mt-0.5 text-xl font-semibold text-fg">{fmtInt(data.audit_events)}</dd><dd className="text-[11.5px] text-fg-subtle">hash-chained</dd></div>
          </dl>
          <ul className="mt-3 space-y-1.5 text-[13px]">
            {Object.entries(data.agent_executions).map(([status, a]) => (
              <li key={status} className="flex items-center justify-between gap-2"><StatusBadge status={status} /><span className="text-fg-muted tabular-nums">{plural(a.count, "run")} · {fmtDuration(a.total_seconds)}</span></li>
            ))}
          </ul>
        </Card>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Card title="Findings" icon="bug" className="xl:col-span-2" actions={lastDone && <Link to={`/findings?scan=${enc(lastDone.scan_id)}`} className="text-[13px] font-medium text-accent-fg hover:underline">All findings</Link>}>
          <div className="grid gap-5 lg:grid-cols-2">
            <div>
              <div className="mb-2 text-[13px] font-medium text-fg-muted">Confirmed and potential findings by severity · lab targets</div>
              {labTotal ? <CountBars label="Findings by severity on lab targets" rows={SEVERITIES.map((sev) => ({ label: sev, value: lab[sev] ?? 0 }))} />
                : <Empty icon="bug">No findings from lab scans yet.</Empty>}
              {simTotal > 0 && <p className="mt-2 text-[12.5px] text-danger">⚠ Plus {simTotal} SIMULATED finding(s) from the mock lab: demonstrations only, not experimental results.</p>}
            </div>
            <div>
              <div className="mb-2 text-[13px] font-medium text-fg-muted">Latest completed scan{lastDone ? <> · <span className="font-mono">{lastDone.scan_id}</span></> : ""}</div>
              {!lastDone ? <Empty icon="checklist">No scan has completed yet.</Empty>
                : findings.error ? <ErrorBox error={findings.error} /> : !findings.data ? <Loading rows={3} />
                : reported.length ? (
                  <ul className="space-y-1.5">
                    {reported.slice(0, 5).map((f) => (
                      <li key={f.ref}>
                        <Link to={`/findings?scan=${enc(lastDone.scan_id)}&finding=${enc(f.ref)}`} className="flex items-center gap-2 rounded-xl px-2 py-1.5 hover:bg-fg/[0.04]">
                          <SeverityBadge severity={f.severity} />
                          <span className="min-w-0 flex-1 truncate text-[13px] text-fg">{f.title}</span>
                          <span className="font-mono text-[11.5px] text-fg-subtle">{f.method} {f.path}</span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                ) : <Empty icon="checkCircle">No confirmed or potential finding in this scan.</Empty>}
            </div>
          </div>
        </Card>

        <Card title="Quick actions" icon="sparkles">
          <div className="space-y-2">
            {me.can_start_scans && <QuickAction to="/scans/new" icon="radar" title="New security scan" text="Plan tests with the seven agents" />}
            {me.can_start_scans && <QuickAction to="/specifications/import" icon="upload" title="Import an OpenAPI specification" text="For a registered lab target" />}
            <QuickAction to="/targets" icon="target" title={me.is_admin ? "Register or inspect targets" : "Inspect targets"} text="Scope and authorization windows" />
            {me.can_approve && <QuickAction to="/approvals" icon="shieldCheck" title="Review test plans" text="Approve or reject with the plan hash" />}
            <QuickAction to="/scans" icon="clock" title="Scan history" text="Every scan and its outcome" />
            <QuickAction to="/reports" icon="report" title="Reports" text="Overview, Markdown, PDF and JSON" />
          </div>
        </Card>
      </div>
    </Page>
  );
}
