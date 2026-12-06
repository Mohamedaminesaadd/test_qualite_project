import { useState, type ReactNode } from "react";
import { api, enc } from "../api";
import { Icon } from "../components/icons";
import { useToast } from "../components/overlay";
import {
  Badge, Button, CategoryBadge, cx, Empty, ErrorBox, KeyValue, LinkButton, Loading, ModeBadge, Notice, Page,
} from "../components/ui";
import { useMe } from "../context";
import { fmtDateLong, fmtRelative, plural } from "../format";
import { useAction, useApi } from "../hooks";
import { Link, navigate, useLocation } from "../router";
import type { Scan, Target } from "../types";

// ScanOptions in the backend schema: campaign_max_endpoints 1–10, campaign_tests_per_endpoint 1–5.
const LIMITS = { endpoints: [1, 10], tests: [1, 5] } as const;
const STEPS = ["Target", "Specification", "Options", "Review"];

function Stepper({ value, onChange, min, max, label, hint }: { value: number; onChange: (v: number) => void; min: number; max: number; label: string; hint: string }) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-2xl border border-line p-4">
      <div className="min-w-0">
        <div className="text-sm font-semibold text-fg">{label}</div>
        <div className="text-[12.5px] text-fg-subtle">{hint}</div>
      </div>
      <div className="flex items-center gap-1 rounded-full bg-fg/[0.06] p-1" role="group" aria-label={label}>
        <button type="button" onClick={() => onChange(Math.max(min, value - 1))} disabled={value <= min} aria-label={`Decrease ${label}`}
          className="flex size-8 items-center justify-center rounded-full text-fg transition hover:bg-elevated disabled:opacity-30">−</button>
        <output className="w-8 text-center text-[17px] font-semibold text-fg tabular-nums" aria-live="polite">{value}</output>
        <button type="button" onClick={() => onChange(Math.min(max, value + 1))} disabled={value >= max} aria-label={`Increase ${label}`}
          className="flex size-8 items-center justify-center rounded-full text-fg transition hover:bg-elevated disabled:opacity-30"><Icon name="plus" className="size-4" /></button>
      </div>
    </div>
  );
}

function Choice({ active, disabled, onClick, children }: { active: boolean; disabled?: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" role="radio" aria-checked={active} disabled={disabled} onClick={onClick}
      className={cx("flex w-full items-start gap-3 rounded-2xl border p-4 text-left transition disabled:cursor-not-allowed disabled:opacity-50",
        active ? "border-accent-fg bg-accent-fg/[0.07] ring-2 ring-accent-fg/25" : "border-line hover:border-line-strong hover:bg-fg/[0.02]")}>
      <span className={cx("mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border-2", active ? "border-accent-fg" : "border-line-strong")}>{active && <span className="size-2 rounded-full bg-accent-fg" />}</span>
      <span className="min-w-0 flex-1">{children}</span>
    </button>
  );
}

export default function NewScan() {
  const me = useMe();
  const toast = useToast();
  const { query } = useLocation();
  const targets = useApi<Target[]>("/api/v1/targets");
  const [targetId, setTargetId] = useState(query.get("target") ?? "");
  const [specId, setSpecId] = useState(query.get("spec") ?? "");
  const [endpoints, setEndpoints] = useState(3);
  const [tests, setTests] = useState(2);
  const [step, setStep] = useState(query.get("target") ? (query.get("spec") ? 2 : 1) : 0);

  const all = targets.data ?? [];
  const usable = (t: Target) => t.active && t.specifications.length > 0;
  const target = all.find((t) => t.target_id === targetId && usable(t));
  const spec = target?.specifications.find((s) => String(s.id) === specId) ?? (target?.specifications.length === 1 ? target.specifications[0] : undefined);

  const action = useAction(async () => {
    const scan = await api<Scan>("/api/v1/scans", {
      json: { target_id: target!.target_id, specification_id: spec!.id, options: { campaign_max_endpoints: endpoints, campaign_tests_per_endpoint: tests } },
    });
    toast({ tone: "success", title: "Scan started", description: `${scan.scan_id}: planning has started (agents 1–4).` });
    navigate(`/scans/${enc(scan.scan_id)}`);
  });

  if (!me.can_start_scans) {
    return (
      <Page title="New security scan">
        <Empty icon="lock" title="Not available for your role" action={<LinkButton to="/scans" icon="radar">See scans</LinkButton>}>
          Your role ({me.role}) can follow scans but not start them. An analyst, approver or administrator can.
        </Empty>
      </Page>
    );
  }

  const canNext = [Boolean(target), Boolean(spec), true, true][step];
  const panel = (() => {
    if (step === 0) {
      if (targets.error) return <ErrorBox error={targets.error} onRetry={targets.reload} />;
      if (!targets.data) return <Loading rows={3} />;
      if (!all.some(usable)) {
        return <Empty icon="file" title="No target is ready" action={<LinkButton tone="primary" icon="upload" to="/specifications/import">Import a specification</LinkButton>}>A scan needs an active target with at least one imported specification.</Empty>;
      }
      return (
        <div role="radiogroup" aria-label="Target" className="grid gap-3 md:grid-cols-2">
          {all.map((t) => (
            <Choice key={t.target_id} active={t.target_id === targetId} disabled={!usable(t)} onClick={() => { setTargetId(t.target_id); setSpecId(""); }}>
              <span className="flex flex-wrap items-center gap-2"><span className="font-semibold text-fg">{t.name}</span><ModeBadge mode={t.execution_mode} /></span>
              <span className="block font-mono text-[12px] text-fg-subtle">{t.target_id} · {t.base_url}</span>
              <span className="mt-1 block text-[12.5px] text-fg-muted">
                {!t.active ? "Inactive target" : !t.specifications.length ? "No specification imported yet" : `${plural(t.specifications.length, "specification")} · authorized until ${fmtDateLong(t.authorized_until)}`}
              </span>
            </Choice>
          ))}
        </div>
      );
    }
    if (step === 1 && target) {
      return (
        <div role="radiogroup" aria-label="Specification" className="space-y-3">
          {target.specifications.map((s) => (
            <Choice key={s.id} active={spec?.id === s.id} onClick={() => setSpecId(String(s.id))}>
              <span className="block font-semibold text-fg">#{s.id} {s.title}</span>
              <span className="block text-[12.5px] text-fg-muted">{s.name} · {plural(s.operation_count, "operation")} · imported {fmtRelative(s.imported_at)}</span>
            </Choice>
          ))}
          <p className="text-[12.5px] text-fg-subtle">Need another version? <Link to={`/specifications/import?target=${enc(target.target_id)}`} className="text-accent-fg hover:underline">Import a specification</Link>.</p>
        </div>
      );
    }
    if (step === 2) {
      return (
        <div className="space-y-3">
          <Stepper label="Endpoints to test" hint={`How many endpoints the campaign selects (${LIMITS.endpoints[0]}–${LIMITS.endpoints[1]})`} value={endpoints} onChange={setEndpoints} min={LIMITS.endpoints[0]} max={LIMITS.endpoints[1]} />
          <Stepper label="Tests per endpoint" hint={`Test scenarios designed for each endpoint (${LIMITS.tests[0]}–${LIMITS.tests[1]})`} value={tests} onChange={setTests} min={LIMITS.tests[0]} max={LIMITS.tests[1]} />
          <Notice tone="gray" icon="clock">With the local CPU model, each agent run takes several minutes. Smaller campaigns finish sooner. The page follows progress without blocking the API.</Notice>
        </div>
      );
    }
    return target && spec && (
      <div className="space-y-4">
        <KeyValue rows={[
          ["Target", <span key="t" className="inline-flex flex-wrap items-center gap-2">{target.name} <ModeBadge mode={target.execution_mode} /></span>],
          ["Specification", `#${spec.id} ${spec.title} (${plural(spec.operation_count, "operation")})`],
          ["Endpoints to test", String(endpoints)],
          ["Tests per endpoint", String(tests)],
          ["Authorization", `until ${fmtDateLong(target.authorized_until)}`],
        ]} />
        <div>
          <div className="mb-1.5 text-[13px] font-medium text-fg">OWASP API categories</div>
          <div className="flex flex-wrap gap-1.5">{target.allowed_categories.map((c) => <CategoryBadge key={c} category={c} />)}</div>
          <p className="mt-1.5 text-[12.5px] text-fg-subtle">Set by the target's authorization, not by the scan request. The agents and the policy gate stay inside it.</p>
        </div>
        {target.execution_mode === "simulated" ? (
          <Notice tone="red" title="Simulated target">The agents run for real, but execution uses the mock lab and contacts no system. Results are demonstrations, never experimental results.</Notice>
        ) : (
          <Notice tone="blue" icon="shieldCheck" title="Nothing is sent to the target yet">
            Planning (agents 1–4) starts now. No request reaches <strong>{target.name}</strong> before an approver signs the plan. Execution also requires the lab execution gate (self-test attestation) to be open.
          </Notice>
        )}
        <ErrorBox error={action.error} />
      </div>
    );
  })();

  return (
    <Page title="New security scan" subtitle="Four short steps. The scan plans its tests first and waits for a human approval before executing anything."
      actions={<LinkButton to="/scans" icon="close" tone="ghost">Cancel</LinkButton>}>
      <ol className="flex flex-wrap gap-2" aria-label="Steps">
        {STEPS.map((label, i) => {
          const reachable = i <= step || (i === 1 && target) || (i >= 2 && target && spec);
          return (
            <li key={label}>
              <button type="button" disabled={!reachable} onClick={() => setStep(i)} aria-current={i === step ? "step" : undefined}
                className={cx("inline-flex h-9 items-center gap-2 rounded-full pr-4 pl-1.5 text-[13px] font-medium transition disabled:opacity-40",
                  i === step ? "bg-accent-fg/12 text-accent-fg" : "text-fg-muted hover:bg-fg/[0.05]")}>
                <span className={cx("flex size-6 items-center justify-center rounded-full text-[12px] font-semibold", i < step ? "bg-success text-white" : i === step ? "bg-accent text-white" : "bg-fg/[0.08] text-fg-muted")}>
                  {i < step ? <Icon name="check" className="size-3.5" /> : i + 1}
                </span>
                {label}
              </button>
            </li>
          );
        })}
      </ol>

      <section className="rounded-3xl border border-line bg-surface p-5 shadow-card sm:p-7">
        <h2 className="mb-1 text-[18px] font-semibold tracking-[-0.01em] text-fg">
          {["Which target?", "Which specification?", "How large a campaign?", "Review and start"][step]}
        </h2>
        <p className="mb-5 text-[14px] text-fg-muted">
          {["Only active lab targets with an imported specification can be scanned.", "The agents plan tests from the operations of this document.", "These are the only options of a scan request.", "Check the plan inputs, then start planning."][step]}
        </p>
        {panel || <Loading rows={2} />}
        <div className="mt-6 flex items-center justify-between gap-3 border-t border-line pt-5">
          <Button icon="chevronLeft" disabled={step === 0 || action.busy} onClick={() => setStep(step - 1)}>Back</Button>
          {step < 3 ? (
            <Button tone="primary" disabled={!canNext} onClick={() => setStep(step + 1)}>Continue<Icon name="chevronRight" className="size-4" /></Button>
          ) : (
            <Button tone="primary" icon="play" busy={action.busy} disabled={!target || !spec} onClick={() => void action.run()}>{action.busy ? "Starting…" : "Start scan (planning)"}</Button>
          )}
        </div>
      </section>
      {target && step > 0 && <p className="text-center text-[12.5px] text-fg-subtle"><Badge>{target.target_id}</Badge>{spec && <> · <Badge>spec #{spec.id}</Badge></>}</p>}
    </Page>
  );
}
