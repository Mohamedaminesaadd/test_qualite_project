import { useState } from "react";
import { api } from "../api";
import { Icon } from "../components/icons";
import {
  Badge, Button, Card, CodeBlock, CopyButton, cx, Empty, ErrorBox, inputClass, KeyValue, LinkButton, Loading, Mono, Notice, Page, Select,
} from "../components/ui";
import { useMe } from "../context";
import { fmtDateLong, fmtRelative } from "../format";
import { useAction, useApi } from "../hooks";
import type { AuditLog as AuditRow, AuditVerification } from "../types";

const LIMITS = [50, 100, 200, 500];

function Row({ r }: { r: AuditRow }) {
  const [open, setOpen] = useState(false);
  const failed = r.outcome !== "success" && r.outcome !== "ok";
  return (
    <li>
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open}
        className="flex w-full flex-wrap items-center gap-x-4 gap-y-1 px-5 py-2.5 text-left transition hover:bg-fg/[0.03]">
        <Mono className="w-14 text-fg-subtle">#{r.id}</Mono>
        <span className="w-40 text-[12.5px] text-fg-muted tabular-nums" title={fmtDateLong(r.created_at)}>{fmtRelative(r.created_at)}</span>
        <span className="min-w-0 flex-1 basis-48"><Mono className="text-fg">{r.action}</Mono>{r.resource_id && <span className="ml-2 text-[12.5px] text-fg-subtle">{r.resource_type} {r.resource_id}</span>}</span>
        <span className="text-[13px] text-fg-muted">{r.actor}{r.actor_role && <span className="text-fg-subtle"> · {r.actor_role}</span>}</span>
        <Badge tone={failed ? "red" : "green"}>{r.outcome}</Badge>
        <Icon name="chevronDown" className={cx("size-4 text-fg-subtle transition", open && "rotate-180")} />
      </button>
      {open && (
        <div className="space-y-3 border-t border-line bg-surface-2/40 px-5 py-3">
          <KeyValue rows={[
            ["Time", fmtDateLong(r.created_at)],
            ["Request id", r.request_id ? <Mono key="r">{r.request_id}</Mono> : "—"],
            ["Row hash", <span key="h" className="inline-flex items-center gap-1"><Mono className="break-all">{r.hash}</Mono><CopyButton text={r.hash} /></span>],
          ]} />
          <CodeBlock label="details" collapsedLines={12}>{JSON.stringify(r.details, null, 2)}</CodeBlock>
        </div>
      )}
    </li>
  );
}

export default function AuditLog() {
  const me = useMe();
  const [action, setAction] = useState("");
  const [resource, setResource] = useState("");
  const [applied, setApplied] = useState({ action: "", resource: "" });
  const [limit, setLimit] = useState(100);
  const params = new URLSearchParams({ limit: String(limit) });
  if (applied.action) params.set("action", applied.action);
  if (applied.resource) params.set("resource_id", applied.resource);
  const logs = useApi<AuditRow[]>(me.is_admin ? `/api/v1/audit-logs?${params}` : null, 30000);
  const [verification, setVerification] = useState<(AuditVerification & { at: number }) | null>(null);
  const verify = useAction(async () => setVerification({ ...(await api<AuditVerification>("/api/v1/audit-logs/verify")), at: Date.now() }));

  if (!me.is_admin) {
    return (
      <Page title="Audit Logs">
        <Empty icon="lock" title="Administrators only" action={<LinkButton to="/" icon="dashboard">Dashboard</LinkButton>}>
          The audit journal records who did what. The backend serves it only to the administrator role; your role is {me.role}.
        </Empty>
      </Page>
    );
  }

  const actions = [...new Set((logs.data ?? []).map((r) => r.action))].sort();

  return (
    <Page title="Audit Logs" subtitle="The hash-chained audit journal: every write, decision and export, with its actor, outcome and request id.">
      <div className="grid items-start gap-4 xl:grid-cols-3">
        <Card title="Chain integrity" icon="link" className="xl:col-span-1"
          actions={<Button size="sm" tone="primary" icon="shieldCheck" busy={verify.busy} onClick={() => void verify.run()}>Verify chain</Button>}>
          <div className="space-y-3 text-[13.5px]">
            {verify.error && <ErrorBox error={verify.error} />}
            {verification ? (
              <Notice tone={verification.ok ? "green" : "red"} icon={verification.ok ? "checkCircle" : "xCircle"}
                title={verification.ok ? "The chain is consistent" : "The chain is broken"}>
                {verification.message} · {verification.rows} row(s) checked {fmtRelative(verification.at)}.
              </Notice>
            ) : <p className="text-fg-muted">Recomputes every row's hash from the previous one, in the backend, and reports the first mismatch.</p>}
            <ul className="space-y-1.5 text-[12.5px] text-fg-subtle">
              <li className="flex gap-2"><Icon name="check" className="mt-0.5 size-3.5 shrink-0" />Each row stores a hash of its content and of the previous row, so editing, removing or reordering a row breaks the chain.</li>
              <li className="flex gap-2"><Icon name="info" className="mt-0.5 size-3.5 shrink-0" />It is a hash chain in PostgreSQL, not a blockchain. A privileged database writer could rewrite the whole chain; verification detects tampering, it does not prevent it.</li>
            </ul>
          </div>
        </Card>

        <section className="rounded-2xl border border-line bg-surface shadow-card xl:col-span-2">
          <form className="flex flex-wrap items-end gap-3 border-b border-line px-5 py-3" onSubmit={(e) => { e.preventDefault(); setApplied({ action: action.trim(), resource: resource.trim() }); }}>
            <label className="min-w-40 flex-1">
              <span className="mb-1 block text-[12px] text-fg-subtle">Action</span>
              <input className={inputClass} list="audit-actions" maxLength={64} value={action} onChange={(e) => setAction(e.target.value)} placeholder="e.g. scan.approved" />
              <datalist id="audit-actions">{actions.map((a) => <option key={a} value={a} />)}</datalist>
            </label>
            <label className="min-w-40 flex-1">
              <span className="mb-1 block text-[12px] text-fg-subtle">Resource id</span>
              <input className={inputClass} maxLength={100} value={resource} onChange={(e) => setResource(e.target.value)} placeholder="e.g. a scan id" />
            </label>
            <Select label="Rows" stacked value={String(limit)} onChange={(v) => setLimit(Number(v))}>{LIMITS.map((n) => <option key={n} value={n}>{n}</option>)}</Select>
            <Button type="submit" icon="filter">Apply</Button>
            {(applied.action || applied.resource) && <Button tone="ghost" onClick={() => { setAction(""); setResource(""); setApplied({ action: "", resource: "" }); }}>Clear</Button>}
          </form>
          {logs.error ? <div className="p-5"><ErrorBox error={logs.error} onRetry={logs.reload} /></div>
            : !logs.data ? <div className="p-5"><Loading rows={6} /></div>
              : !logs.data.length ? <div className="p-5"><Empty icon="scroll">No audit event matches.</Empty></div>
                : <ul className="divide-y divide-line">{logs.data.map((r) => <Row key={r.id} r={r} />)}</ul>}
          {logs.data && <p className="border-t border-line px-5 py-2.5 text-[12px] text-fg-subtle">Newest first · {logs.data.length} row(s) shown (max {limit}).</p>}
        </section>
      </div>
    </Page>
  );
}
