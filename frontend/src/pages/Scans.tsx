import { useState, type FormEvent } from "react";
import { useMe } from "../App";
import { api } from "../api";
import { Button, Card, Empty, ErrorBox, Field, inputClass, Loading, ModeBadge, Notice, Page, Select, StatusBadge, Table, Td } from "../components/ui";
import { fmtDate, fmtDuration, since } from "../format";
import { useAction, useApi } from "../hooks";
import { Link, navigate, setQuery, useLocation } from "../router";
import type { Scan, ScanList, ScanStatus, Target } from "../types";

const STATUSES: ScanStatus[] = ["PENDING", "RUNNING", "WAITING_FOR_APPROVAL", "COMPLETED", "FAILED", "CANCELLED"];

function NewScan({ targets }: { targets: Target[] }) {
  const { query } = useLocation();
  const withSpecs = targets.filter((t) => t.specifications.length && t.active);
  const [targetId, setTargetId] = useState(query.get("target") ?? withSpecs[0]?.target_id ?? "");
  const target = withSpecs.find((t) => t.target_id === targetId);
  const [specId, setSpecId] = useState(query.get("spec") ?? "");
  const spec = target?.specifications.find((s) => String(s.id) === specId) ?? target?.specifications[0];
  const [endpoints, setEndpoints] = useState(3);
  const [tests, setTests] = useState(2);
  const action = useAction(async () => {
    const scan = await api<Scan>("/api/v1/scans", {
      json: { target_id: targetId, specification_id: spec!.id, options: { campaign_max_endpoints: endpoints, campaign_tests_per_endpoint: tests } },
    });
    navigate(`/scans/${scan.scan_id}`);
  });
  const submit = (e: FormEvent) => { e.preventDefault(); void action.run(); };
  if (!withSpecs.length) return <Empty>No target has a specification yet. <Link className="underline" to="/import">Import one</Link>.</Empty>;
  return (
    <form onSubmit={submit} className="space-y-3">
      <div className="flex flex-wrap gap-4">
        <Select label="Target" value={targetId} onChange={(v) => { setTargetId(v); setSpecId(""); }}>
          {withSpecs.map((t) => <option key={t.target_id} value={t.target_id}>{t.name}{t.execution_mode === "simulated" ? " (SIMULATED)" : ""}</option>)}
        </Select>
        <Select label="Specification" value={String(spec?.id ?? "")} onChange={setSpecId}>
          {target?.specifications.map((s) => <option key={s.id} value={s.id}>#{s.id} {s.title} ({s.operation_count} ops)</option>)}
        </Select>
        <Field label="Endpoints to test"><input type="number" min={1} max={10} value={endpoints} onChange={(e) => setEndpoints(Number(e.target.value))} className={`${inputClass} w-24`} /></Field>
        <Field label="Tests per endpoint"><input type="number" min={1} max={5} value={tests} onChange={(e) => setTests(Number(e.target.value))} className={`${inputClass} w-24`} /></Field>
      </div>
      {target?.execution_mode === "simulated" ? (
        <Notice>⚠ This target is SIMULATED: the agents run for real, but execution uses the mock lab and contacts no system. Results are demonstrations, never experimental results.</Notice>
      ) : (
        <Notice tone="blue">Planning (agents 1–4) starts now. No request is sent to <strong>{target?.name}</strong> before an approver signs the plan; execution also requires the lab execution gate (self-test attestation) to be open.</Notice>
      )}
      <ErrorBox error={action.error} />
      <Button type="submit" tone="primary" disabled={action.busy || !spec}>{action.busy ? "Starting…" : "Start scan (planning)"}</Button>
      <p className="text-xs text-zinc-500">With the local CPU model, each agent run takes several minutes; the page follows progress without blocking the API.</p>
    </form>
  );
}

export default function Scans() {
  const me = useMe();
  const { query } = useLocation();
  const status = query.get("status") ?? "";
  const targetFilter = query.get("target_filter") ?? "";
  const params = new URLSearchParams({ limit: "100" });
  if (status) params.set("status", status);
  if (targetFilter) params.set("target_id", targetFilter);
  const scans = useApi<ScanList>(`/api/v1/scans?${params}`, 5000);
  const targets = useApi<Target[]>("/api/v1/targets");
  const [creating, setCreating] = useState(Boolean(query.get("spec")));

  return (
    <Page title="Security Scans"
      subtitle="Each scan runs the seven-agent workflow: planning (agents 1–4), a deterministic policy gate, a human approval, then execution, analysis and reporting (agents 5–7). Open a scan to follow the workflow and to approve or reject its plan."
      actions={me.can_start_scans && <Button tone="primary" onClick={() => setCreating(!creating)}>{creating ? "Close" : "New scan"}</Button>}>
      {creating && targets.data && <Card title="New scan"><NewScan targets={targets.data} /></Card>}
      <div className="flex flex-wrap gap-4">
        <Select label="Status" value={status} onChange={(v) => setQuery("status", v)}>
          <option value="">all</option>
          {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
        </Select>
        <Select label="Target" value={targetFilter} onChange={(v) => setQuery("target_filter", v)}>
          <option value="">all</option>
          {targets.data?.map((t) => <option key={t.target_id} value={t.target_id}>{t.target_id}</option>)}
        </Select>
      </div>
      <ErrorBox error={scans.error} />
      <Card title={`Scans (${scans.data?.total ?? "…"})`}>
        {!scans.data ? <Loading /> : scans.data.items.length ? (
          <Table head={["Scan", "Target", "Mode", "Status", "Phase", "Approval", "Findings", "Created", "Duration"]}>
            {scans.data.items.map((s) => (
              <tr key={s.scan_id} className="hover:bg-zinc-50">
                <Td><Link className="font-mono text-xs text-blue-700 hover:underline" to={`/scans/${s.scan_id}`}>{s.scan_id}</Link></Td>
                <Td>{s.target_id}</Td>
                <Td><ModeBadge mode={s.execution_mode} /></Td>
                <Td><StatusBadge status={s.status} />{s.cancel_requested && s.status === "RUNNING" && <span className="ml-1 text-xs text-zinc-500">cancelling</span>}</Td>
                <Td className="text-zinc-600">{s.phase}</Td>
                <Td>{s.approval_decision ? <StatusBadge status={s.approval_decision.decision} /> : s.status === "WAITING_FOR_APPROVAL" ? <StatusBadge status="awaiting_human_approval" /> : "—"}</Td>
                <Td className="tabular-nums">{s.counts.vulnerabilities ?? "—"}</Td>
                <Td className="whitespace-nowrap text-xs text-zinc-600">{fmtDate(s.created_at)}<br />{s.created_by}</Td>
                <Td className="whitespace-nowrap tabular-nums">{fmtDuration(since(s.started_at, s.finished_at))}</Td>
              </tr>
            ))}
          </Table>
        ) : <Empty>No scans match.</Empty>}
      </Card>
    </Page>
  );
}
