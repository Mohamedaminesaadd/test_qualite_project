import { useEffect, useState } from "react";
import { useMe } from "../App";
import { api, enc } from "../api";
import { Badge, Button, Card, ErrorBox, inputClass, KeyValue, Loading, ModeBadge, Notice, Page, SimulatedBanner, StatusBadge, Table, Td } from "../components/ui";
import { WorkflowView } from "../components/workflow";
import { fmtDate, fmtDuration, since } from "../format";
import { useAction, useApi } from "../hooks";
import { Link } from "../router";
import type { Scan, Workflow } from "../types";

const TERMINAL = new Set(["COMPLETED", "FAILED", "CANCELLED"]);

function ApprovalPanel({ scan, onDone }: { scan: Scan; onDone: () => void }) {
  const me = useMe();
  const [comment, setComment] = useState("");
  const request = scan.approval_request!;
  const decide = useAction(async (decision: "approved" | "rejected") => {
    await api(`/api/v1/scans/${enc(scan.scan_id)}/approval`, { json: { decision, plan_sha256: request.plan_sha256, comment } });
    onDone();
  });
  const self = me.separate_approver_required && me.username === scan.created_by;
  return (
    <Card title="Human approval required" className="border-amber-300">
      <div className="space-y-3 text-sm">
        <p>The plan below was produced by agents 1–4 and passed the deterministic policy gate. <strong>Nothing has been sent to the target.</strong> Approving authorizes exactly these tests (bound to the plan hash) until the request expires.</p>
        <KeyValue rows={[
          ["Plan hash", <code key="h" className="break-all">{request.plan_sha256}</code>],
          ["Tests", `${request.test_refs.length} (${Object.entries(request.counts_by_priority).filter(([, n]) => n).map(([p, n]) => `${p}: ${n}`).join(", ")})`],
          ["Categories", <span key="c" className="flex flex-wrap gap-1">{request.categories.map((c) => <Badge key={c}>{c}</Badge>)}</span>],
          ["Endpoints", request.endpoints.join(", ")],
          ["Requested", fmtDate(request.requested_at)],
          ["Expires", fmtDate(request.expires_at)],
        ]} />
        {scan.execution_mode === "lab" && (
          <Notice tone="blue">Lab target: after approval the tests leave only through the controlled executor (scope, payload policy, rate limits, audit log) and the lab's ZAP proxy, and only if the lab execution gate is open. Otherwise the scan fails closed and sends nothing.</Notice>
        )}
        {!me.can_approve ? (
          <Notice tone="gray">Your role ({me.role}) cannot approve. An approver must review this plan.</Notice>
        ) : self ? (
          <Notice tone="gray">You started this scan; a different approver must decide (separation of duties).</Notice>
        ) : (
          <>
            <textarea className={`${inputClass} h-16`} maxLength={500} placeholder="Comment (recorded in the audit log)" value={comment} onChange={(e) => setComment(e.target.value)} />
            <ErrorBox error={decide.error} />
            <div className="flex gap-2">
              <Button tone="approve" disabled={decide.busy} onClick={() => void decide.run("approved")}>✓ Approve plan</Button>
              <Button tone="danger" disabled={decide.busy} onClick={() => void decide.run("rejected")}>✕ Reject</Button>
            </div>
          </>
        )}
      </div>
    </Card>
  );
}

export default function ScanDetail({ scanId }: { scanId: string }) {
  const me = useMe();
  const [poll, setPoll] = useState(3000);
  const scan = useApi<Scan>(`/api/v1/scans/${enc(scanId)}`, poll);
  const flow = useApi<Workflow>(`/api/v1/scans/${enc(scanId)}/workflow`, poll);
  useEffect(() => {
    if (scan.data) setPoll(TERMINAL.has(scan.data.status) ? 30000 : scan.data.status === "WAITING_FOR_APPROVAL" ? 10000 : 3000);
  }, [scan.data]);
  const cancel = useAction(async () => {
    await api(`/api/v1/scans/${enc(scanId)}/cancel`, { method: "POST" });
    scan.reload();
  });
  const s = scan.data;
  const reload = () => { scan.reload(); flow.reload(); };

  return (
    <Page title={`Scan ${scanId}`}
      subtitle={s ? <>Target <strong>{s.target_id}</strong> · specification #{s.specification_id} · started by {s.created_by} on {fmtDate(s.created_at)}</> : undefined}
      actions={s && <>
        <ModeBadge mode={s.execution_mode} /><StatusBadge status={s.status} />
        {me.can_start_scans && !TERMINAL.has(s.status) && <Button tone="danger" disabled={cancel.busy || s.cancel_requested} onClick={() => void cancel.run()}>{s.cancel_requested ? "Cancelling…" : "Cancel scan"}</Button>}
      </>}>
      <ErrorBox error={scan.error ?? cancel.error} />
      {!s && !scan.error && <Loading />}
      {s && (
        <>
          <SimulatedBanner show={s.execution_mode === "simulated"} />
          {s.status === "FAILED" && (
            <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900">
              <strong>Failed: {s.error_code}</strong> — {s.error_message}
              {s.error_message?.includes("LAB-") && <p className="mt-1 text-xs">Fail-closed refusal by the lab execution gate: see docs/INSTALL.md § lab execution. No request reached the target.</p>}
            </div>
          )}
          {s.status === "WAITING_FOR_APPROVAL" && s.approval_request && <ApprovalPanel scan={s} onDone={reload} />}
          <div className="grid gap-4 xl:grid-cols-3">
            <Card title="Seven-agent workflow" className="xl:col-span-2">
              {flow.data ? <WorkflowView flow={flow.data} /> : <Loading />}
            </Card>
            <div className="space-y-4">
              <Card title="Summary">
                <KeyValue rows={[
                  ["Phase", s.phase],
                  ["Started", fmtDate(s.started_at)],
                  ["Finished", fmtDate(s.finished_at)],
                  ["Elapsed", fmtDuration(since(s.started_at, s.finished_at))],
                  ["Options", `${s.options.campaign_max_endpoints ?? "?"} endpoints × ${s.options.campaign_tests_per_endpoint ?? "?"} tests`],
                  ["Agent runs", s.counts.agent_executions],
                  ["Scenarios", s.counts.test_scenarios],
                  ["Test results", s.counts.test_results],
                  ["Evidence", s.counts.evidence],
                  ["Findings", s.counts.vulnerabilities],
                ]} />
                <div className="mt-3 flex flex-wrap gap-3 text-sm">
                  <Link className="text-blue-700 underline" to={`/agents?scan=${scanId}`}>Agents</Link>
                  <Link className="text-blue-700 underline" to={`/analysis?scan=${scanId}`}>Analysis</Link>
                  <Link className="text-blue-700 underline" to={`/findings?scan=${scanId}`}>Findings</Link>
                  <Link className="text-blue-700 underline" to={`/reports?scan=${scanId}`}>Report</Link>
                  <Link className="text-blue-700 underline" to={`/comparison?target=${s.target_id}&scan=${scanId}`}>Compare with ZAP</Link>
                </div>
              </Card>
              <Card title="Stages">
                <Table head={["Stage", "Status", "Attempts", "Duration"]} dense>
                  {s.stages.map((st) => (
                    <tr key={st.stage}>
                      <Td className="font-mono">{st.stage}</Td>
                      <Td><StatusBadge status={st.status} /></Td>
                      <Td className="tabular-nums">{st.attempts ?? ""}</Td>
                      <Td className="tabular-nums">{fmtDuration(st.duration_s)}</Td>
                    </tr>
                  ))}
                </Table>
              </Card>
            </div>
          </div>
        </>
      )}
    </Page>
  );
}
