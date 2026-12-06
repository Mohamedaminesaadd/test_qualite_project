import { useMemo, useState } from "react";
import { enc } from "../api";
import { CountBars } from "../components/charts";
import { Icon } from "../components/icons";
import { ScanContextBar, useSelectedScan } from "../components/pickers";
import {
  Badge, Card, CategoryBadge, CodeBlock, cx, Empty, ErrorBox, Loading, MethodBadge, Mono, Page, Segmented, SimulatedBanner, Stat,
} from "../components/ui";
import { useApi } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { Analysis as AnalysisData, Scenario } from "../types";

interface InventoryEndpoint {
  ref: string;
  method: string;
  path: string;
  summary: string;
  auth_required: boolean;
  auth_schemes: string[];
  parameters: { name: string; location: string; data_type: string; required: boolean; semantic: string; user_controlled: boolean }[];
  request_fields: { name: string; data_type: string; sensitivity: string }[];
  response_fields: { name: string; data_type: string; sensitivity: string }[];
}

const SENSITIVE = new Set(["credential", "security_token", "personal_data", "authorization", "financial"]);
const VERDICT: Record<string, { tone: "green" | "red" | "amber" | "gray"; label: string }> = {
  approve: { tone: "green", label: "approved" }, approved: { tone: "green", label: "approved" },
  reject: { tone: "red", label: "rejected" }, rejected: { tone: "red", label: "rejected" },
  needs_human_review: { tone: "amber", label: "needs human review" },
};
const PRIORITY_TONE: Record<string, "red" | "amber" | "gray"> = { P1: "red", P2: "amber" };

function ScenarioCard({ s }: { s: Scenario }) {
  const [open, setOpen] = useState(false);
  const v = VERDICT[s.validation_status] ?? { tone: "gray" as const, label: s.validation_status.replaceAll("_", " ") };
  return (
    <li className="rounded-2xl border border-line bg-surface-2/40">
      <button type="button" onClick={() => setOpen(!open)} aria-expanded={open} className="flex w-full flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3 text-left">
        <Mono className="text-fg-subtle">{s.ref}</Mono>
        <span className="min-w-0 flex-1 basis-60">
          <span className="block font-medium text-fg">{s.technique_id}</span>
          <span className="block text-[12.5px] text-fg-muted">{s.endpoint_ref} · profile {s.auth_profile}</span>
        </span>
        <CategoryBadge category={s.category} />
        <Badge tone={PRIORITY_TONE[s.priority] ?? "gray"}>{s.priority}</Badge>
        <Badge tone={v.tone} title="Payload Validator agent (agent 4)">validator: {v.label}</Badge>
        {s.policy_allowed == null ? <Badge>policy: —</Badge> : s.policy_allowed ? <Badge tone="green"><Icon name="shield" className="size-3" />policy: allowed</Badge>
          : <Badge tone="red" title={s.rule_ids.join(", ")}><Icon name="shield" className="size-3" />policy: blocked</Badge>}
        <Badge tone={s.executable ? "blue" : "gray"}>{s.executable ? "executable" : "not executable"}</Badge>
        <Icon name="chevronDown" className={cx("size-4 text-fg-subtle transition", open && "rotate-180")} />
      </button>
      {open && (
        <div className="space-y-3 border-t border-line px-4 py-3 text-[13.5px]">
          <p className="text-fg"><span className="font-medium">Expected secure behaviour: </span><span className="text-fg-muted">{s.expected_secure_behavior}</span></p>
          {s.rationale && <p><span className="font-medium text-fg">Rationale: </span><span className="text-fg-muted">{s.rationale}</span></p>}
          {s.detectors.length > 0 && <p className="flex flex-wrap items-center gap-1.5"><span className="font-medium text-fg">Detectors:</span>{s.detectors.map((d) => <Badge key={d}>{d}</Badge>)}</p>}
          {!s.policy_allowed && s.rule_ids.length > 0 && <p className="text-danger"><span className="font-medium">Blocked by rules: </span>{s.rule_ids.join(", ")}</p>}
          {s.mutations.length > 0 && <CodeBlock label="Test input (mutations from the safe catalogue)">{JSON.stringify(s.mutations, null, 2)}</CodeBlock>}
        </div>
      )}
    </li>
  );
}

export default function Analysis() {
  const scanId = useSelectedScan();
  const { query } = useLocation();
  const tab = (query.get("tab") ?? "scenarios") as "inventory" | "risks" | "scenarios";
  const { data, error, reload } = useApi<AnalysisData>(scanId ? `/api/v1/scans/${enc(scanId)}/analysis` : null, 15000);
  const byCategory = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const r of data?.risks ?? []) counts[r.category] = (counts[r.category] ?? 0) + 1;
    return Object.entries(counts).sort().map(([label, value]) => ({ label: label.split(" ")[0].replace(":2023", ""), value }));
  }, [data]);
  const inventory = (data?.inventory ?? []) as unknown as InventoryEndpoint[];
  const sc = data?.scenarios ?? [];

  return (
    <Page title="Test Plan"
      subtitle="What agents 1–4 produced for a scan: the endpoint inventory, the risks, and the test scenarios. Each scenario shows the Payload Validator's verdict and the deterministic policy gate's decision.">
      <ScanContextBar />
      {error && <ErrorBox error={error} onRetry={reload} />}
      {scanId && !data && !error && <Card><Loading rows={5} /></Card>}
      {data && (
        <>
          <SimulatedBanner show={data.simulated} />
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Stat label="Endpoints inventoried" value={inventory.length} icon="file" tone="cyan" hint="Agent 1 · reconnaissance" />
            <Stat label="Risks" value={data.risks.length} icon="alert" tone="amber" hint="Agent 2 · security analyst" />
            <Stat label="Test scenarios" value={sc.length} icon="checklist" tone="blue" hint={`${sc.filter((s) => ["approve", "approved"].includes(s.validation_status)).length} approved by agent 4`} />
            <Stat label="Executable after policy" value={sc.filter((s) => s.executable).length} icon="shield" tone="green" hint={`${sc.filter((s) => s.policy_allowed === false).length} blocked by the gate`} />
          </div>

          <Segmented label="Section" value={tab} onChange={(v) => setQuery("tab", v)} options={[
            { value: "inventory", label: "Inventory", count: inventory.length },
            { value: "risks", label: "Risks", count: data.risks.length },
            { value: "scenarios", label: "Scenarios", count: sc.length },
          ]} />

          {tab === "inventory" && (
            <Card title="Endpoint inventory" icon="file" subtitle="Produced by the API Reconnaissance Agent (agent 1) from the imported specification">
              {!inventory.length ? <Empty icon="file">No inventory yet: the reconnaissance stage has not completed for this scan.</Empty> : (
                <div className="space-y-4">
                  {data.observations.length > 0 && (
                    <ul className="space-y-1 rounded-2xl bg-surface-2/60 p-4 text-[13.5px] text-fg-muted">{data.observations.map((o) => <li key={o} className="flex gap-2"><Icon name="info" className="mt-0.5 size-4 text-fg-subtle" />{o}</li>)}</ul>
                  )}
                  <ul className="grid gap-3 lg:grid-cols-2">
                    {inventory.map((e) => {
                      const sensitive = [...(e.request_fields ?? []), ...(e.response_fields ?? [])].filter((f) => SENSITIVE.has(f.sensitivity));
                      return (
                        <li key={e.ref} className="rounded-2xl border border-line p-4">
                          <div className="flex flex-wrap items-center gap-2">
                            <MethodBadge method={e.method} /><Mono className="min-w-0 flex-1 break-all">{e.path}</Mono><Mono className="text-fg-subtle">{e.ref}</Mono>
                          </div>
                          {e.summary && <p className="mt-1.5 text-[13px] text-fg-muted">{e.summary}</p>}
                          <div className="mt-2 flex flex-wrap gap-1.5">
                            {e.auth_required ? <Badge tone="amber"><Icon name="lock" className="size-3" />{e.auth_schemes?.join(", ") || "auth required"}</Badge> : <Badge>no auth</Badge>}
                            {sensitive.map((f) => <Badge key={f.name} tone={f.sensitivity === "credential" || f.sensitivity === "security_token" ? "red" : "amber"}>{f.name}: {f.sensitivity.replaceAll("_", " ")}</Badge>)}
                          </div>
                          {(e.parameters ?? []).length > 0 && (
                            <ul className="mt-2.5 space-y-0.5 text-[12.5px]">
                              {e.parameters.map((p) => (
                                <li key={p.name + p.location}><Mono>{p.name}</Mono> <span className="text-fg-subtle">{p.location} · {p.semantic}{p.user_controlled ? " · user-controlled" : ""}</span></li>
                              ))}
                            </ul>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                </div>
              )}
            </Card>
          )}

          {tab === "risks" && (
            <div className="grid items-start gap-4 xl:grid-cols-3">
              <Card title="Risks by OWASP API category" icon="alert">
                {byCategory.length ? <CountBars label="Risks by OWASP API category" rows={byCategory} /> : <Empty icon="alert">No risk assessment yet.</Empty>}
              </Card>
              <Card title={`Risks (${data.risks.length})`} icon="checklist" className="xl:col-span-2" subtitle="Identified by the Security Analyst Agent (agent 2)">
                {data.risks.length ? (
                  <ul className="space-y-2">
                    {data.risks.map((r, i) => (
                      <li key={i} className="rounded-2xl border border-line p-3.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <Mono className="text-fg-subtle">{r.endpoint_ref}</Mono>
                          <span className="min-w-0 flex-1 font-medium text-fg">{String(r.title ?? r.category)}</span>
                          <CategoryBadge category={r.category} />
                          {r.priority && <Badge tone={PRIORITY_TONE[r.priority] ?? "gray"}>{r.priority}</Badge>}
                        </div>
                        <div className="mt-1.5 flex flex-wrap gap-3 text-[12.5px] text-fg-subtle">
                          {r.likelihood && <span>likelihood <span className="font-medium text-fg-muted">{r.likelihood}</span></span>}
                          {r.impact && <span>impact <span className="font-medium text-fg-muted">{r.impact}</span></span>}
                        </div>
                        {r.rationale && <p className="mt-1.5 text-[13px] leading-relaxed text-fg-muted">{r.rationale}</p>}
                      </li>
                    ))}
                  </ul>
                ) : <Empty icon="alert">The risk analysis stage has not completed.</Empty>}
              </Card>
            </div>
          )}

          {tab === "scenarios" && (
            <Card title={`Test scenarios (${sc.length})`} icon="checklist" subtitle="Designed by the Test Scenario Generator (agent 3). Select one to see its test input.">
              {sc.length ? <ul className="space-y-2">{sc.map((s) => <ScenarioCard key={s.ref} s={s} />)}</ul> : <Empty icon="checklist">No scenarios designed yet.</Empty>}
              <p className="mt-3 text-[12.5px] text-fg-subtle">Payloads come only from the reviewed safe testing catalogue. The gate re-validates every scenario by code, whatever the validator agent said.</p>
            </Card>
          )}
        </>
      )}
    </Page>
  );
}
