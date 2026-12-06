import { useMemo } from "react";
import { CountBars } from "../components/charts";
import { ScanPicker, useSelectedScan } from "../components/pickers";
import { Badge, Card, Empty, ErrorBox, Loading, Page, SimulatedBanner, Table, Td } from "../components/ui";
import { useApi } from "../hooks";
import type { Analysis as AnalysisData } from "../types";

const VALIDATION_TONE: Record<string, "green" | "red" | "amber" | "gray"> = {
  approve: "green", approved: "green", reject: "red", rejected: "red", needs_human_review: "amber",
};

export default function Analysis() {
  const scanId = useSelectedScan();
  const { data, error } = useApi<AnalysisData>(scanId ? `/api/v1/scans/${encodeURIComponent(scanId)}/analysis` : null, 15000);
  const byCategory = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const r of data?.risks ?? []) counts[r.category] = (counts[r.category] ?? 0) + 1;
    return Object.entries(counts).sort().map(([label, value]) => ({ label, value }));
  }, [data]);

  return (
    <Page title="Security Analysis"
      subtitle="Risks identified by the API Security Specialist (agent 2), the test scenarios designed by the Security Test Designer (agent 3), and how each scenario fared with the Payload Validator (agent 4) and the deterministic policy gate.">
      <div className="flex flex-wrap items-center gap-3"><ScanPicker /></div>
      <ErrorBox error={error} />
      {scanId && !data && !error && <Loading />}
      {data && (
        <>
          <SimulatedBanner show={data.simulated} />
          <div className="grid gap-4 lg:grid-cols-3">
            <Card title="Risks by OWASP API category">
              {byCategory.length ? <CountBars rows={byCategory} /> : <Empty>No risk assessment yet.</Empty>}
            </Card>
            <Card title={`Risks (${data.risks.length})`} className="lg:col-span-2">
              {data.risks.length ? (
                <Table head={["Endpoint", "Category", "Risk", "Likelihood", "Impact", "Priority", "Rationale"]} dense>
                  {data.risks.map((r, i) => (
                    <tr key={i}>
                      <Td className="font-mono">{r.endpoint_ref}</Td>
                      <Td><Badge>{r.category}</Badge></Td>
                      <Td className="font-medium">{String(r.title ?? "")}</Td>
                      <Td>{r.likelihood}</Td>
                      <Td>{r.impact}</Td>
                      <Td><Badge tone={r.priority === "P1" ? "red" : r.priority === "P2" ? "amber" : "gray"}>{r.priority}</Badge></Td>
                      <Td className="max-w-md text-zinc-700">{r.rationale}</Td>
                    </tr>
                  ))}
                </Table>
              ) : <Empty>The risk analysis stage has not completed.</Empty>}
            </Card>
          </div>
          <Card title={`Test scenarios (${data.scenarios.length})`}>
            {data.scenarios.length ? (
              <Table head={["Ref", "Endpoint", "Category", "Technique", "Profile", "Priority", "Validator", "Policy gate", "Executable", "Expected secure behaviour"]} dense>
                {data.scenarios.map((s) => (
                  <tr key={s.ref}>
                    <Td className="font-mono">{s.ref}</Td>
                    <Td className="font-mono">{s.endpoint_ref}</Td>
                    <Td><Badge>{s.category}</Badge></Td>
                    <Td className="font-mono">{s.technique_id}</Td>
                    <Td>{s.auth_profile}</Td>
                    <Td>{s.priority}</Td>
                    <Td><Badge tone={VALIDATION_TONE[s.validation_status] ?? "gray"}>{s.validation_status.replaceAll("_", " ")}</Badge></Td>
                    <Td>{s.policy_allowed == null ? "—" : s.policy_allowed ? <Badge tone="green">✓ allowed</Badge> : <Badge tone="red">✕ blocked{s.rule_ids.length ? ` (${s.rule_ids.join(", ")})` : ""}</Badge>}</Td>
                    <Td>{s.executable ? "yes" : "no"}</Td>
                    <Td className="max-w-xs text-zinc-700">{s.expected_secure_behavior}</Td>
                  </tr>
                ))}
              </Table>
            ) : <Empty>No scenarios designed yet.</Empty>}
            <p className="mt-2 text-xs text-zinc-500">Payloads come only from the reviewed safe testing catalogue; the gate re-validates every scenario by code regardless of the validator agent's verdict.</p>
          </Card>
        </>
      )}
    </Page>
  );
}
