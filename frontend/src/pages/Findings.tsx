import { useState } from "react";
import { ScanPicker, useSelectedScan } from "../components/pickers";
import { Badge, Card, Empty, ErrorBox, Loading, Page, Pre, Select, SeverityBadge, SimulatedBanner, StatusBadge } from "../components/ui";
import { useApi } from "../hooks";
import type { Finding, Findings as FindingsData, Scan } from "../types";

const ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

function FindingCard({ f }: { f: Finding }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="rounded-lg border border-zinc-200 bg-white p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs text-zinc-500">{f.ref}</span>
            <span className="font-semibold">{f.title}</span>
          </div>
          <div className="mt-1 font-mono text-xs text-zinc-700">{f.method} {f.path}</div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={f.severity} />
          <Badge tone={f.classification === "confirmed" ? "red" : f.classification === "potential" ? "amber" : "gray"}>{f.classification}</Badge>
          <Badge>{f.category}</Badge>
          {f.cvss_score != null && <Badge tone="violet" title={f.cvss_vector ?? ""}>CVSS {f.cvss_score.toFixed(1)}</Badge>}
        </div>
      </div>
      <p className="mt-2 text-sm text-zinc-800">{f.reasoning}</p>
      <p className="mt-2 text-sm"><span className="font-medium text-zinc-700">Remediation: </span>{f.remediation}</p>
      <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-zinc-500">
        <span>strongest signal <code>{f.strongest_signal}</code></span>
        <span>tests {f.test_refs.join(", ") || "—"}</span>
        <button className="text-blue-700 underline" onClick={() => setOpen(!open)}>{open ? "Hide" : "Show"} evidence ({f.evidence.length})</button>
      </div>
      {open && (
        <div className="mt-3 space-y-3">
          {f.evidence.map((e) => (
            <div key={e.ref} className="rounded-md border border-zinc-200 p-3 text-xs">
              <div className="mb-1 flex flex-wrap gap-3 text-zinc-600">
                <span className="font-mono font-semibold text-zinc-900">{e.ref}</span>
                <span>{e.kind}</span>
                <span>test {e.test_ref ?? "baseline"}</span>
                <span>HTTP {e.status_code ?? "—"}</span>
                <span>{e.latency_ms ?? "—"} ms</span>
              </div>
              {e.signals.length > 0 && <div className="mb-1 text-zinc-700">signals: {e.signals.map((s) => String(s.name ?? s.kind ?? JSON.stringify(s))).join(", ")}</div>}
              <Pre>{e.response_excerpt || "(empty body)"}</Pre>
            </div>
          ))}
          {!f.evidence.length && <p className="text-xs text-zinc-500">No evidence attached.</p>}
          <p className="text-xs text-zinc-500">Response excerpts are sanitized (credentials, tokens and personal data redacted) before storage.</p>
        </div>
      )}
    </div>
  );
}

export default function Findings() {
  const scanId = useSelectedScan();
  const [classification, setClassification] = useState("reported");
  const scan = useApi<Scan>(scanId ? `/api/v1/scans/${encodeURIComponent(scanId)}` : null);
  const { data, error } = useApi<FindingsData>(scanId ? `/api/v1/scans/${encodeURIComponent(scanId)}/findings` : null, 15000);
  const shown = (data?.findings ?? [])
    .filter((f) => classification === "all" || (classification === "reported" ? ["confirmed", "potential"].includes(f.classification) : f.classification === classification))
    .sort((a, b) => (ORDER[a.severity] ?? 9) - (ORDER[b.severity] ?? 9));
  return (
    <Page title="Vulnerability Findings" subtitle="Findings of the Security Findings Analyst (agent 6): each is tied to executed tests and sanitized evidence, scored with CVSS 3.1 by code, and mapped to an OWASP API Security Top 10 (2023) category.">
      <div className="flex flex-wrap items-center gap-4">
        <ScanPicker />
        <Select label="Classification" value={classification} onChange={setClassification}>
          <option value="reported">confirmed + potential</option>
          <option value="confirmed">confirmed</option>
          <option value="potential">potential</option>
          <option value="false_positive">false positive</option>
          <option value="inconclusive">inconclusive</option>
          <option value="all">all</option>
        </Select>
        {data && <StatusBadge status={data.status} />}
      </div>
      <SimulatedBanner show={scan.data?.execution_mode === "simulated"} />
      <ErrorBox error={error} />
      {scanId && !data && !error && <Loading />}
      {data && (
        <Card title={`${shown.length} finding(s)`} actions={<span className="text-xs text-zinc-500">{data.scenarios} scenarios · {data.test_results} test results</span>}>
          {shown.length ? <div className="space-y-3">{shown.map((f) => <FindingCard key={f.ref} f={f} />)}</div>
            : <Empty>{data.status === "COMPLETED" ? "No finding with this classification." : `No findings yet (scan is ${data.status}).`}</Empty>}
        </Card>
      )}
    </Page>
  );
}
