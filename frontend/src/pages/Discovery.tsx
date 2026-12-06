import { ScanPicker, useSelectedScan } from "../components/pickers";
import { Badge, Card, Empty, ErrorBox, Loading, Page, Select, SimulatedBanner, Table, Td } from "../components/ui";
import { fmtDate } from "../format";
import { useApi } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { Analysis, Specification, Target } from "../types";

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

function SpecView({ specId }: { specId: string }) {
  const { data, error } = useApi<Specification>(`/api/v1/specifications/${specId}`);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  return (
    <Card title={<>#{data.id} {data.title} <span className="text-sm font-normal text-zinc-500">v{data.api_version} · OpenAPI {data.openapi_version} · {data.operation_count} operations</span></>}
      actions={<span className="text-xs text-zinc-500">imported by {data.imported_by} · {fmtDate(data.imported_at)}</span>}>
      {data.warnings.length > 0 && <p className="mb-2 text-xs text-amber-800">Parser warnings: {data.warnings.join("; ")}</p>}
      <Table head={["Ref", "Method", "Path", "Summary", "Auth", "Parameters", "Body fields"]} dense>
        {data.endpoints.map((e) => (
          <tr key={e.ref}>
            <Td className="font-mono">{e.ref}</Td>
            <Td className="font-mono font-semibold">{e.method}</Td>
            <Td className="font-mono">{e.path}</Td>
            <Td>{e.summary ?? "—"}</Td>
            <Td>{e.auth_required ? <Badge tone="amber">required</Badge> : <Badge>none</Badge>}</Td>
            <Td>{(e.parameters ?? []).map((p) => `${p.name} (${p.location}${p.required ? ", req" : ""})`).join(", ") || "—"}</Td>
            <Td>{(e.request_fields ?? []).map((f) => f.name).join(", ") || "—"}</Td>
          </tr>
        ))}
      </Table>
    </Card>
  );
}

function InventoryView({ scanId }: { scanId: string }) {
  const { data, error } = useApi<Analysis>(`/api/v1/scans/${encodeURIComponent(scanId)}/analysis`, 15000);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const inventory = data.inventory as unknown as InventoryEndpoint[];
  return (
    <Card title="Endpoint inventory produced by the API Architecture Analyst (agent 1)">
      <SimulatedBanner show={data.simulated} />
      {!inventory.length ? (
        <Empty>No inventory yet: the reconnaissance stage has not completed for this scan.</Empty>
      ) : (
        <div className="space-y-3">
          {data.observations.length > 0 && (
            <ul className="list-disc space-y-0.5 pl-5 text-sm text-zinc-700">{data.observations.map((o) => <li key={o}>{o}</li>)}</ul>
          )}
          <Table head={["Ref", "Endpoint", "Auth", "Parameters (semantic)", "Sensitive fields"]} dense>
            {inventory.map((e) => (
              <tr key={e.ref}>
                <Td className="font-mono">{e.ref}</Td>
                <Td><span className="font-mono font-semibold">{e.method}</span> <span className="font-mono">{e.path}</span><div className="text-zinc-500">{e.summary}</div></Td>
                <Td>{e.auth_required ? <Badge tone="amber">{e.auth_schemes.join(", ") || "required"}</Badge> : <Badge>none</Badge>}</Td>
                <Td>{e.parameters.map((p) => (
                  <div key={p.name + p.location}><span className="font-mono">{p.name}</span> <span className="text-zinc-500">{p.location} · {p.semantic}{p.user_controlled ? " · user-controlled" : ""}</span></div>
                ))}</Td>
                <Td>{[...e.request_fields, ...e.response_fields].filter((f) => SENSITIVE.has(f.sensitivity)).map((f) => (
                  <Badge key={f.name} tone={f.sensitivity === "credential" || f.sensitivity === "security_token" ? "red" : "amber"}>{f.name}: {f.sensitivity}</Badge>
                ))}</Td>
              </tr>
            ))}
          </Table>
        </div>
      )}
    </Card>
  );
}

export default function Discovery() {
  const { query } = useLocation();
  const targets = useApi<Target[]>("/api/v1/targets");
  const specs = (targets.data ?? []).flatMap((t) => t.specifications.map((s) => ({ ...s, target: t })));
  const specId = query.get("spec") ?? (specs[0] ? String(specs[0].id) : "");
  const scanId = useSelectedScan();
  return (
    <Page title="API Discovery" subtitle="What the platform knows about each API: the operations parsed deterministically from the imported specification, and the inventory the reconnaissance agent derived from it (parameter semantics, authentication, sensitive fields).">
      <Card title="Imported specification">
        <div className="mb-3">
          <Select label="Specification" value={specId} onChange={(v) => setQuery("spec", v)}>
            {!specs.length && <option value="">none imported</option>}
            {specs.map((s) => <option key={s.id} value={s.id}>#{s.id} {s.title} — {s.target.target_id}</option>)}
          </Select>
        </div>
        {specId ? <SpecView specId={specId} /> : <Empty>Import a specification first.</Empty>}
      </Card>
      <div className="flex flex-wrap items-center gap-3"><ScanPicker /></div>
      {scanId && <InventoryView scanId={scanId} />}
    </Page>
  );
}
