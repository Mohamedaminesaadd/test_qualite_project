import { useState, type ChangeEvent, type FormEvent } from "react";
import { useMe } from "../App";
import { api } from "../api";
import { TargetPicker, useSelectedTarget } from "../components/pickers";
import { Badge, Button, Card, ErrorBox, Field, inputClass, Notice, Page, Table, Td } from "../components/ui";
import { useAction } from "../hooks";
import { Link } from "../router";
import type { Specification } from "../types";

const MAX_BYTES = 2_000_000;

export default function OpenApiImport() {
  const me = useMe();
  const target = useSelectedTarget();
  const [name, setName] = useState("");
  const [content, setContent] = useState("");
  const [result, setResult] = useState<Specification>();
  const [fileError, setFileError] = useState<string>();

  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    setFileError(undefined);
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > MAX_BYTES) return setFileError(`file is larger than ${MAX_BYTES / 1e6} MB`);
    setName(file.name.replace(/[^A-Za-z0-9._-]/g, "_"));
    setContent(await file.text());
  };

  const action = useAction(async () => {
    const spec = await api<Specification>("/api/v1/specifications/import", { json: { target_id: target, name, content } });
    setResult(spec);
  });
  const submit = (e: FormEvent) => { e.preventDefault(); void action.run(); };

  return (
    <Page title="OpenAPI Import"
      subtitle="Import an OpenAPI 3.x description for a registered target. The document is treated as untrusted input: it is parsed by deterministic code (size, depth and reference limits, no remote references, no URL fetching) and only its operations are kept.">
      {!me.can_start_scans && <Notice>Your role ({me.role}) can view specifications but not import them.</Notice>}
      <Card title="Specification">
        <form onSubmit={submit} className="space-y-4">
          <TargetPicker />
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="File" hint="YAML or JSON, up to 2 MB. Nothing is sent until you press Import.">
              <input type="file" accept=".yaml,.yml,.json" onChange={onFile} className="text-sm" />
            </Field>
            <Field label="Name" hint="letters, digits, dot, dash, underscore">
              <input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} placeholder="library-lab-openapi.yaml" />
            </Field>
          </div>
          <Field label="Content">
            <textarea className={`${inputClass} h-56 font-mono text-xs`} spellCheck={false} value={content} onChange={(e) => setContent(e.target.value)} placeholder="openapi: 3.0.3 …" />
          </Field>
          {fileError && <ErrorBox error={new Error(fileError)} />}
          <ErrorBox error={action.error} />
          <Button type="submit" tone="primary" disabled={!me.can_start_scans || action.busy || !target || !name || content.length < 10}>
            {action.busy ? "Importing…" : "Import"}
          </Button>
        </form>
      </Card>

      {result && (
        <Card title={<>Imported #{result.id}: {result.title} <span className="text-sm font-normal text-zinc-500">v{result.api_version} · OpenAPI {result.openapi_version}</span></>}
          actions={<><Badge tone={result.created ? "green" : "gray"}>{result.created ? "new" : "already imported (same content)"}</Badge>
            <Link className="text-sm text-blue-700 underline" to={`/discovery?spec=${result.id}`}>Open in API Discovery</Link>
            <Link className="text-sm text-blue-700 underline" to={`/scans?target=${result.target_id}&spec=${result.id}`}>Start a scan</Link></>}>
          {result.warnings.length > 0 && (
            <Notice><strong>Parser warnings</strong><ul className="mt-1 list-disc pl-5">{result.warnings.map((w) => <li key={w}>{w}</li>)}</ul></Notice>
          )}
          <div className="mt-3">
            <Table head={["Ref", "Method", "Path", "Summary", "Auth"]} dense>
              {result.endpoints.map((e) => (
                <tr key={e.ref}><Td className="font-mono">{e.ref}</Td><Td className="font-mono">{e.method}</Td><Td className="font-mono">{e.path}</Td><Td>{e.summary ?? "—"}</Td><Td>{e.auth_required ? "required" : "none"}</Td></tr>
              ))}
            </Table>
          </div>
        </Card>
      )}
    </Page>
  );
}
