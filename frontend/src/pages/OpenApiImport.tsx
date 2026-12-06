import { useEffect, useRef, useState, type ChangeEvent, type DragEvent, type FormEvent, type ReactNode } from "react";
import { api, enc } from "../api";
import { Icon } from "../components/icons";
import { useToast } from "../components/overlay";
import {
  Badge, Button, Card, cx, Empty, ErrorBox, Field, inputClass, LinkButton, Loading, MethodBadge, ModeBadge, Mono, Notice, Page,
} from "../components/ui";
import { useMe } from "../context";
import { fmtBytes, plural } from "../format";
import { useAction, useApi } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { Specification, Target } from "../types";

// Same limit as the backend default (ApiSettings.spec_max_bytes); the backend enforces its own.
const MAX_BYTES = 2_000_000;

function Step({ n, title, done, children }: { n: number; title: string; done?: boolean; children: ReactNode }) {
  return (
    <section className="relative flex gap-4">
      <span className={cx("flex size-8 shrink-0 items-center justify-center rounded-full text-[13px] font-semibold ring-1 ring-inset", done ? "bg-success/12 text-success ring-success/30" : "bg-accent-fg/12 text-accent-fg ring-accent-fg/30")}>
        {done ? <Icon name="check" className="size-4" /> : n}
      </span>
      <div className="min-w-0 flex-1 pb-2">
        <h2 className="pt-1 text-[15px] font-semibold text-fg">{title}</h2>
        <div className="mt-3">{children}</div>
      </div>
    </section>
  );
}

function Result({ spec }: { spec: Specification }) {
  const me = useMe();
  return (
    <Card>
      <div className="flex flex-wrap items-start gap-4">
        <span className="flex size-11 items-center justify-center rounded-full bg-success/12 text-success"><Icon name="checkCircle" className="size-6" /></span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-[18px] font-semibold text-fg">{spec.created ? "Specification imported" : "Already imported"}</h2>
            <Badge tone={spec.created ? "green" : "gray"}>{spec.created ? "new" : "same content, not stored twice"}</Badge>
          </div>
          <p className="mt-1 text-sm text-fg-muted">#{spec.id} {spec.title} · v{spec.api_version} · OpenAPI {spec.openapi_version} · {plural(spec.operation_count, "operation")}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <LinkButton icon="file" size="sm" to={`/specifications?spec=${spec.id}`}>Open in API Specifications</LinkButton>
          {me.can_start_scans && <LinkButton tone="primary" icon="radar" size="sm" to={`/scans/new?target=${enc(spec.target_id)}&spec=${spec.id}`}>Start a scan</LinkButton>}
        </div>
      </div>
      {spec.warnings.length > 0 && (
        <div className="mt-4"><Notice title={plural(spec.warnings.length, "parser warning")}><ul className="list-disc space-y-0.5 pl-4">{spec.warnings.map((w) => <li key={w}>{w}</li>)}</ul></Notice></div>
      )}
      <div className="mt-4 space-y-1.5">
        <div className="text-[12px] font-medium tracking-wide text-fg-subtle uppercase">Extracted operations</div>
        <ul className="divide-y divide-line rounded-2xl border border-line">
          {spec.endpoints.map((e) => (
            <li key={e.ref} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
              <MethodBadge method={e.method} />
              <Mono className="min-w-0 flex-1 break-all">{e.path}</Mono>
              <span className="text-[12.5px] text-fg-muted">{e.summary ?? ""}</span>
              {e.auth_required && <Badge tone="amber"><Icon name="lock" className="size-3" />auth</Badge>}
              <span className="font-mono text-[11.5px] text-fg-subtle">{e.ref}</span>
            </li>
          ))}
        </ul>
      </div>
    </Card>
  );
}

export default function OpenApiImport() {
  const me = useMe();
  const toast = useToast();
  const { query } = useLocation();
  const targets = useApi<Target[]>("/api/v1/targets");
  const target = query.get("target") ?? "";
  const [name, setName] = useState("");
  const [content, setContent] = useState("");
  const [fileInfo, setFileInfo] = useState<{ name: string; size: number } | null>(null);
  const [fileError, setFileError] = useState<string>();
  const [drag, setDrag] = useState(false);
  const [result, setResult] = useState<Specification>();
  const fileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (targets.data?.length && !targets.data.some((t) => t.target_id === target)) setQuery("target", targets.data[0].target_id);
  }, [targets.data, target]);

  const readFile = async (file: File | undefined) => {
    setFileError(undefined);
    if (!file) return;
    if (file.size > MAX_BYTES) return setFileError(`This file is ${fmtBytes(file.size)}; the limit is ${fmtBytes(MAX_BYTES)}.`);
    setName(file.name.replace(/[^A-Za-z0-9._-]/g, "_"));
    setFileInfo({ name: file.name, size: file.size });
    setContent(await file.text());
    setResult(undefined);
  };
  const onFile = (e: ChangeEvent<HTMLInputElement>) => void readFile(e.target.files?.[0]);
  const onDrop = (e: DragEvent) => { e.preventDefault(); setDrag(false); void readFile(e.dataTransfer.files?.[0]); };

  const action = useAction(async () => {
    const spec = await api<Specification>("/api/v1/specifications/import", { json: { target_id: target, name, content } });
    setResult(spec);
    toast({ tone: "success", title: spec.created ? "Specification imported" : "Already imported", description: `${spec.title}: ${plural(spec.operation_count, "operation")}${spec.warnings.length ? `, ${plural(spec.warnings.length, "warning")}` : ""}.` });
  });
  const submit = (e: FormEvent) => { e.preventDefault(); void action.run(); };

  const nameValid = /^[A-Za-z0-9._-]{1,200}$/.test(name);
  const bytes = new Blob([content]).size;
  const ready = me.can_start_scans && Boolean(target) && nameValid && content.length >= 10 && bytes <= MAX_BYTES;
  const selected = targets.data?.find((t) => t.target_id === target);

  return (
    <Page title="Import an OpenAPI specification"
      subtitle="The document is untrusted input: deterministic code parses it with size, depth and reference limits, no remote references and no URL fetching. Only its operations are kept.">
      {!me.can_start_scans && <Notice tone="gray" icon="lock">Your role ({me.role}) can view specifications but not import them.</Notice>}

      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        <form onSubmit={submit} className="space-y-6 rounded-3xl border border-line bg-surface p-5 shadow-card sm:p-7">
          <Step n={1} title="Choose the authorized target" done={Boolean(selected)}>
            {targets.error ? <ErrorBox error={targets.error} onRetry={targets.reload} /> : !targets.data ? <Loading rows={2} /> : !targets.data.length ? (
              <Empty icon="target">No target is registered.</Empty>
            ) : (
              <div role="radiogroup" aria-label="Target" className="grid gap-2 sm:grid-cols-2">
                {targets.data.map((t) => {
                  const active = t.target_id === target;
                  return (
                    <button key={t.target_id} type="button" role="radio" aria-checked={active} onClick={() => setQuery("target", t.target_id)}
                      className={cx("flex items-start gap-3 rounded-2xl border p-3 text-left transition", active ? "border-accent-fg bg-accent-fg/[0.07] ring-2 ring-accent-fg/25" : "border-line hover:border-line-strong hover:bg-fg/[0.02]")}>
                      <span className={cx("mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border-2", active ? "border-accent-fg" : "border-line-strong")}>{active && <span className="size-2 rounded-full bg-accent-fg" />}</span>
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-center gap-2"><span className="font-semibold text-fg">{t.name}</span><ModeBadge mode={t.execution_mode} /></span>
                        <span className="block font-mono text-[12px] text-fg-subtle">{t.target_id}</span>
                        <span className="block text-[12px] text-fg-subtle">{plural(t.specifications.length, "specification")} imported</span>
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </Step>

          <Step n={2} title="Provide the document" done={content.length >= 10}>
            <div onDragOver={(e) => { e.preventDefault(); setDrag(true); }} onDragLeave={() => setDrag(false)} onDrop={onDrop}
              className={cx("flex flex-col items-center justify-center rounded-2xl border-2 border-dashed px-6 py-8 text-center transition", drag ? "border-accent-fg bg-accent-fg/[0.06]" : "border-line-strong")}>
              <span className="flex size-12 items-center justify-center rounded-full bg-accent-fg/12 text-accent-fg"><Icon name="upload" className="size-6" /></span>
              {fileInfo ? (
                <p className="mt-3 text-sm text-fg"><span className="font-semibold">{fileInfo.name}</span> <span className="text-fg-subtle">· {fmtBytes(fileInfo.size)}</span></p>
              ) : <p className="mt-3 text-sm font-medium text-fg">Drop a YAML or JSON file here</p>}
              <p className="mt-1 text-[12.5px] text-fg-subtle">Up to {fmtBytes(MAX_BYTES)}. Nothing is sent until you press Import.</p>
              <Button size="sm" icon="file" className="mt-3" onClick={() => fileRef.current?.click()}>{fileInfo ? "Choose another file" : "Choose a file"}</Button>
              <input ref={fileRef} type="file" accept=".yaml,.yml,.json" onChange={onFile} className="sr-only" tabIndex={-1} aria-hidden />
            </div>
            {fileError && <div className="mt-3"><ErrorBox error={new Error(fileError)} /></div>}
            <div className="mt-4 grid gap-4">
              <Field label="Name" hint="Letters, digits, dot, dash and underscore" error={name && !nameValid ? "Only letters, digits, dot, dash and underscore." : undefined}>
                <input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} placeholder="library-lab-openapi.yaml" spellCheck={false} />
              </Field>
              <Field label="Content" hint={content ? `${fmtBytes(bytes)} · you can also paste the document here` : "Or paste the document here"}>
                <textarea className={`${inputClass} h-56 font-mono text-[12px] leading-relaxed`} spellCheck={false} value={content}
                  onChange={(e) => { setContent(e.target.value); setFileInfo(null); setResult(undefined); }} placeholder="openapi: 3.0.3 …" />
              </Field>
            </div>
          </Step>

          <Step n={3} title="Import" done={Boolean(result)}>
            <div className="space-y-3">
              <ErrorBox error={action.error} />
              <div className="flex flex-wrap items-center gap-3">
                <Button type="submit" tone="primary" size="lg" icon="upload" busy={action.busy} disabled={!ready}>
                  {action.busy ? "Uploading and parsing…" : "Import specification"}
                </Button>
                {!ready && me.can_start_scans && <span className="text-[12.5px] text-fg-subtle">Choose a target, a valid name and a document first.</span>}
              </div>
            </div>
          </Step>
        </form>

        <aside className="space-y-3 xl:sticky xl:top-20">
          <Card title="What happens" icon="info">
            <ol className="space-y-3 text-[13.5px] text-fg-muted">
              <li className="flex gap-2.5"><Icon name="shield" className="mt-0.5 size-4 text-accent-fg" />The backend checks your role, the target and the size limit.</li>
              <li className="flex gap-2.5"><Icon name="code" className="mt-0.5 size-4 text-accent-fg" />A safe parser extracts the operations. It never follows URLs or remote references.</li>
              <li className="flex gap-2.5"><Icon name="hash" className="mt-0.5 size-4 text-accent-fg" />Identical content for the same target is recognized by its hash and not stored twice.</li>
              <li className="flex gap-2.5"><Icon name="scroll" className="mt-0.5 size-4 text-accent-fg" />A new import is recorded in the audit journal.</li>
            </ol>
          </Card>
        </aside>
      </div>

      {result && <Result spec={result} />}
    </Page>
  );
}
