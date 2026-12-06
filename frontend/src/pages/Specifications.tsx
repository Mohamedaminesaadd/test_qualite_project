import { Fragment, useMemo, useState, type ReactNode } from "react";
import { enc } from "../api";
import { Icon } from "../components/icons";
import {
  Badge, Card, Chip, CopyButton, cx, Empty, ErrorBox, KeyValue, LinkButton, Loading, MethodBadge, ModeBadge, Mono, Notice, Page, SearchInput, Select, Skeleton,
} from "../components/ui";
import { useMe } from "../context";
import { fmtBytes, fmtDateLong, plural, shortHash } from "../format";
import { useApi } from "../hooks";
import { Link, setQuery, useLocation } from "../router";
import type { Endpoint, Specification, Target } from "../types";

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

function EndpointRow({ e }: { e: Endpoint }) {
  const [open, setOpen] = useState(false);
  const params = e.parameters ?? [];
  const fields = e.request_fields ?? [];
  const more = params.length + fields.length > 0;
  return (
    <Fragment>
      <tr className={cx(more && "cursor-pointer hover:bg-fg/[0.03]")} onClick={() => more && setOpen(!open)}>
        <td className="py-2.5 pr-3 align-top"><MethodBadge method={e.method} /></td>
        <td className="py-2.5 pr-3 align-top">
          <div className="font-mono text-[13px] break-all text-fg">{e.path}</div>
          <div className="text-[12.5px] text-fg-muted">{e.summary ?? <span className="text-fg-subtle">No summary</span>}</div>
        </td>
        <td className="hidden py-2.5 pr-3 align-top font-mono text-[12px] text-fg-subtle sm:table-cell">{e.ref}</td>
        <td className="py-2.5 pr-3 align-top">{e.auth_required ? <Badge tone="amber"><Icon name="lock" className="size-3" />auth</Badge> : <Badge>public</Badge>}</td>
        <td className="py-2.5 text-right align-top text-[12px] text-fg-subtle">
          {more && <span className="inline-flex items-center gap-1">{params.length + fields.length}<Icon name="chevronDown" className={cx("size-4 transition", open && "rotate-180")} /></span>}
        </td>
      </tr>
      {open && (
        <tr>
          <td colSpan={5} className="pb-3">
            <div className="grid gap-3 rounded-2xl bg-surface-2/70 p-3 sm:grid-cols-2">
              <div>
                <div className="mb-1 text-[12px] font-medium tracking-wide text-fg-subtle uppercase">Parameters</div>
                {params.length ? (
                  <ul className="space-y-1 text-[13px]">{params.map((p) => (
                    <li key={p.name + p.location}><Mono>{p.name}</Mono> <span className="text-fg-subtle">{p.location}{p.data_type ? ` · ${p.data_type}` : ""}{p.required ? " · required" : ""}</span></li>
                  ))}</ul>
                ) : <span className="text-[13px] text-fg-subtle">None</span>}
              </div>
              <div>
                <div className="mb-1 text-[12px] font-medium tracking-wide text-fg-subtle uppercase">Request body fields</div>
                {fields.length ? (
                  <ul className="space-y-1 text-[13px]">{fields.map((f) => (
                    <li key={f.name}><Mono>{f.name}</Mono> <span className="text-fg-subtle">{f.data_type ?? ""}{f.required ? " · required" : ""}</span></li>
                  ))}</ul>
                ) : <span className="text-[13px] text-fg-subtle">None</span>}
              </div>
            </div>
          </td>
        </tr>
      )}
    </Fragment>
  );
}

function SpecView({ specId, target }: { specId: string; target?: Target }) {
  const me = useMe();
  const { data, error, reload } = useApi<Specification>(`/api/v1/specifications/${enc(specId)}`);
  const [search, setSearch] = useState("");
  const [methods, setMethods] = useState<string[]>([]);
  const endpoints = useMemo(() => (data?.endpoints ?? []).filter((e) =>
    (!methods.length || methods.includes(e.method.toUpperCase())) &&
    (!search || `${e.method} ${e.path} ${e.summary ?? ""} ${e.operation_id ?? ""} ${e.ref}`.toLowerCase().includes(search.toLowerCase()))), [data, search, methods]);
  if (error) return <ErrorBox error={error} onRetry={reload} />;
  if (!data) return <Card><Loading rows={6} /></Card>;
  const present = METHODS.filter((m) => data.endpoints.some((e) => e.method.toUpperCase() === m));
  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-[20px] font-semibold tracking-[-0.015em] text-fg">{data.title}</h2>
              <Badge>v{data.api_version}</Badge><Badge tone="cyan">OpenAPI {data.openapi_version}</Badge>
            </div>
            <p className="mt-1 text-[13px] text-fg-muted">#{data.id} · {data.name} · {plural(data.operation_count, "operation")} · imported by {data.imported_by} {fmtDateLong(data.imported_at)}</p>
          </div>
          <div className="flex flex-wrap gap-2">
            {me.can_start_scans && target?.active && <LinkButton tone="primary" icon="radar" size="sm" to={`/scans/new?target=${enc(data.target_id)}&spec=${data.id}`}>Scan with this spec</LinkButton>}
          </div>
        </div>
        <KeyValue className="mt-4" rows={[
          ["Target", target ? <Link key="t" to={`/targets?target=${enc(target.target_id)}`} className="inline-flex items-center gap-2 text-accent-fg hover:underline">{target.name} <ModeBadge mode={target.execution_mode} /></Link> : data.target_id],
          ...(data.sha256 ? [["SHA-256", <span key="h" className="inline-flex items-center gap-1"><Mono>{shortHash(data.sha256, 16)}</Mono><CopyButton text={data.sha256} /></span>] as [string, ReactNode]] : []),
          ...(data.size_bytes != null ? [["Size", fmtBytes(data.size_bytes)] as [string, string]] : []),
        ]} />
        {data.warnings.length > 0 && (
          <div className="mt-4"><Notice title={`${plural(data.warnings.length, "parser warning")}`}><ul className="list-disc space-y-0.5 pl-4">{data.warnings.map((w) => <li key={w}>{w}</li>)}</ul></Notice></div>
        )}
      </Card>

      <Card title={`Operations (${endpoints.length}${endpoints.length !== data.endpoints.length ? ` of ${data.endpoints.length}` : ""})`} icon="code"
        subtitle="Parsed by deterministic code from the imported document. Select a row to see its parameters.">
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <SearchInput value={search} onChange={setSearch} placeholder="Search path, summary or ref" className="w-full sm:w-80" />
          {present.map((m) => <Chip key={m} active={methods.includes(m)} onClick={() => setMethods(methods.includes(m) ? methods.filter((x) => x !== m) : [...methods, m])}>{m}</Chip>)}
        </div>
        {endpoints.length ? (
          <div className="-mx-5 overflow-x-auto px-5">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-line text-[11.5px] tracking-wide text-fg-subtle uppercase">
                <tr><th className="py-2 pr-3 font-medium">Method</th><th className="py-2 pr-3 font-medium">Path</th><th className="hidden py-2 pr-3 font-medium sm:table-cell">Ref</th><th className="py-2 pr-3 font-medium">Auth</th><th className="py-2" /></tr>
              </thead>
              <tbody className="divide-y divide-line">{endpoints.map((e) => <EndpointRow key={e.ref} e={e} />)}</tbody>
            </table>
          </div>
        ) : <Empty icon="search">No operation matches.</Empty>}
      </Card>
    </div>
  );
}

export default function Specifications() {
  const me = useMe();
  const { query } = useLocation();
  const targets = useApi<Target[]>("/api/v1/targets");
  const specs = (targets.data ?? []).flatMap((t) => t.specifications.map((s) => ({ ...s, target: t })));
  const specId = query.get("spec") ?? (specs[0] ? String(specs[0].id) : "");
  const current = specs.find((s) => String(s.id) === specId);

  return (
    <Page title="API Specifications"
      subtitle="OpenAPI documents imported for registered targets. Each one is treated as untrusted input and parsed by deterministic code; only its operations are kept."
      actions={me.can_start_scans && <LinkButton tone="primary" icon="upload" to="/specifications/import">Import specification</LinkButton>}>
      {targets.error && <ErrorBox error={targets.error} onRetry={targets.reload} />}
      {!targets.data && !targets.error && <div className="grid gap-4 lg:grid-cols-[300px_1fr]"><Skeleton className="h-64 rounded-2xl" /><Skeleton className="h-96 rounded-2xl" /></div>}
      {targets.data && !specs.length && (
        <Empty icon="file" title="No specification imported yet" action={me.can_start_scans && <LinkButton tone="primary" icon="upload" to="/specifications/import">Import the first one</LinkButton>}>
          Import an OpenAPI 3.x document for a registered lab target.
        </Empty>
      )}
      {specs.length > 0 && (
        <div className="grid items-start gap-4 lg:grid-cols-[300px_minmax(0,1fr)]">
          <div className="lg:hidden">
            <Select label="Specification" value={specId} onChange={(v) => setQuery("spec", v)} stacked>
              {specs.map((s) => <option key={s.id} value={s.id}>#{s.id} {s.title} — {s.target.target_id}</option>)}
            </Select>
          </div>
          <nav aria-label="Specifications" className="sticky top-20 hidden space-y-4 rounded-2xl border border-line bg-surface p-3 shadow-card lg:block">
            {(targets.data ?? []).filter((t) => t.specifications.length).map((t) => (
              <div key={t.target_id}>
                <div className="flex items-center gap-2 px-2 pb-1 text-[12px] font-semibold tracking-wide text-fg-subtle uppercase">{t.name}</div>
                <ul className="space-y-0.5">
                  {t.specifications.map((s) => {
                    const active = String(s.id) === specId;
                    return (
                      <li key={s.id}>
                        <button type="button" onClick={() => setQuery("spec", String(s.id))} aria-current={active ? "true" : undefined}
                          className={cx("w-full rounded-xl px-2.5 py-2 text-left transition", active ? "bg-accent-fg/12" : "hover:bg-fg/[0.04]")}>
                          <span className={cx("block truncate text-[13.5px] font-medium", active ? "text-accent-fg" : "text-fg")}>{s.title}</span>
                          <span className="block text-[12px] text-fg-subtle">#{s.id} · {plural(s.operation_count, "operation")}</span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </nav>
          {specId ? <SpecView key={specId} specId={specId} target={current?.target} /> : null}
        </div>
      )}
      <p className="text-[12.5px] text-fg-subtle">
        The endpoint inventory derived by the reconnaissance agent for a given scan (parameter semantics, sensitive fields) is in <Link to="/analysis" className="text-accent-fg hover:underline">Test Plan</Link>.
      </p>
    </Page>
  );
}
