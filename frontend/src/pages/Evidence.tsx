import { useMemo, useState } from "react";
import { enc } from "../api";
import { ScanContextBar, useSelectedScan } from "../components/pickers";
import {
  Badge, Card, Chip, Disclosure, Empty, ErrorBox, Loading, Mono, Notice, Page, SearchInput, Select, SimulatedBanner, Stat, Table, Td,
} from "../components/ui";
import { useApi } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { ScanExport } from "../types";
import { EvidenceItem, signalName } from "./Findings";

const PAGE = 20;

export default function Evidence() {
  const scanId = useSelectedScan();
  const { query } = useLocation();
  const finding = query.get("finding") ?? "";
  const { data, error, reload } = useApi<ScanExport>(scanId ? `/api/v1/scans/${enc(scanId)}/export` : null, 30000);
  const [search, setSearch] = useState("");
  const [signalsOnly, setSignalsOnly] = useState(false);
  const [limit, setLimit] = useState(PAGE);

  const mutations = useMemo(() => new Map((data?.scenarios ?? []).map((s) => [s.ref, s.mutations])), [data]);
  const findingOf = useMemo(() => {
    const m = new Map<string, NonNullable<ScanExport["vulnerabilities"]>[number]>();
    for (const v of data?.vulnerabilities ?? []) for (const ref of v.evidence_refs) m.set(ref, v);
    return m;
  }, [data]);
  const endpoints = useMemo(() => new Map((data?.endpoints ?? []).map((e) => [e.ref, e])), [data]);

  const all = data?.evidence ?? [];
  const shown = useMemo(() => {
    const q = search.trim().toLowerCase();
    const wanted = finding ? new Set(data?.vulnerabilities.find((v) => v.ref === finding)?.evidence_refs ?? []) : null;
    return all
      .filter((e) => !wanted || wanted.has(e.ref))
      .filter((e) => !signalsOnly || e.signals.length > 0)
      .filter((e) => !q || [e.ref, e.test_ref, e.endpoint_ref, e.kind, e.response_excerpt, ...e.signals.map(signalName)].some((x) => x?.toLowerCase().includes(q)));
  }, [all, data, finding, signalsOnly, search]);

  return (
    <Page title="Evidence"
      subtitle="What the executor sent, what the target answered, and what the detectors saw, for every test of a scan. From GET /api/v1/scans/{id}/export.">
      <ScanContextBar />
      {data && <SimulatedBanner show={data.scan.simulated} />}
      {error && <ErrorBox error={error} onRetry={reload} />}
      {scanId && !data && !error && <Card><Loading rows={4} /></Card>}
      {data && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Stat label="Evidence items" value={all.length} icon="evidence" />
            <Stat label="With signals" value={all.filter((e) => e.signals.length).length} icon="pulse" tone="amber" />
            <Stat label="Test results" value={data.test_results.length} icon="bolt" tone="cyan" hint={`${data.scenarios.filter((s) => s.executable).length} executable scenarios`} />
            <Stat label="Linked to findings" value={all.filter((e) => findingOf.has(e.ref)).length} icon="bug" tone="red" hint={`${data.vulnerabilities.length} findings`} />
          </div>

          {data.scan.plan_sha256 && (
            <p className="text-[12.5px] text-fg-subtle">Executed under plan <Mono>{data.scan.plan_sha256.slice(0, 16)}…</Mono>{data.scan.approved_by && <> approved by <strong className="font-medium text-fg-muted">{data.scan.approved_by}</strong></>}.</p>
          )}

          <section className="flex flex-wrap items-center gap-3 rounded-2xl border border-line bg-surface p-4 shadow-card">
            <SearchInput value={search} onChange={(v) => { setSearch(v); setLimit(PAGE); }} placeholder="Search refs, bodies, signals" className="min-w-48 flex-1" />
            <Chip active={signalsOnly} onClick={() => { setSignalsOnly(!signalsOnly); setLimit(PAGE); }}>With signals only</Chip>
            <Select label="Finding" value={finding} onChange={(v) => { setQuery("finding", v || null); setLimit(PAGE); }}>
              <option value="">All evidence</option>
              {data.vulnerabilities.map((v) => <option key={v.ref} value={v.ref}>{v.ref} · {v.title}</option>)}
            </Select>
          </section>

          {shown.length ? (
            <div className="space-y-3">
              {shown.slice(0, limit).map((e) => {
                const f = findingOf.get(e.ref);
                const ep = e.endpoint_ref ? endpoints.get(e.endpoint_ref) : undefined;
                return (
                  <div key={e.ref}>
                    {ep?.path && <div className="mb-1 ml-1 font-mono text-[12px] text-fg-subtle">{ep.method} {ep.path}</div>}
                    <EvidenceItem e={e} mutations={e.test_ref ? mutations.get(e.test_ref) ?? [] : []} finding={f} />
                  </div>
                );
              })}
              {shown.length > limit && (
                <button type="button" onClick={() => setLimit(limit + PAGE)} className="w-full rounded-2xl border border-dashed border-line-strong py-3 text-[13.5px] font-medium text-accent-fg hover:bg-fg/[0.03]">
                  Show {Math.min(PAGE, shown.length - limit)} more ({shown.length - limit} hidden)
                </button>
              )}
            </div>
          ) : (
            <Card><Empty icon="evidence" title={all.length ? "No evidence matches" : "No evidence yet"}>
              {all.length ? "Change the filters to see more." : "Evidence is recorded when the executor runs approved tests."}
            </Empty></Card>
          )}

          <Disclosure title={`All test results (${data.test_results.length})`} icon="bolt">
            {data.test_results.length ? (
              <Table head={["Test", "Endpoint", "HTTP", "Latency", "Signals"]} dense>
                {data.test_results.map((t) => (
                  <tr key={t.test_ref}>
                    <Td><Mono>{t.test_ref}</Mono></Td>
                    <Td><Mono>{endpoints.get(t.endpoint_ref)?.path ?? t.endpoint_ref}</Mono></Td>
                    <Td>{t.status_code ?? "—"}</Td>
                    <Td>{t.latency_ms != null ? `${t.latency_ms} ms` : "—"}</Td>
                    <Td>{t.signals.length ? <span className="flex flex-wrap gap-1">{t.signals.map((s, i) => <Badge key={i} tone="amber">{signalName(s)}</Badge>)}</span> : "—"}</Td>
                  </tr>
                ))}
              </Table>
            ) : <p className="text-[13px] text-fg-muted">No test has been executed.</p>}
          </Disclosure>
          <Notice tone="gray" icon="lock">Response bodies and headers are sanitized before storage: credentials, tokens and personal data are redacted. The full request is not stored; the test input is the scenario's mutations from the safe catalogue.</Notice>
        </>
      )}
    </Page>
  );
}
