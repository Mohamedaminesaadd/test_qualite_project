import { useMemo, useState } from "react";
import { enc } from "../api";
import { Icon } from "../components/icons";
import { Drawer } from "../components/overlay";
import { ScanContextBar, useSelectedScan } from "../components/pickers";
import {
  Badge, Card, CategoryBadge, Chip, CodeBlock, cx, Empty, ErrorBox, KeyValue, LinkButton, Loading, MethodBadge, Mono, Notice, owaspName, Page,
  SearchInput, Segmented, Select, SeverityBadge, severityRank, SimulatedBanner, Stat, type Tone,
} from "../components/ui";
import { useApi } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { Analysis, Evidence, Finding, Findings as FindingsData, Scan } from "../types";

const CLASS_TONE: Record<string, Tone> = { confirmed: "red", potential: "amber", false_positive: "gray", inconclusive: "gray" };
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
type Sort = "severity" | "cvss" | "ref";

export const signalName = (s: Record<string, unknown>): string => String(s.name ?? s.kind ?? s.detector ?? JSON.stringify(s));

/** One piece of evidence split into what was sent, what came back, and what the detectors saw. */
export function EvidenceItem({ e, mutations, finding }: { e: Evidence | Omit<Evidence, "latency_ms">; mutations?: Record<string, unknown>[]; finding?: Pick<Finding, "classification" | "strongest_signal" | "ref"> }) {
  const headers = Object.entries(e.response_headers ?? {});
  return (
    <article className="overflow-hidden rounded-2xl border border-line">
      <header className="flex flex-wrap items-center gap-2 border-b border-line bg-surface-2/60 px-4 py-2.5 text-[12.5px]">
        <Mono className="font-semibold text-fg">{e.ref}</Mono><Badge>{e.kind}</Badge>
        <span className="text-fg-muted">test <Mono>{e.test_ref ?? "baseline"}</Mono></span>
        {e.endpoint_ref && <span className="text-fg-muted">endpoint <Mono>{e.endpoint_ref}</Mono></span>}
      </header>
      <ol className="divide-y divide-line">
        <li className="px-4 py-3">
          <h4 className="mb-1.5 flex items-center gap-2 text-[12px] font-semibold tracking-wide text-fg-subtle uppercase"><span className="flex size-5 items-center justify-center rounded-full bg-fg/[0.07] text-[11px] text-fg">1</span>Test input</h4>
          {mutations === undefined ? <p className="text-[13px] text-fg-subtle">Loading the scenario…</p>
            : mutations.length ? <CodeBlock collapsedLines={8}>{JSON.stringify(mutations, null, 2)}</CodeBlock>
              : <p className="text-[13px] text-fg-muted">{e.test_ref ? "No mutation recorded: the request was sent as specified." : "Baseline request, without mutation."}</p>}
        </li>
        <li className="px-4 py-3">
          <h4 className="mb-1.5 flex items-center gap-2 text-[12px] font-semibold tracking-wide text-fg-subtle uppercase"><span className="flex size-5 items-center justify-center rounded-full bg-fg/[0.07] text-[11px] text-fg">2</span>Observed response</h4>
          <div className="mb-2 flex flex-wrap gap-2 text-[13px]">
            <Badge tone={e.status_code == null ? "gray" : e.status_code >= 500 ? "red" : e.status_code >= 400 ? "amber" : "green"}>HTTP {e.status_code ?? "—"}</Badge>
            {"latency_ms" in e && e.latency_ms != null && <Badge>{e.latency_ms} ms</Badge>}
          </div>
          <CodeBlock label="Body excerpt (sanitized)" collapsedLines={10}>{e.response_excerpt || "(empty body)"}</CodeBlock>
          {headers.length > 0 && <div className="mt-2"><CodeBlock label="Headers" collapsedLines={6}>{headers.map(([k, v]) => `${k}: ${v}`).join("\n")}</CodeBlock></div>}
        </li>
        <li className="px-4 py-3">
          <h4 className="mb-1.5 flex items-center gap-2 text-[12px] font-semibold tracking-wide text-fg-subtle uppercase"><span className="flex size-5 items-center justify-center rounded-full bg-fg/[0.07] text-[11px] text-fg">3</span>Signals</h4>
          {e.signals.length ? (
            <ul className="space-y-1.5">
              {e.signals.map((s, i) => {
                const { name, kind, detector, ...rest } = s as Record<string, unknown>;
                return (
                  <li key={i} className="text-[13px]">
                    <span className={cx("font-medium", finding?.strongest_signal && signalName(s) === finding.strongest_signal ? "text-danger" : "text-fg")}>{String(name ?? kind ?? detector ?? "signal")}</span>
                    {Object.keys(rest).length > 0 && <span className="ml-2 font-mono text-[12px] break-all text-fg-subtle">{JSON.stringify(rest)}</span>}
                  </li>
                );
              })}
            </ul>
          ) : <p className="text-[13px] text-fg-muted">No detector fired on this response.</p>}
        </li>
        {finding && (
          <li className="px-4 py-3">
            <h4 className="mb-1.5 flex items-center gap-2 text-[12px] font-semibold tracking-wide text-fg-subtle uppercase"><span className="flex size-5 items-center justify-center rounded-full bg-fg/[0.07] text-[11px] text-fg">4</span>Verification</h4>
            <p className="flex flex-wrap items-center gap-2 text-[13px] text-fg-muted">
              Supports <Mono>{finding.ref}</Mono>, classified <Badge tone={CLASS_TONE[finding.classification] ?? "gray"}>{finding.classification.replaceAll("_", " ")}</Badge>
              on the strongest signal <Mono className="text-fg">{finding.strongest_signal}</Mono>.
            </p>
          </li>
        )}
      </ol>
    </article>
  );
}

function FindingDetail({ f, scenarios }: { f: Finding; scenarios?: Analysis["scenarios"] }) {
  const byRef = new Map((scenarios ?? []).map((s) => [s.ref, s.mutations]));
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap gap-2">
        <SeverityBadge severity={f.severity} />
        <Badge tone={CLASS_TONE[f.classification] ?? "gray"}>{f.classification.replaceAll("_", " ")}</Badge>
        {f.cvss_score != null && <Badge tone="violet">CVSS {f.cvss_score.toFixed(1)}</Badge>}
      </div>
      <div className="flex flex-wrap items-center gap-2"><MethodBadge method={f.method} /><Mono className="break-all text-fg">{f.path}</Mono><Mono className="text-fg-subtle">{f.endpoint_ref}</Mono></div>
      <section>
        <h3 className="mb-1 text-[13px] font-semibold text-fg">Why the Result Analyzer reported it</h3>
        <p className="text-[14px] leading-relaxed text-fg-muted">{f.reasoning || "—"}</p>
      </section>
      <KeyValue rows={[
        ["OWASP category", <span key="c" className="inline-flex flex-wrap items-center gap-2"><CategoryBadge category={f.category} />{owaspName(f.category)}</span>],
        ["CVSS 3.1", f.cvss_score != null ? <span key="v" className="inline-flex flex-wrap items-center gap-2"><strong className="text-fg">{f.cvss_score.toFixed(1)}</strong>{f.cvss_vector && <Mono className="break-all">{f.cvss_vector}</Mono>}</span> : "not scored"],
        ["Strongest signal", <Mono key="s">{f.strongest_signal}</Mono>],
        ["Tests", f.test_refs.join(", ") || "—"],
      ]} />
      <section className="rounded-2xl border border-success/25 bg-success/[0.06] p-4">
        <h3 className="mb-1 flex items-center gap-2 text-[13px] font-semibold text-fg"><Icon name="shieldCheck" className="size-4 text-success" />Remediation</h3>
        <p className="text-[14px] leading-relaxed text-fg-muted">{f.remediation || "—"}</p>
      </section>
      <section className="space-y-3">
        <h3 className="text-[13px] font-semibold text-fg">Evidence ({f.evidence.length})</h3>
        {f.evidence.length ? f.evidence.map((e) => <EvidenceItem key={e.ref} e={e} finding={f} mutations={scenarios ? (e.test_ref ? byRef.get(e.test_ref) ?? [] : []) : undefined} />)
          : <p className="text-[13px] text-fg-muted">No evidence is attached to this finding.</p>}
        <p className="text-[12px] text-fg-subtle">Credentials, tokens and personal data are redacted from responses before storage. CVSS is computed by code from the vector, not by the LLM.</p>
      </section>
    </div>
  );
}

export default function Findings() {
  const scanId = useSelectedScan();
  const { query } = useLocation();
  const [classification, setClassification] = useState("reported");
  const [severities, setSeverities] = useState<string[]>([]);
  const [category, setCategory] = useState("");
  const [search, setSearch] = useState("");
  const [sort, setSort] = useState<Sort>("severity");
  const scan = useApi<Scan>(scanId ? `/api/v1/scans/${enc(scanId)}` : null);
  const { data, error, reload } = useApi<FindingsData>(scanId ? `/api/v1/scans/${enc(scanId)}/findings` : null, 15000);
  const openRef = query.get("finding");
  const open = data?.findings.find((f) => f.ref === openRef) ?? null;
  const analysis = useApi<Analysis>(open && scanId ? `/api/v1/scans/${enc(scanId)}/analysis` : null);

  const all = data?.findings ?? [];
  const categories = [...new Set(all.map((f) => f.category))].sort();
  const shown = useMemo(() => {
    const q = search.trim().toLowerCase();
    return all
      .filter((f) => classification === "all" || (classification === "reported" ? ["confirmed", "potential"].includes(f.classification) : f.classification === classification))
      .filter((f) => !severities.length || severities.includes(f.severity.toLowerCase()))
      .filter((f) => !category || f.category === category)
      .filter((f) => !q || [f.ref, f.title, f.path, f.category, f.reasoning].some((x) => x?.toLowerCase().includes(q)))
      .sort((a, b) => sort === "cvss" ? (b.cvss_score ?? -1) - (a.cvss_score ?? -1) : sort === "ref" ? a.ref.localeCompare(b.ref) : severityRank(a.severity) - severityRank(b.severity) || (b.cvss_score ?? -1) - (a.cvss_score ?? -1));
  }, [all, classification, severities, category, search, sort]);
  const count = (c: string) => all.filter((f) => f.classification === c).length;

  return (
    <Page title="Vulnerabilities"
      subtitle="Findings of the Result Analyzer (agent 6). Each is tied to executed tests and sanitized evidence, scored with CVSS 3.1 by code and mapped to the OWASP API Security Top 10 (2023).">
      <ScanContextBar />
      <SimulatedBanner show={scan.data?.execution_mode === "simulated"} />
      {error && <ErrorBox error={error} onRetry={reload} />}
      {scanId && !data && !error && <Card><Loading rows={4} /></Card>}
      {data && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Stat label="Confirmed" value={count("confirmed")} icon="bug" tone="red" />
            <Stat label="Potential" value={count("potential")} icon="alert" tone="amber" />
            <Stat label="False positives" value={count("false_positive")} icon="xCircle" tone="gray" hint={`${count("inconclusive")} inconclusive`} />
            <Stat label="Tests executed" value={data.test_results} icon="bolt" tone="blue" hint={`${data.scenarios} scenarios planned`} />
          </div>

          <section className="space-y-3 rounded-2xl border border-line bg-surface p-4 shadow-card">
            <div className="flex flex-wrap items-center gap-3">
              <Segmented label="Classification" value={classification} onChange={setClassification} options={[
                { value: "reported", label: "Reported", count: count("confirmed") + count("potential") },
                { value: "confirmed", label: "Confirmed" }, { value: "potential", label: "Potential" },
                { value: "false_positive", label: "False positive" }, { value: "inconclusive", label: "Inconclusive" }, { value: "all", label: "All", count: all.length },
              ]} />
              <SearchInput value={search} onChange={setSearch} placeholder="Search findings" className="min-w-48 flex-1" />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-[12.5px] text-fg-subtle">Severity</span>
              {SEVERITIES.map((s) => <Chip key={s} active={severities.includes(s)} onClick={() => setSeverities(severities.includes(s) ? severities.filter((x) => x !== s) : [...severities, s])}>{s}</Chip>)}
              <span className="ml-auto flex flex-wrap gap-2">
                <Select label="Category" value={category} onChange={setCategory}><option value="">All categories</option>{categories.map((c) => <option key={c} value={c}>{c}</option>)}</Select>
                <Select label="Sort" value={sort} onChange={(v) => setSort(v as Sort)}><option value="severity">Severity</option><option value="cvss">CVSS score</option><option value="ref">Reference</option></Select>
              </span>
            </div>
          </section>

          {shown.length ? (
            <ul className="grid gap-3 lg:grid-cols-2">
              {shown.map((f) => (
                <li key={f.ref}>
                  <button type="button" onClick={() => setQuery("finding", f.ref)}
                    className="flex h-full w-full flex-col gap-2 rounded-2xl border border-line bg-surface p-4 text-left shadow-card transition hover:border-line-strong">
                    <div className="flex flex-wrap items-center gap-2"><SeverityBadge severity={f.severity} /><Badge tone={CLASS_TONE[f.classification] ?? "gray"}>{f.classification.replaceAll("_", " ")}</Badge>
                      {f.cvss_score != null && <Badge tone="violet">CVSS {f.cvss_score.toFixed(1)}</Badge>}<Mono className="ml-auto text-fg-subtle">{f.ref}</Mono></div>
                    <div className="font-semibold text-fg">{f.title}</div>
                    <div className="flex flex-wrap items-center gap-2"><MethodBadge method={f.method} /><Mono className="break-all text-fg-muted">{f.path}</Mono></div>
                    <p className="line-clamp-2 text-[13px] text-fg-muted">{f.reasoning}</p>
                    <div className="mt-auto flex flex-wrap items-center gap-2 pt-1 text-[12px] text-fg-subtle"><CategoryBadge category={f.category} /><span>{f.evidence.length} evidence</span><Icon name="chevronRight" className="ml-auto size-4" /></div>
                  </button>
                </li>
              ))}
            </ul>
          ) : (
            <Card><Empty icon="bug" title={all.length ? "No finding matches these filters" : "No findings"}>
              {all.length ? "Change the filters to see more." : data.status === "COMPLETED" ? "The scan completed without a finding." : `The scan is ${data.status.toLowerCase().replaceAll("_", " ")}: findings appear after the Result Analyzer runs.`}
            </Empty></Card>
          )}
          <Notice tone="gray" icon="info">A finding is a hypothesis backed by evidence from the lab. Check the evidence before acting on it.</Notice>
        </>
      )}

      <Drawer open={Boolean(open)} onClose={() => setQuery("finding", null)} width="max-w-2xl" title={open?.title ?? ""} subtitle={open ? `${open.ref} · ${open.method} ${open.path}` : undefined}
        actions={scanId && open && <LinkButton size="sm" icon="evidence" to={`/evidence?scan=${enc(scanId)}&finding=${enc(open.ref)}`}>All evidence</LinkButton>}>
        {open && <FindingDetail f={open} scenarios={analysis.data?.scenarios ?? (analysis.error ? [] : undefined)} />}
      </Drawer>
    </Page>
  );
}
