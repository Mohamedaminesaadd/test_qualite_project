import { CategoryBars, ConfusionMatrix, DurationBars, ScoreColumns, type SeriesKey } from "../components/charts";
import { ScanPicker, TargetPicker, useSelectedScan, useSelectedTarget } from "../components/pickers";
import { Icon } from "../components/icons";
import { Badge, Card, Empty, ErrorBox, Loading, Mono, Notice, Page, Select, SimulatedBanner, StatusBadge, Table, Td } from "../components/ui";
import { fmtDuration, fmtRatio } from "../format";
import { useApi } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { SystemEvaluation, Target, TargetEvaluation } from "../types";

const SYSTEMS: { key: "ai" | "zap"; label: string }[] = [
  { key: "ai", label: "AI multi-agent system" },
  { key: "zap", label: "OWASP ZAP" },
];

function Unavailable({ label, system }: { label: string; system: SystemEvaluation }) {
  return (
    <div className="flex items-start gap-3 rounded-2xl border border-dashed border-line-strong p-4 text-[13.5px] text-fg-muted">
      <Icon name="info" className="mt-0.5 size-4 shrink-0 text-fg-subtle" />
      <span><strong className="font-semibold text-fg">{label}:</strong> not available. {system.reason}</span>
    </div>
  );
}

export function MetricsTable({ ev }: { ev: TargetEvaluation }) {
  const rows: [string, (s: SystemEvaluation) => string][] = [
    ["Precision", (s) => fmtRatio(s.scores?.precision)],
    ["Recall", (s) => fmtRatio(s.scores?.recall)],
    ["F1", (s) => fmtRatio(s.scores?.f1)],
    ["Specificity", (s) => fmtRatio(s.scores?.specificity)],
    ["Recall on tested units", (s) => fmtRatio(s.scores?.recall_on_tested)],
    ["TP / FP / FN / TN", (s) => (s.confusion ? `${s.confusion.tp} / ${s.confusion.fp} / ${s.confusion.fn} / ${s.confusion.tn}` : "—")],
    ["FN never tested", (s) => String(s.confusion?.fn_untested ?? "—")],
    ["Untested negative controls", (s) => String(s.confusion?.untested_negatives ?? "—")],
    ["Duplicate detections (counted once)", (s) => String(s.confusion?.duplicates ?? "—")],
    ["Unverified (partial ground truth)", (s) => String(s.confusion?.unverified ?? "—")],
    ["Excluded", (s) => String(s.confusion?.excluded ?? "—")],
    ["Execution time", (s) => fmtDuration(s.duration_s)],
    ["Source", (s) => (s.run_id ? `ZAP run ${s.run_id} (${s.mode})` : s.scan_id ? `scan ${s.scan_id}` : "—")],
  ];
  return (
    <Table head={["Metric", ...SYSTEMS.map((s) => s.label)]} dense>
      {rows.map(([label, get]) => (
        <tr key={label}>
          <Td className="text-fg-muted">{label}</Td>
          {SYSTEMS.map((s) => {
            const sys = ev.systems![s.key];
            return <Td key={s.key} className="tabular-nums">{sys.available ? get(sys) : "n/a"}</Td>;
          })}
        </tr>
      ))}
    </Table>
  );
}

function scoreDetail(s: SystemEvaluation, metric: "precision" | "recall" | "f1"): string {
  const c = s.confusion!;
  if (metric === "precision") return `TP ${c.tp} / (TP ${c.tp} + FP ${c.fp})`;
  if (metric === "recall") return `TP ${c.tp} / (TP ${c.tp} + FN ${c.fn})`;
  return "harmonic mean of precision and recall";
}

export default function Comparison() {
  const { query } = useLocation();
  const targetId = useSelectedTarget();
  const scanId = useSelectedScan();
  const level = query.get("level") ?? "endpoint";
  const verifiedOnly = query.get("verified") === "1";
  const params = new URLSearchParams({ level });
  if (scanId) params.set("scan_id", scanId);
  if (verifiedOnly) params.set("verified_only", "true");
  const path = targetId ? `/api/v1/evaluation/targets/${encodeURIComponent(targetId)}?${params}` : null;
  const { data: ev, error, reload } = useApi<TargetEvaluation>(path);
  const sys = ev?.systems;
  const available = SYSTEMS.filter((s) => sys?.[s.key]?.available);
  const series = available.map((s) => s.key) as SeriesKey[];
  const aiSimulated = Boolean(sys?.ai?.available && sys.ai.provenance === "simulated");

  return (
    <Page title="AI vs ZAP Comparison"
      subtitle="Both systems are scored against the target's ground truth, from stored results only (the latest ZAP run and the selected completed scan). Duplicate alerts count once, untested units are never true negatives, and undefined ratios show as n/a, never as 0.">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5 rounded-2xl border border-line bg-surface p-3 shadow-card sm:p-4">
        <TargetPicker filter={(t: Target) => t.execution_mode === "lab"} />
        {targetId && <ScanPicker label="AI scan" targetId={targetId} statuses={["COMPLETED"]} />}
        <Select label="Matching level" value={level} onChange={(v) => setQuery("level", v)}>
          <option value="endpoint">category + endpoint</option>
          <option value="parameter">category + endpoint + parameter</option>
        </Select>
        <label className="flex items-center gap-2 text-[13px] text-fg-muted">
          <input type="checkbox" className="size-4 accent-accent" checked={verifiedOnly} onChange={(e) => setQuery("verified", e.target.checked ? "1" : null)} />
          verified ground truth only
        </label>
      </div>
      {error && <ErrorBox error={error} onRetry={reload} />}
      {targetId && !ev && !error && <Card><Loading rows={5} /></Card>}
      {ev && !ev.available && <Card><Empty icon="compare" title="No comparison yet">{ev.reason}</Empty></Card>}
      {ev?.available && sys && ev.ground_truth && (
        <>
          {aiSimulated && <SimulatedBanner text={sys.ai.notice ?? undefined} />}
          {ev.ground_truth.completeness === "partial" && (
            <Notice>Partial ground truth ({ev.ground_truth.id}): detections that match no listed entry are reported as <em>unverified</em>, not as false positives, so precision is an upper bound for this target.</Notice>
          )}
          <div className="grid gap-4 xl:grid-cols-2">
            {SYSTEMS.filter((s) => !sys[s.key].available).map((s) => <Unavailable key={s.key} label={s.label} system={sys[s.key]} />)}
          </div>

          {available.length > 0 && (
            <div className="grid gap-4 xl:grid-cols-2">
              <Card title="Precision, recall and F1" icon="gauge">
                <ScoreColumns
                  series={series}
                  groups={(["precision", "recall", "f1"] as const).map((m) => ({
                    label: m === "f1" ? "F1" : m[0].toUpperCase() + m.slice(1),
                    values: Object.fromEntries(available.map((s) => [s.key, sys[s.key].scores?.[m] ?? null])),
                    detail: Object.fromEntries(available.map((s) => [s.key, scoreDetail(sys[s.key], m)])),
                  }))}
                />
              </Card>
              <Card title="Metrics (table view)" icon="layers"><MetricsTable ev={ev} /></Card>
            </div>
          )}

          {available.length > 0 && (
            <Card title="Confusion matrices" icon="compare">
              <div className="grid gap-6 md:grid-cols-2">
                {available.map((s) => {
                  const c = sys[s.key].confusion!;
                  return (
                    <ConfusionMatrix key={s.key}
                      title={<span className="flex items-center gap-2">{s.label}{s.key === "ai" && aiSimulated && <Badge tone="red">SIMULATED</Badge>}</span>}
                      tp={c.tp} fp={c.fp} fn={c.fn} tn={c.tn}
                      footnote={`${c.fn_untested} FN never tested · ${c.untested_negatives} untested controls (not TN) · ${c.duplicates} duplicates · ${c.unverified} unverified · ${c.excluded} excluded`} />
                  );
                })}
              </div>
            </Card>
          )}

          <div className="grid gap-4 xl:grid-cols-2">
            <Card title="Vulnerability distribution by OWASP API category" icon="bug">
              <CategoryBars
                series={["gt", ...series]}
                rows={Object.entries(ev.distribution ?? {}).sort().map(([cat, row]) => ({
                  label: cat.replace(":2023", ""),
                  values: { gt: row.ground_truth, ai: row.ai_detected, zap: row.zap_detected },
                }))}
              />
              <p className="mt-2 text-[12.5px] text-fg-subtle">Detected = true positives per category (each ground-truth entry counted once).</p>
            </Card>
            <Card title="Execution time" icon="clock">
              <DurationBars
                format={fmtDuration}
                rows={SYSTEMS.map((s) => ({
                  key: s.key,
                  label: s.key === "ai" ? "AI (agents)" : "OWASP ZAP",
                  seconds: sys[s.key].available ? sys[s.key].duration_s ?? null : null,
                  detail: s.key === "ai" && sys.ai.available
                    ? `${sys.ai.llm_calls ?? 0} LLM calls · ${fmtDuration(sys.ai.agent_seconds)} in agents`
                    : s.key === "zap" && sys.zap.available ? `${sys.zap.raw_alerts ?? 0} raw alerts` : undefined,
                }))}
              />
              <p className="mt-2 text-[12.5px] text-fg-subtle">AI: sum of workflow stage durations (local CPU model). ZAP: wall-clock time of the passive run. Different work is measured; read together with coverage.</p>
            </Card>
          </div>

          <Card title={`Ground truth ${ev.ground_truth.id} v${ev.ground_truth.version} (${ev.ground_truth.completeness})`}
            icon="shieldCheck" actions={<Mono className="text-fg-subtle">sha256 {ev.ground_truth.sha256.slice(0, 16)}…</Mono>}>
            <Table head={["Entry", "Kind", "Category", "Endpoint", "Verification", ...available.map((s) => s.label)]} dense>
              {ev.ground_truth.units.map((u) => (
                <tr key={u.id}>
                  <Td><Mono>{u.id}</Mono><div className="text-fg-muted">{u.title}</div></Td>
                  <Td>{u.kind === "vulnerability" ? <Badge tone="red">vulnerability</Badge> : <Badge tone="green">secure control</Badge>}</Td>
                  <Td>{u.category}</Td>
                  <Td className="font-mono">{u.method} {u.endpoint}{u.parameter ? ` [${u.parameter}]` : ""}</Td>
                  <Td><StatusBadge status={u.verified ? "verified" : "not_verified"} /> <span className="text-fg-subtle">{u.verification_kind}</span></Td>
                  {available.map((s) => {
                    const o = sys[s.key].units?.find((x) => x.unit_id === u.id);
                    const tone = o?.outcome === "TP" || o?.outcome === "TN" ? "green" : o?.outcome === "FN" || o?.outcome === "FP" ? "red" : "gray";
                    return <Td key={s.key}>{o ? <Badge tone={tone}>{o.outcome}{!o.tested && o.outcome === "FN" ? " (untested)" : ""}</Badge> : "—"}</Td>;
                  })}
                </tr>
              ))}
            </Table>
          </Card>

          {available.map((s) => (
            <Card key={s.key} icon="radar" title={`${s.label}: normalized detections (${sys[s.key].detections?.length ?? 0})`}>
              {sys[s.key].detections?.length ? (
                <Table head={["Outcome", "Category", "Endpoint", "Parameter", "Label", "Occurrences", "Entry"]} dense>
                  {sys[s.key].detections!.map((d, i) => (
                    <tr key={i}>
                      <Td><Badge tone={d.outcome === "TP" ? "green" : d.outcome === "FP" ? "red" : "gray"}>{d.outcome}</Badge></Td>
                      <Td>{d.category ?? "unmapped"}</Td>
                      <Td className="font-mono">{d.method} {d.endpoint}</Td>
                      <Td className="font-mono">{d.parameter ?? ""}</Td>
                      <Td>{d.label}</Td>
                      <Td className="tabular-nums">{d.occurrences}</Td>
                      <Td className="font-mono">{d.unit_id ?? ""}</Td>
                    </tr>
                  ))}
                </Table>
              ) : <Empty icon="radar">No detections.</Empty>}
              {sys[s.key].coverage && (
                <p className="mt-2 text-[12.5px] text-fg-subtle">Coverage: {sys[s.key].coverage!.executed} executed of {sys[s.key].coverage!.planned} planned. {sys[s.key].coverage!.assumption}</p>
              )}
            </Card>
          ))}
        </>
      )}
    </Page>
  );
}
