// Small SVG charts for the comparison dashboard. Validated palette (dataviz method), slots
// 1-3 of the reference palette with selected light and dark steps (index.css):
// AI = #257de0 / #338ced, ZAP = #f47230 / #e76624, ground truth = #00b894 / #00a888.
// All-pairs CVD and normal-vision separation pass in both modes; in light mode orange and
// aqua are below 3:1 on white, so every chart prints its values (direct labels) and each
// chart has a table next to it. Text uses the text inks, never the series colour.
import { useRef, useState, type MouseEvent, type ReactNode } from "react";
import { useTheme } from "../theme";

export const SERIES = {
  ai: { label: "AI multi-agent", fill: "fill-series-ai", bg: "bg-series-ai" },
  zap: { label: "OWASP ZAP", fill: "fill-series-zap", bg: "bg-series-zap" },
  gt: { label: "Ground truth", fill: "fill-series-gt", bg: "bg-series-gt" },
} as const;
export type SeriesKey = keyof typeof SERIES;

const INK = "fill-fg";
const INK_2 = "fill-fg-subtle";
// sequential blue ramp (reference palette); dark mode steps from the dark surface upward
const SEQ = ["#f4f4f5", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac"];
const SEQ_DARK = ["#26262a", "#0e3d7e", "#0f4a96", "#1757ac", "#1b64be", "#2370cd", "#338ced"];

// -- hover / focus tooltip ---------------------------------------------------------------

interface Tip { x: number; y: number; lines: string[] }

function useTip() {
  const ref = useRef<HTMLDivElement>(null);
  const [tip, setTip] = useState<Tip | null>(null);
  const at = (e: MouseEvent | { currentTarget: Element }, lines: string[]) => {
    const box = ref.current?.getBoundingClientRect();
    const target = (e.currentTarget as Element).getBoundingClientRect();
    if (!box) return;
    const x = "clientX" in e ? (e as MouseEvent).clientX - box.left : target.left + target.width / 2 - box.left;
    const y = "clientY" in e ? (e as MouseEvent).clientY - box.top : target.top - box.top;
    setTip({ x, y, lines });
  };
  const view = tip && (
    <div role="tooltip" className="pointer-events-none absolute z-10 -translate-x-1/2 -translate-y-full rounded-xl border border-line bg-elevated px-2.5 py-1.5 text-xs text-fg shadow-pop"
      style={{ left: tip.x, top: tip.y - 10 }}>
      {tip.lines.map((l, i) => <div key={i} className={i === 0 ? "font-semibold" : ""}>{l}</div>)}
    </div>
  );
  return { ref, at, hide: () => setTip(null), view };
}

function hitProps(at: ReturnType<typeof useTip>["at"], hide: () => void, lines: string[]) {
  return {
    tabIndex: 0,
    role: "img" as const,
    "aria-label": lines.join(", "),
    onMouseMove: (e: MouseEvent) => at(e, lines),
    onMouseEnter: (e: MouseEvent) => at(e, lines),
    onMouseLeave: hide,
    onFocus: (e: { currentTarget: Element }) => at(e, lines),
    onBlur: hide,
    className: "cursor-default outline-none focus-visible:stroke-fg",
  };
}

/** Column with a 4px rounded data end, square at the baseline. */
function columnPath(x: number, y: number, w: number, h: number): string {
  const r = Math.min(4, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

/** Horizontal bar, rounded at the tip (right), square at the baseline (left). */
function barPath(x: number, y: number, w: number, h: number): string {
  const r = Math.min(4, h / 2, w);
  return `M${x},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h - r}Q${x + w},${y + h} ${x + w - r},${y + h}H${x}Z`;
}

export function Legend({ keys }: { keys: SeriesKey[] }) {
  return (
    <div className="flex flex-wrap gap-4 text-xs text-fg-muted">
      {keys.map((k) => (
        <span key={k} className="inline-flex items-center gap-1.5">
          <span className={`viz-mark inline-block h-2.5 w-2.5 rounded-sm ${SERIES[k].bg}`} />
          {SERIES[k].label}
        </span>
      ))}
    </div>
  );
}

// -- precision / recall / F1 ---------------------------------------------------------------

export function ScoreColumns({ groups, series }: {
  groups: { label: string; values: Partial<Record<SeriesKey, number | null>>; detail?: Partial<Record<SeriesKey, string>> }[];
  series: SeriesKey[];
}) {
  const tip = useTip();
  const col = 24, gap = 2, groupGap = 44, left = 34, top = 18, plotH = 160, bottom = 40;
  const groupW = series.length * col + (series.length - 1) * gap;
  const width = left + groups.length * groupW + (groups.length - 1) * groupGap + 16;
  const height = top + plotH + bottom;
  const y = (v: number) => top + plotH - v * plotH;
  return (
    <div className="space-y-2">
      <Legend keys={series} />
      <div ref={tip.ref} className="relative">
        <svg viewBox={`0 0 ${width} ${height}`} width="100%" style={{ maxWidth: width * 1.6 }} role="group" aria-label="Precision, recall and F1 per system">
          {[0, 0.25, 0.5, 0.75, 1].map((t) => (
            <g key={t}>
              <line x1={left} x2={width - 8} y1={y(t)} y2={y(t)} className="stroke-grid" strokeWidth={1} />
              <text x={left - 6} y={y(t) + 3} textAnchor="end" fontSize={10} className={INK_2}>{t.toFixed(2)}</text>
            </g>
          ))}
          {groups.map((g, gi) => {
            const gx = left + 10 + gi * (groupW + groupGap);
            return (
              <g key={g.label}>
                {series.map((s, si) => {
                  const v = g.values[s];
                  const x = gx + si * (col + gap);
                  const lines = [`${SERIES[s].label} — ${g.label}`, v == null ? "not defined (no data)" : v.toFixed(3), ...(g.detail?.[s] ? [g.detail[s]!] : [])];
                  return (
                    <g key={s}>
                      {v != null && v > 0 && <path className={`viz-mark ${SERIES[s].fill}`} d={columnPath(x, y(v), col, y(0) - y(v))} />}
                      <text x={x + col / 2} y={v == null ? y(0) - 4 : y(v) - 4} textAnchor="middle" fontSize={10} className={v == null ? INK_2 : INK} fontWeight={v == null ? 400 : 600}>
                        {v == null ? "n/a" : v.toFixed(2)}
                      </text>
                      <text x={x + col / 2} y={y(0) + 12} textAnchor="middle" fontSize={9} className={INK_2}>{s === "ai" ? "AI" : s === "zap" ? "ZAP" : "GT"}</text>
                      <rect x={x - 1} y={top} width={col + 2} height={plotH + 14} fill="transparent" {...hitProps(tip.at, tip.hide, lines)} />
                    </g>
                  );
                })}
                <text x={gx + groupW / 2} y={y(0) + 28} textAnchor="middle" fontSize={11} className={INK}>{g.label}</text>
              </g>
            );
          })}
          <line x1={left} x2={width - 8} y1={y(0)} y2={y(0)} className="stroke-axis" strokeWidth={1} />
        </svg>
        {tip.view}
      </div>
    </div>
  );
}

// -- confusion matrix --------------------------------------------------------------------

export function ConfusionMatrix({ title, tp, fp, fn, tn, footnote }: {
  title: ReactNode;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  footnote?: ReactNode;
}) {
  const max = Math.max(tp, fp, fn, tn, 1);
  const isDark = useTheme().resolved === "dark";
  const ramp = isDark ? SEQ_DARK : SEQ;
  const cell = (label: string, value: number, explain: string) => {
    const step = value === 0 ? 0 : Math.max(1, Math.round((value / max) * (ramp.length - 1)));
    const dark = isDark ? step >= 1 : step >= 4;
    return (
      <div tabIndex={0} title={`${label}: ${value} — ${explain}`} aria-label={`${label}: ${value}. ${explain}`}
        className="viz-mark flex h-20 flex-col items-center justify-center rounded-xl outline-none ring-fg focus-visible:ring-2"
        style={{ background: ramp[step], color: dark ? "#ffffff" : "#191919" }}>
        <span className="text-2xl font-semibold tabular-nums">{value}</span>
        <span className="text-xs font-medium">{label}</span>
      </div>
    );
  };
  return (
    <div className="space-y-2">
      <div className="text-sm font-semibold text-fg">{title}</div>
      <div className="grid grid-cols-[auto_1fr_1fr] items-center gap-0.5 text-xs text-fg-muted">
        <span />
        <span className="pb-1 text-center">reported</span>
        <span className="pb-1 text-center">not reported</span>
        <span className="pr-2 text-right">vulnerable</span>
        {cell("TP", tp, "ground-truth vulnerability detected (duplicates counted once)")}
        {cell("FN", fn, "ground-truth vulnerability missed")}
        <span className="pr-2 text-right">not vulnerable</span>
        {cell("FP", fp, "reported on a secure control, or not in a complete ground truth")}
        {cell("TN", tn, "tested secure control, nothing reported (untested units are never TN)")}
      </div>
      {footnote && <div className="text-xs text-fg-subtle">{footnote}</div>}
    </div>
  );
}

// -- distribution per category -------------------------------------------------------------

export function CategoryBars({ rows, series }: {
  rows: { label: string; values: Partial<Record<SeriesKey, number>> }[];
  series: SeriesKey[];
}) {
  const tip = useTip();
  const bar = 10, gap = 2, rowGap = 14, left = 96, right = 34, width = 560;
  const rowH = series.length * bar + (series.length - 1) * gap;
  const height = rows.length * (rowH + rowGap) + 8;
  const max = Math.max(1, ...rows.flatMap((r) => series.map((s) => r.values[s] ?? 0)));
  const x = (v: number) => left + (v / max) * (width - left - right);
  return (
    <div className="space-y-2">
      <Legend keys={series} />
      <div ref={tip.ref} className="relative">
        <svg viewBox={`0 0 ${width} ${height}`} width="100%" style={{ maxWidth: 820 }} role="group" aria-label="Vulnerability distribution per OWASP API category">
          {rows.map((r, ri) => {
            const ry = 4 + ri * (rowH + rowGap);
            return (
              <g key={r.label}>
                <text x={left - 8} y={ry + rowH / 2 + 4} textAnchor="end" fontSize={11} className={INK}>{r.label}</text>
                {series.map((s, si) => {
                  const v = r.values[s] ?? 0;
                  const by = ry + si * (bar + gap);
                  const lines = [`${r.label} — ${SERIES[s].label}`, s === "gt" ? `${v} known vulnerabilities` : `${v} detected (true positives)`];
                  return (
                    <g key={s}>
                      {v > 0 && <path className={`viz-mark ${SERIES[s].fill}`} d={barPath(left, by, x(v) - left, bar)} />}
                      <text x={(v > 0 ? x(v) : left) + 4} y={by + bar - 1} fontSize={9} className={INK}>{v}</text>
                      <rect x={left} y={by - 1} width={width - left - right + 20} height={bar + 2} fill="transparent" {...hitProps(tip.at, tip.hide, lines)} />
                    </g>
                  );
                })}
              </g>
            );
          })}
          <line x1={left} x2={left} y1={0} y2={height - 4} className="stroke-axis" strokeWidth={1} />
        </svg>
        {tip.view}
      </div>
    </div>
  );
}

// -- execution time --------------------------------------------------------------------------

export function DurationBars({ rows, format }: {
  rows: { key: SeriesKey; label: string; seconds: number | null; detail?: string }[];
  format: (s: number | null) => string;
}) {
  const tip = useTip();
  const bar = 20, rowGap = 14, left = 110, right = 90, width = 560;
  const height = rows.length * (bar + rowGap) + 6;
  const max = Math.max(1, ...rows.map((r) => r.seconds ?? 0));
  const x = (v: number) => left + (v / max) * (width - left - right);
  return (
    <div ref={tip.ref} className="relative">
      <svg viewBox={`0 0 ${width} ${height}`} width="100%" style={{ maxWidth: 820 }} role="group" aria-label="Execution time per system">
        {rows.map((r, i) => {
          const y = 4 + i * (bar + rowGap);
          const v = r.seconds;
          const lines = [r.label, v == null ? "no measurement" : format(v), ...(r.detail ? [r.detail] : [])];
          return (
            <g key={r.key}>
              <text x={left - 8} y={y + bar / 2 + 4} textAnchor="end" fontSize={11} className={INK}>{r.label}</text>
              {v != null && v > 0 && <path className={`viz-mark ${SERIES[r.key].fill}`} d={barPath(left, y, x(v) - left, bar)} />}
              <text x={(v ? x(v) : left) + 6} y={y + bar / 2 + 4} fontSize={11} className={v == null ? INK_2 : INK} fontWeight={600}>{v == null ? "n/a" : format(v)}</text>
              <rect x={left} y={y - 2} width={width - left} height={bar + 4} fill="transparent" {...hitProps(tip.at, tip.hide, lines)} />
            </g>
          );
        })}
        <line x1={left} x2={left} y1={0} y2={height - 2} className="stroke-axis" strokeWidth={1} />
      </svg>
      {tip.view}
    </div>
  );
}

// -- simple severity / status distribution (dashboard) ------------------------------------

export function CountBars({ rows, series = "ai", unit = "", label }: {
  rows: { label: string; value: number }[];
  /** which validated slot to draw with (single series: no legend, the card title names it) */
  series?: SeriesKey;
  unit?: string;
  label?: string;
}) {
  const tip = useTip();
  const bar = 14, rowGap = 10, left = 150, right = 40, width = 460;
  const height = rows.length * (bar + rowGap) + 4;
  const max = Math.max(1, ...rows.map((r) => r.value));
  const x = (v: number) => left + (v / max) * (width - left - right);
  return (
    <div ref={tip.ref} className="relative">
      <svg viewBox={`0 0 ${width} ${height}`} width="100%" style={{ maxWidth: 640 }} role="group" aria-label={label}>
        {rows.map((r, i) => {
          const y = 2 + i * (bar + rowGap);
          const lines = [r.label, `${r.value}${unit}`];
          return (
            <g key={r.label}>
              <text x={left - 8} y={y + bar / 2 + 4} textAnchor="end" fontSize={11} className={INK}>{r.label}</text>
              {r.value > 0 && <path className={`viz-mark ${SERIES[series].fill}`} d={barPath(left, y, x(r.value) - left, bar)} />}
              <text x={(r.value ? x(r.value) : left) + 5} y={y + bar / 2 + 4} fontSize={11} className={INK}>{r.value}</text>
              <rect x={left} y={y - 2} width={width - left} height={bar + 4} fill="transparent" {...hitProps(tip.at, tip.hide, lines)} />
            </g>
          );
        })}
        <line x1={left} x2={left} y1={0} y2={height} className="stroke-axis" strokeWidth={1} />
      </svg>
      {tip.view}
    </div>
  );
}
