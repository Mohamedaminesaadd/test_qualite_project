import type { ReactNode } from "react";
import { ApiError } from "../api";

const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ");
export { cx };

export function Page({ title, subtitle, actions, children }: {
  title: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="mx-auto max-w-7xl space-y-5 p-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1>{title}</h1>
          {subtitle && <p className="mt-1 max-w-3xl text-sm text-zinc-600">{subtitle}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      {children}
    </div>
  );
}

export function Card({ title, actions, children, className }: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={cx("rounded-lg border border-zinc-200 bg-white shadow-sm", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-zinc-100 px-4 py-3">
          {title && <h2>{title}</h2>}
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

type Tone = "gray" | "blue" | "green" | "amber" | "red" | "violet";
const TONES: Record<Tone, string> = {
  gray: "bg-zinc-100 text-zinc-700 ring-zinc-200",
  blue: "bg-blue-50 text-blue-800 ring-blue-200",
  green: "bg-green-50 text-green-800 ring-green-200",
  amber: "bg-amber-50 text-amber-900 ring-amber-200",
  red: "bg-red-50 text-red-800 ring-red-200",
  violet: "bg-violet-50 text-violet-800 ring-violet-200",
};

export function Badge({ tone = "gray", children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span title={title} className={cx("inline-flex items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset", TONES[tone])}>
      {children}
    </span>
  );
}

// Status is never color alone: every badge carries an icon and a word.
const STATUS: Record<string, [Tone, string]> = {
  PENDING: ["gray", "○"],
  RUNNING: ["blue", "◐"],
  WAITING_FOR_APPROVAL: ["amber", "⏸"],
  COMPLETED: ["green", "✓"],
  FAILED: ["red", "✕"],
  CANCELLED: ["gray", "⊘"],
  running: ["blue", "◐"],
  succeeded: ["green", "✓"],
  completed: ["green", "✓"],
  failed: ["red", "✕"],
  skipped: ["gray", "↷"],
  waiting: ["amber", "⏸"],
  not_run: ["gray", "–"],
  pending: ["gray", "○"],
  awaiting_human_approval: ["amber", "⏸"],
  approved: ["green", "✓"],
  rejected: ["red", "✕"],
  requested: ["amber", "…"],
  not_requested: ["gray", "–"],
  sent: ["green", "✓"],
  refused: ["red", "⛔"],
  verified: ["green", "✓"],
  not_verified: ["gray", "?"],
};

export function StatusBadge({ status }: { status: string }) {
  const [tone, icon] = STATUS[status] ?? ["gray", "•"];
  return (
    <Badge tone={tone}>
      <span aria-hidden>{icon}</span>
      {status.replaceAll("_", " ").toLowerCase()}
    </Badge>
  );
}

const SEVERITY: Record<string, Tone> = { critical: "red", high: "red", medium: "amber", low: "blue", info: "gray", informational: "gray" };
export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  return <Badge tone={SEVERITY[s] ?? "gray"}>{s === "critical" || s === "high" ? "▲" : s === "medium" ? "◆" : "▽"} {s}</Badge>;
}

export function ModeBadge({ mode }: { mode: string }) {
  return mode === "simulated" ? (
    <Badge tone="red" title="Produced by the mock lab without contacting any system. Not an experimental result.">⚠ SIMULATED</Badge>
  ) : (
    <Badge tone="violet" title="Registered lab target (isolated laboratory network)">lab</Badge>
  );
}

export const SIMULATED_NOTICE =
  "SIMULATED: produced by the mock lab without contacting any system. Not an experimental result.";

export function SimulatedBanner({ show = true, text = SIMULATED_NOTICE }: { show?: boolean; text?: string }) {
  if (!show) return null;
  return (
    <div role="alert" className="rounded-md border-2 border-red-300 bg-red-50 px-4 py-3 text-sm font-semibold text-red-900">
      ⚠ {text}
    </div>
  );
}

export function Notice({ tone = "amber", children }: { tone?: "amber" | "blue" | "gray"; children: ReactNode }) {
  const styles = {
    amber: "border-amber-200 bg-amber-50 text-amber-950",
    blue: "border-blue-200 bg-blue-50 text-blue-950",
    gray: "border-zinc-200 bg-zinc-50 text-zinc-800",
  }[tone];
  return <div className={cx("rounded-md border px-4 py-3 text-sm", styles)}>{children}</div>;
}

export function ErrorBox({ error }: { error?: Error | null }) {
  if (!error) return null;
  const api = error instanceof ApiError ? error : undefined;
  return (
    <div role="alert" className="rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900">
      <strong>{api ? `${api.status} ${api.code}` : "Error"}</strong>: {error.message}
      {api?.requestId && <span className="ml-2 text-xs text-red-700">(request {api.requestId})</span>}
    </div>
  );
}

export function Loading({ what = "Loading" }: { what?: string }) {
  return <p className="animate-pulse text-sm text-zinc-500">{what}…</p>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="rounded-md border border-dashed border-zinc-300 px-4 py-6 text-center text-sm text-zinc-500">{children}</p>;
}

export function Stat({ label, value, hint }: { label: string; value: ReactNode; hint?: ReactNode }) {
  return (
    <div className="rounded-lg border border-zinc-200 bg-white px-4 py-3 shadow-sm">
      <div className="text-xs font-medium uppercase tracking-wide text-zinc-500">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums text-zinc-900">{value}</div>
      {hint && <div className="mt-0.5 text-xs text-zinc-500">{hint}</div>}
    </div>
  );
}

export function Table({ head, children, dense }: { head: ReactNode[]; children: ReactNode; dense?: boolean }) {
  return (
    <div className="overflow-x-auto">
      <table className={cx("w-full text-left text-sm", dense && "text-xs")}>
        <thead className="border-b border-zinc-200 text-xs uppercase tracking-wide text-zinc-500">
          <tr>{head.map((h, i) => <th key={i} className="whitespace-nowrap px-2 py-2 font-medium">{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-zinc-100">{children}</tbody>
      </table>
    </div>
  );
}

export const Td = ({ children, className, colSpan }: { children?: ReactNode; className?: string; colSpan?: number }) => (
  <td colSpan={colSpan} className={cx("px-2 py-2 align-top", className)}>{children}</td>
);

export function Button({ children, onClick, disabled, tone = "default", type = "button", title }: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  tone?: "default" | "primary" | "danger" | "approve";
  type?: "button" | "submit";
  title?: string;
}) {
  const tones = {
    default: "border-zinc-300 bg-white text-zinc-800 hover:bg-zinc-50",
    primary: "border-blue-700 bg-blue-700 text-white hover:bg-blue-800",
    danger: "border-red-700 bg-red-700 text-white hover:bg-red-800",
    approve: "border-green-700 bg-green-700 text-white hover:bg-green-800",
  }[tone];
  return (
    <button type={type} title={title} onClick={onClick} disabled={disabled}
      className={cx("inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm font-medium shadow-sm disabled:cursor-not-allowed disabled:opacity-50", tones)}>
      {children}
    </button>
  );
}

export function Select({ value, onChange, children, label }: {
  value: string;
  onChange: (value: string) => void;
  children: ReactNode;
  label: string;
}) {
  return (
    <label className="flex items-center gap-2 text-sm text-zinc-600">
      <span>{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}
        className="max-w-[22rem] rounded-md border border-zinc-300 bg-white px-2 py-1.5 text-sm text-zinc-900">
        {children}
      </select>
    </label>
  );
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <label className="block text-sm">
      <span className="font-medium text-zinc-700">{label}</span>
      <div className="mt-1">{children}</div>
      {hint && <span className="mt-1 block text-xs text-zinc-500">{hint}</span>}
    </label>
  );
}

export const inputClass = "w-full rounded-md border border-zinc-300 bg-white px-2.5 py-1.5 text-sm text-zinc-900 placeholder:text-zinc-400";

export function KeyValue({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-zinc-500">{k}</dt>
          <dd className="min-w-0 break-words text-zinc-900">{v ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Pre({ children }: { children: ReactNode }) {
  return <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-zinc-900 p-3 text-zinc-100">{children}</pre>;
}
