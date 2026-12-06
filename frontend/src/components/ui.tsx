import { useState, type ReactNode } from "react";
import { ApiError } from "../api";
import { fmtDateLong, fmtRelative, humanize } from "../format";
import { Link } from "../router";
import { Icon, type IconName } from "./icons";

const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ");
export { cx };

// -- page and card --------------------------------------------------------------------------

export function Page({ title, subtitle, actions, children, eyebrow }: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  eyebrow?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div className="mx-auto w-full max-w-[1400px] animate-enter space-y-6 px-4 pt-5 pb-28 sm:px-6 lg:px-8 lg:pt-8 lg:pb-12">
      <header className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          {eyebrow && <div className="mb-1.5 text-[13px] font-medium text-accent-fg">{eyebrow}</div>}
          <h1 className="text-[26px] leading-tight font-semibold tracking-[-0.022em] text-fg sm:text-[30px]">{title}</h1>
          {subtitle && <p className="mt-1.5 max-w-3xl text-[15px] leading-relaxed text-fg-muted">{subtitle}</p>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </header>
      {children}
    </div>
  );
}

export function Card({ title, subtitle, actions, children, className, icon, padded = true, id }: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  icon?: IconName;
  padded?: boolean;
  id?: string;
}) {
  return (
    <section id={id} className={cx("min-w-0 rounded-2xl border border-line bg-surface shadow-card", className)}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 px-5 pt-4 pb-1">
          <div className="flex min-w-0 items-center gap-2.5">
            {icon && <span className="flex size-7 items-center justify-center rounded-lg bg-accent-fg/10 text-accent-fg"><Icon name={icon} className="size-4" /></span>}
            <div className="min-w-0">
              {title && <h2 className="text-[15px] font-semibold tracking-[-0.01em] text-fg">{title}</h2>}
              {subtitle && <p className="text-[13px] text-fg-subtle">{subtitle}</p>}
            </div>
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={padded ? "px-5 pt-3 pb-5" : undefined}>{children}</div>
    </section>
  );
}

// -- badges ----------------------------------------------------------------------------------

export type Tone = "gray" | "blue" | "green" | "amber" | "red" | "violet" | "cyan";
const TONES: Record<Tone, string> = {
  gray: "bg-fg/[0.06] text-fg-muted ring-line",
  blue: "bg-accent-fg/10 text-accent-fg ring-accent-fg/20",
  green: "bg-success/10 text-success ring-success/20",
  amber: "bg-warning/15 text-warning ring-warning/25",
  red: "bg-danger/10 text-danger ring-danger/20",
  violet: "bg-purple/10 text-purple ring-purple/20",
  cyan: "bg-info/10 text-info ring-info/20",
};
export const TEXT_TONE: Record<Tone, string> = {
  gray: "text-fg-subtle", blue: "text-accent-fg", green: "text-success", amber: "text-warning", red: "text-danger", violet: "text-purple", cyan: "text-info",
};
export const BG_TONE: Record<Tone, string> = {
  gray: "bg-fg-subtle", blue: "bg-accent-fg", green: "bg-success", amber: "bg-warning", red: "bg-danger", violet: "bg-purple", cyan: "bg-info",
};

export function Badge({ tone = "gray", children, title, className }: { tone?: Tone; children: ReactNode; title?: string; className?: string }) {
  return (
    <span title={title} className={cx("inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] leading-4 font-medium whitespace-nowrap ring-1 ring-inset", TONES[tone], className)}>
      {children}
    </span>
  );
}

type StatusSpec = { label: string; tone: Tone; icon: IconName | "live" };
/** Every backend status value the UI shows, with a readable label. Never colour alone. */
export const STATUS: Record<string, StatusSpec> = {
  // scans (ScanStatus)
  PENDING: { label: "Pending", tone: "gray", icon: "clock" },
  RUNNING: { label: "Running", tone: "blue", icon: "live" },
  WAITING_FOR_APPROVAL: { label: "Waiting for approval", tone: "amber", icon: "pause" },
  COMPLETED: { label: "Completed", tone: "green", icon: "checkCircle" },
  FAILED: { label: "Failed", tone: "red", icon: "xCircle" },
  CANCELLED: { label: "Cancelled", tone: "gray", icon: "stop" },
  // agents (workflow view) and stages (StageRecord)
  running: { label: "Running", tone: "blue", icon: "live" },
  succeeded: { label: "Succeeded", tone: "green", icon: "checkCircle" },
  completed: { label: "Completed", tone: "green", icon: "checkCircle" },
  failed: { label: "Failed", tone: "red", icon: "xCircle" },
  cancelled: { label: "Cancelled", tone: "gray", icon: "stop" },
  skipped: { label: "Skipped", tone: "gray", icon: "chevronRight" },
  waiting: { label: "Waiting for approval", tone: "amber", icon: "pause" },
  not_run: { label: "Not run", tone: "gray", icon: "stop" },
  pending: { label: "Pending", tone: "gray", icon: "clock" },
  // approval
  awaiting_human_approval: { label: "Awaiting decision", tone: "amber", icon: "pause" },
  approved: { label: "Approved", tone: "green", icon: "checkCircle" },
  rejected: { label: "Rejected", tone: "red", icon: "xCircle" },
  requested: { label: "Requested", tone: "amber", icon: "clock" },
  not_requested: { label: "Not requested", tone: "gray", icon: "clock" },
  // ZAP observations, ground truth, audit outcomes
  sent: { label: "Sent", tone: "green", icon: "checkCircle" },
  refused: { label: "Refused by policy", tone: "red", icon: "shield" },
  verified: { label: "Verified", tone: "green", icon: "checkCircle" },
  not_verified: { label: "Not verified", tone: "gray", icon: "info" },
  success: { label: "Success", tone: "green", icon: "checkCircle" },
  denied: { label: "Denied", tone: "red", icon: "xCircle" },
  failure: { label: "Failure", tone: "red", icon: "xCircle" },
};

export function statusSpec(status: string): StatusSpec {
  return STATUS[status] ?? { label: humanize(status), tone: "gray", icon: "info" };
}

export function LiveDot({ tone = "blue", className }: { tone?: Tone; className?: string }) {
  return (
    <span className={cx("relative inline-flex size-2", className)} aria-hidden>
      <span className={cx("absolute inline-flex size-full animate-breathe rounded-full", BG_TONE[tone])} />
    </span>
  );
}

export function StatusIcon({ status, className = "size-3.5" }: { status: string; className?: string }) {
  const spec = statusSpec(status);
  return spec.icon === "live" ? <LiveDot tone={spec.tone} className="mx-0.5" /> : <Icon name={spec.icon} className={cx(className, TEXT_TONE[spec.tone])} />;
}

export function StatusBadge({ status, label }: { status: string; label?: string }) {
  const spec = statusSpec(status);
  return (
    <Badge tone={spec.tone} title={`Backend value: ${status}`}>
      {spec.icon === "live" ? <LiveDot tone={spec.tone} className="mr-0.5" /> : <Icon name={spec.icon} className="-ml-0.5 size-3.5" />}
      {label ?? spec.label}
    </Badge>
  );
}

const SEVERITY: Record<string, { tone: Tone; rank: number }> = {
  critical: { tone: "red", rank: 0 }, high: { tone: "red", rank: 1 }, medium: { tone: "amber", rank: 2 },
  low: { tone: "blue", rank: 3 }, info: { tone: "gray", rank: 4 }, informational: { tone: "gray", rank: 4 },
};
export const severityRank = (s: string): number => SEVERITY[s.toLowerCase()]?.rank ?? 9;
export const severityTone = (s: string): Tone => SEVERITY[s.toLowerCase()]?.tone ?? "gray";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const bars = s === "critical" ? 4 : s === "high" ? 3 : s === "medium" ? 2 : s === "low" ? 1 : 0;
  return (
    <Badge tone={severityTone(s)} title={`Severity: ${s}`}>
      <span className="flex items-end gap-px" aria-hidden>
        {[1, 2, 3, 4].map((i) => <span key={i} className={cx("w-[3px] rounded-[1px]", i <= bars ? "bg-current" : "bg-current/25")} style={{ height: 3 + i * 2 }} />)}
      </span>
      {humanize(s)}
    </Badge>
  );
}

export function ModeBadge({ mode }: { mode: string }) {
  return mode === "simulated" ? (
    <Badge tone="red" title="Produced by the mock lab without contacting any system. Not an experimental result."><Icon name="alert" className="size-3.5" />Simulated</Badge>
  ) : (
    <Badge tone="violet" title="Registered lab target (isolated laboratory network)"><Icon name="lock" className="size-3.5" />Lab</Badge>
  );
}

const METHOD_TONE: Record<string, Tone> = { GET: "blue", HEAD: "gray", OPTIONS: "gray", POST: "green", PUT: "amber", PATCH: "amber", DELETE: "red" };
export function MethodBadge({ method }: { method: string }) {
  const m = method.toUpperCase();
  return <span className={cx("inline-flex min-w-[3.4rem] justify-center rounded-md px-1.5 py-0.5 font-mono text-[11px] font-semibold ring-1 ring-inset", TONES[METHOD_TONE[m] ?? "gray"])}>{m}</span>;
}

/** OWASP API Security Top 10 (2023), as defined in aisec_worker.contracts.common.OwaspApiCategory. */
export const OWASP: Record<string, string> = {
  "API1:2023": "Broken Object Level Authorization",
  "API2:2023": "Broken Authentication",
  "API3:2023": "Broken Object Property Level Authorization",
  "API4:2023": "Unrestricted Resource Consumption",
  "API5:2023": "Broken Function Level Authorization",
  "API6:2023": "Unrestricted Access to Sensitive Business Flows",
  "API7:2023": "Server Side Request Forgery",
  "API8:2023": "Security Misconfiguration",
  "API9:2023": "Improper Inventory Management",
  "API10:2023": "Unsafe Consumption of APIs",
};
export const owaspCode = (category: string): string => category.split(" ")[0];
export const owaspName = (category: string): string | undefined => OWASP[owaspCode(category)];

export function CategoryBadge({ category, long }: { category: string; long?: boolean }) {
  const code = owaspCode(category);
  const name = OWASP[code];
  return (
    <Badge tone="cyan" title={name ? `${code} ${name}` : category}>
      {code.replace(":2023", "")}{long && name ? <span className="font-normal opacity-80">· {name}</span> : null}
    </Badge>
  );
}

export const SIMULATED_NOTICE =
  "SIMULATED: produced by the mock lab without contacting any system. Not an experimental result.";

export function SimulatedBanner({ show = true, text = SIMULATED_NOTICE }: { show?: boolean; text?: string }) {
  if (!show) return null;
  return (
    <div role="alert" className="flex items-start gap-3 rounded-2xl border border-danger/30 bg-danger/10 px-4 py-3 text-sm font-medium text-danger">
      <Icon name="alert" className="mt-0.5 size-4" />
      <span>{text}</span>
    </div>
  );
}

const NOTICE: Record<string, { cls: string; icon: IconName }> = {
  amber: { cls: "border-warning/30 bg-warning/10", icon: "alert" },
  blue: { cls: "border-accent-fg/25 bg-accent-fg/[0.07]", icon: "info" },
  gray: { cls: "border-line bg-surface-2", icon: "info" },
  red: { cls: "border-danger/30 bg-danger/10", icon: "xCircle" },
  green: { cls: "border-success/30 bg-success/10", icon: "checkCircle" },
};
const NOTICE_ICON_TONE: Record<string, string> = { amber: "text-warning", blue: "text-accent-fg", gray: "text-fg-subtle", red: "text-danger", green: "text-success" };

export function Notice({ tone = "amber", children, title, icon, action }: {
  tone?: "amber" | "blue" | "gray" | "red" | "green";
  children?: ReactNode;
  title?: ReactNode;
  icon?: IconName;
  action?: ReactNode;
}) {
  const n = NOTICE[tone];
  return (
    <div className={cx("flex flex-wrap items-start gap-3 rounded-2xl border px-4 py-3 text-sm text-fg", n.cls)}>
      <Icon name={icon ?? n.icon} className={cx("mt-0.5 size-4", NOTICE_ICON_TONE[tone])} />
      <div className="min-w-0 flex-1 leading-relaxed">
        {title && <div className="font-semibold">{title}</div>}
        {children && <div className={title ? "mt-0.5 text-fg-muted" : undefined}>{children}</div>}
      </div>
      {action && <div className="flex shrink-0 items-center gap-2 self-center">{action}</div>}
    </div>
  );
}

// -- errors, loading and empty states --------------------------------------------------------

/** A readable explanation of a failed request; the backend's own message is kept. */
export function describeError(error: Error): { title: string; message: string; hint?: string; requestId?: string } {
  if (!(error instanceof ApiError)) return { title: "Something went wrong", message: error.message };
  const base = { message: error.message, requestId: error.requestId };
  switch (true) {
    case error.status === 0:
      return { ...base, title: "Network unavailable" };
    case error.status === 401:
      return { ...base, title: "Session expired", hint: "Sign in again with a valid API token." };
    case error.status === 403:
      return { ...base, title: "Permission denied", hint: `Refused by the platform (${error.code}).` };
    case error.status === 404:
      return { ...base, title: "Not found" };
    case error.status === 409:
      return { ...base, title: "Not possible right now", hint: `Conflict: ${error.code}` };
    case error.status === 422:
      return { ...base, title: "Some values were rejected", hint: `Validation: ${error.code}` };
    case error.status === 502 || error.status === 503:
      return { ...base, title: "A platform service is unavailable", hint: error.code };
    case error.status >= 500:
      return { ...base, title: "Server error", hint: "The details are in the server log." };
    default:
      return { ...base, title: `Request failed (${error.status})`, hint: error.code };
  }
}

export function ErrorBox({ error, onRetry }: { error?: Error | null; onRetry?: () => void }) {
  if (!error) return null;
  const d = describeError(error);
  return (
    <div role="alert" className="flex flex-wrap items-start gap-3 rounded-2xl border border-danger/30 bg-danger/[0.08] px-4 py-3 text-sm">
      <Icon name="xCircle" className="mt-0.5 size-4 text-danger" />
      <div className="min-w-0 flex-1">
        <div className="font-semibold text-fg">{d.title}</div>
        <div className="mt-0.5 break-words text-fg-muted">{d.message}</div>
        {(d.hint || d.requestId) && (
          <div className="mt-1 text-xs text-fg-subtle">{d.hint}{d.hint && d.requestId ? " · " : ""}{d.requestId && <>request <code>{d.requestId}</code></>}</div>
        )}
      </div>
      {onRetry && <Button size="sm" icon="refresh" onClick={onRetry}>Retry</Button>}
    </div>
  );
}

export function Spinner({ className = "size-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={cx("animate-spin", className)} aria-hidden>
      <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" strokeOpacity="0.2" strokeWidth="2.5" />
      <path d="M21 12a9 9 0 0 0-9-9" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
    </svg>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cx("animate-shimmer rounded-lg bg-fg/[0.07]", className)} />;
}

export function Loading({ what = "Loading", rows = 3 }: { what?: string; rows?: number }) {
  return (
    <div role="status" aria-live="polite" className="space-y-2.5 py-1">
      <span className="sr-only">{what}…</span>
      {Array.from({ length: rows }, (_, i) => <Skeleton key={i} className={cx("h-4", i === rows - 1 ? "w-2/5" : i % 2 ? "w-4/5" : "w-full")} />)}
    </div>
  );
}

export function Empty({ children, title, icon = "layers", action }: { children?: ReactNode; title?: ReactNode; icon?: IconName; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-line-strong px-6 py-9 text-center">
      <span className="mb-3 flex size-10 items-center justify-center rounded-full bg-fg/[0.06] text-fg-subtle"><Icon name={icon} className="size-5" /></span>
      {title && <div className="text-sm font-semibold text-fg">{title}</div>}
      {children && <div className={cx("max-w-md text-sm text-fg-muted", title ? "mt-1" : null)}>{children}</div>}
      {action && <div className="mt-4 flex flex-wrap justify-center gap-2">{action}</div>}
    </div>
  );
}

// -- numbers ---------------------------------------------------------------------------------

export function Stat({ label, value, hint, icon, tone = "blue", to }: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: IconName;
  tone?: Tone;
  to?: string;
}) {
  const body = (
    <>
      <div className="flex items-center justify-between gap-2">
        <span className="text-[13px] font-medium text-fg-muted">{label}</span>
        {icon && <span className={cx("flex size-7 items-center justify-center rounded-lg", TONES[tone], "ring-0")}><Icon name={icon} className="size-4" /></span>}
      </div>
      <div className="mt-2 text-[28px] leading-none font-semibold tracking-[-0.02em] text-fg">{value}</div>
      {hint && <div className="mt-1.5 text-[12px] text-fg-subtle">{hint}</div>}
    </>
  );
  const cls = "block rounded-2xl border border-line bg-surface p-4 shadow-card";
  return to ? (
    <Link to={to} className={cx(cls, "transition hover:border-line-strong hover:bg-surface-2 active:scale-[0.99]")}>{body}</Link>
  ) : <div className={cls}>{body}</div>;
}

// -- tables ----------------------------------------------------------------------------------

export function Table({ head, children, dense, className }: { head: ReactNode[]; children: ReactNode; dense?: boolean; className?: string }) {
  return (
    <div className={cx("-mx-5 overflow-x-auto px-5", className)}>
      <table className={cx("w-full text-left", dense ? "text-[12.5px]" : "text-sm")}>
        <thead className="border-b border-line text-[11.5px] font-medium tracking-wide text-fg-subtle uppercase">
          <tr>{head.map((h, i) => <th key={i} scope="col" className="px-2.5 py-2 font-medium whitespace-nowrap first:pl-0 last:pr-0">{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-line">{children}</tbody>
      </table>
    </div>
  );
}

export const Td = ({ children, className, colSpan }: { children?: ReactNode; className?: string; colSpan?: number }) => (
  <td colSpan={colSpan} className={cx("px-2.5 py-2.5 align-top text-fg first:pl-0 last:pr-0", className)}>{children}</td>
);

// -- controls --------------------------------------------------------------------------------

type ButtonTone = "default" | "primary" | "danger" | "approve" | "ghost";
const BUTTON: Record<ButtonTone, string> = {
  default: "bg-surface-2 text-fg ring-1 ring-inset ring-line-strong hover:bg-surface-3",
  primary: "bg-accent text-white shadow-[0_1px_8px_-2px_rgba(0,113,227,0.55)] hover:brightness-110",
  danger: "bg-[#d70015] text-white hover:brightness-110",
  approve: "bg-[#1f8a3b] text-white hover:brightness-110",
  ghost: "text-fg-muted hover:bg-fg/[0.06] hover:text-fg",
};
const SIZE = { sm: "h-8 px-3 text-[13px] gap-1.5", md: "h-9 px-3.5 text-sm gap-2", lg: "h-11 px-5 text-[15px] gap-2" };

export function buttonClass(tone: ButtonTone = "default", size: keyof typeof SIZE = "md", className?: string): string {
  return cx(
    "inline-flex shrink-0 items-center justify-center rounded-full font-medium whitespace-nowrap transition select-none active:scale-[0.98] disabled:pointer-events-none disabled:opacity-45",
    BUTTON[tone], SIZE[size], className,
  );
}

export function Button({ children, onClick, disabled, tone = "default", type = "button", title, size = "md", icon, className, busy }: {
  children?: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  tone?: ButtonTone;
  type?: "button" | "submit";
  title?: string;
  size?: keyof typeof SIZE;
  icon?: IconName;
  className?: string;
  busy?: boolean;
}) {
  return (
    <button type={type} title={title} onClick={onClick} disabled={disabled || busy} aria-busy={busy || undefined} className={buttonClass(tone, size, className)}>
      {busy ? <Spinner className="size-4" /> : icon && <Icon name={icon} className="size-4" />}
      {children}
    </button>
  );
}

export function LinkButton({ to, children, tone = "default", size = "md", icon, className }: {
  to: string;
  children: ReactNode;
  tone?: ButtonTone;
  size?: keyof typeof SIZE;
  icon?: IconName;
  className?: string;
}) {
  return (
    <Link to={to} className={buttonClass(tone, size, className)}>
      {icon && <Icon name={icon} className="size-4" />}
      {children}
    </Link>
  );
}

export function IconButton({ icon, label, onClick, className, disabled }: { icon: IconName; label: string; onClick?: () => void; className?: string; disabled?: boolean }) {
  return (
    <button type="button" onClick={onClick} disabled={disabled} title={label} aria-label={label}
      className={cx("inline-flex size-9 shrink-0 items-center justify-center rounded-full text-fg-muted transition hover:bg-fg/[0.07] hover:text-fg active:scale-95 disabled:opacity-40", className)}>
      <Icon name={icon} className="size-[18px]" />
    </button>
  );
}

export const inputClass =
  "w-full rounded-xl border border-line-strong bg-surface-2 px-3 py-2 text-sm text-fg placeholder:text-fg-subtle transition outline-none focus:border-accent-fg focus:ring-3 focus:ring-accent-fg/20 disabled:opacity-50";

export function Select({ value, onChange, children, label, className, stacked }: {
  value: string;
  onChange: (value: string) => void;
  children: ReactNode;
  label: string;
  className?: string;
  stacked?: boolean;
}) {
  return (
    <label className={cx("flex min-w-0 text-sm", stacked ? "flex-col gap-1.5" : "items-center gap-2", className)}>
      <span className={cx("shrink-0 text-fg-muted", stacked && "text-[13px] font-medium")}>{label}</span>
      <span className="relative max-w-[28rem] min-w-0 flex-1">
        <select value={value} onChange={(e) => onChange(e.target.value)}
          className="h-9 w-full min-w-0 cursor-pointer appearance-none truncate rounded-xl border border-line-strong bg-surface-2 py-1.5 pr-9 pl-3 text-sm text-fg transition outline-none hover:bg-surface-3 focus:border-accent-fg focus:ring-3 focus:ring-accent-fg/20">
          {children}
        </select>
        <Icon name="chevronDown" className="pointer-events-none absolute top-1/2 right-3 size-4 -translate-y-1/2 text-fg-subtle" />
      </span>
    </label>
  );
}

export function Field({ label, children, hint, error }: { label: string; children: ReactNode; hint?: ReactNode; error?: ReactNode }) {
  return (
    <label className="block text-sm">
      <span className="text-[13px] font-medium text-fg">{label}</span>
      <div className="mt-1.5">{children}</div>
      {error ? <span className="mt-1 block text-xs text-danger">{error}</span> : hint && <span className="mt-1 block text-xs text-fg-subtle">{hint}</span>}
    </label>
  );
}

export function SearchInput({ value, onChange, placeholder = "Search", className }: { value: string; onChange: (v: string) => void; placeholder?: string; className?: string }) {
  return (
    <label className={cx("relative block", className)}>
      <span className="sr-only">{placeholder}</span>
      <Icon name="search" className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-fg-subtle" />
      <input type="search" value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder} className={cx(inputClass, "h-9 rounded-full py-1.5 pl-9")} />
    </label>
  );
}

/** iOS-style segmented control (single choice). */
export function Segmented<T extends string>({ value, onChange, options, label, className }: {
  value: T;
  onChange: (value: T) => void;
  options: { value: T; label: ReactNode; count?: number }[];
  label: string;
  className?: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className={cx("inline-flex max-w-full gap-0.5 overflow-x-auto rounded-full bg-fg/[0.06] p-[3px]", className)}>
      {options.map((o) => {
        const active = o.value === value;
        return (
          <button key={o.value} type="button" role="radio" aria-checked={active} onClick={() => onChange(o.value)}
            className={cx("inline-flex h-7 shrink-0 items-center gap-1.5 rounded-full px-3 text-[13px] font-medium whitespace-nowrap transition",
              active ? "bg-elevated text-fg shadow-[0_1px_3px_rgba(0,0,0,0.18)] ring-1 ring-line" : "text-fg-muted hover:text-fg")}>
            {o.label}
            {o.count != null && <span className={cx("rounded-full px-1.5 text-[11px] tabular-nums", active ? "bg-fg/[0.08]" : "bg-fg/[0.06]")}>{o.count}</span>}
          </button>
        );
      })}
    </div>
  );
}

/** Toggle chip for multi-select filters. */
export function Chip({ active, onClick, children }: { active: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button type="button" aria-pressed={active} onClick={onClick}
      className={cx("inline-flex h-7 items-center gap-1 rounded-full px-3 text-[12.5px] font-medium ring-1 ring-inset transition",
        active ? "bg-accent-fg/15 text-accent-fg ring-accent-fg/30" : "text-fg-muted ring-line-strong hover:bg-fg/[0.05] hover:text-fg")}>
      {active && <Icon name="check" className="-ml-0.5 size-3.5" />}{children}
    </button>
  );
}

// -- structured content ----------------------------------------------------------------------

export function KeyValue({ rows, className }: { rows: [string, ReactNode][]; className?: string }) {
  return (
    <dl className={cx("grid grid-cols-[minmax(7rem,max-content)_1fr] gap-x-5 gap-y-2 text-sm", className)}>
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-fg-subtle">{k}</dt>
          <dd className="min-w-0 break-words text-fg">{v ?? "—"}</dd>
        </div>
      ))}
    </dl>
  );
}

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  const copy = () => {
    void navigator.clipboard?.writeText(text).then(() => {
      setDone(true);
      window.setTimeout(() => setDone(false), 1500);
    });
  };
  return (
    <button type="button" onClick={copy} title={label} aria-label={label}
      className="inline-flex h-7 items-center gap-1 rounded-full px-2 text-[12px] font-medium text-fg-subtle transition hover:bg-fg/[0.07] hover:text-fg">
      <Icon name={done ? "check" : "copy"} className="size-3.5" />{done ? "Copied" : label}
    </button>
  );
}

/** Monospace block for technical content: long content collapses, copy on demand. */
export function CodeBlock({ children, label, copy = true, collapsedLines = 14, className }: {
  children: string;
  label?: ReactNode;
  copy?: boolean;
  collapsedLines?: number;
  className?: string;
}) {
  const lines = children.split("\n").length;
  const long = lines > collapsedLines || children.length > 1600;
  const [open, setOpen] = useState(!long);
  return (
    <div className={cx("overflow-hidden rounded-xl border border-line bg-code", className)}>
      {(label || copy || long) && (
        <div className="flex items-center justify-between gap-2 border-b border-line px-3 py-1">
          <span className="truncate text-[11.5px] font-medium tracking-wide text-fg-subtle uppercase">{label}</span>
          <span className="flex items-center">
            {long && <button type="button" onClick={() => setOpen(!open)} className="h-7 rounded-full px-2 text-[12px] font-medium text-accent-fg hover:bg-fg/[0.06]">{open ? "Collapse" : `Expand (${lines} lines)`}</button>}
            {copy && <CopyButton text={children} />}
          </span>
        </div>
      )}
      <pre className={cx("overflow-auto px-3.5 py-3 text-[12px] leading-relaxed break-words whitespace-pre-wrap text-fg", !open && "max-h-56")}>{children}</pre>
    </div>
  );
}

/** Kept for existing call sites. */
export function Pre({ children }: { children: ReactNode }) {
  return <CodeBlock copy={false}>{String(children ?? "")}</CodeBlock>;
}

/** Progressive disclosure: a section that opens on demand. */
export function Disclosure({ title, children, defaultOpen, meta, icon }: {
  title: ReactNode;
  children: ReactNode;
  defaultOpen?: boolean;
  meta?: ReactNode;
  icon?: IconName;
}) {
  return (
    <details open={defaultOpen} className="group rounded-2xl border border-line bg-surface-2/60 [&[open]]:bg-surface-2/40">
      <summary className="flex cursor-pointer list-none items-center gap-2.5 rounded-2xl px-4 py-3 text-sm font-semibold text-fg select-none hover:bg-fg/[0.03]">
        {icon && <Icon name={icon} className="size-4 text-fg-subtle" />}
        <span className="min-w-0 flex-1">{title}</span>
        {meta && <span className="text-xs font-normal text-fg-subtle">{meta}</span>}
        <Icon name="chevronDown" className="size-4 text-fg-subtle transition group-open:rotate-180" />
      </summary>
      <div className="px-4 pt-1 pb-4">{children}</div>
    </details>
  );
}

export function RelTime({ value }: { value?: string | null }) {
  if (!value) return <span className="text-fg-subtle">—</span>;
  return <time dateTime={value} title={fmtDateLong(value)}>{fmtRelative(value)}</time>;
}

export function Mono({ children, className }: { children: ReactNode; className?: string }) {
  return <code className={cx("font-mono text-[12.5px] text-fg", className)}>{children}</code>;
}

export function Divider() {
  return <hr className="border-line" />;
}
