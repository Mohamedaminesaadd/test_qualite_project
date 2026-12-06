export const fmtDate = (value?: string | null): string =>
  value ? new Date(value).toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" }) : "—";

export const fmtDateLong = (value?: string | null): string =>
  value ? new Date(value).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—";

export function fmtDuration(seconds?: number | null): string {
  if (seconds == null) return "—";
  if (seconds < 1) return `${Math.round(seconds * 1000)} ms`;
  if (seconds < 90) return `${seconds.toFixed(1)} s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  if (m < 90) return `${m} min ${s.toString().padStart(2, "0")} s`;
  return `${Math.floor(m / 60)} h ${(m % 60).toString().padStart(2, "0")} min`;
}

export const fmtRatio = (value?: number | null): string =>
  value == null ? "n/a" : value.toFixed(2);

export const fmtPct = (value?: number | null): string =>
  value == null ? "n/a" : `${Math.round(value * 100)} %`;

export const fmtInt = (value?: number | null): string =>
  value == null ? "—" : value.toLocaleString();

export function fmtBytes(bytes?: number | null): string {
  if (bytes == null) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
}

/** "3 min ago", "in 2 days" — for timestamps where recency matters more than the clock. */
export function fmtRelative(value?: string | number | null, now = Date.now()): string {
  if (value == null) return "—";
  const t = typeof value === "number" ? value : new Date(value).getTime();
  const diff = (t - now) / 1000;
  const abs = Math.abs(diff);
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  if (abs < 45) return rtf.format(Math.round(diff), "second");
  if (abs < 45 * 60) return rtf.format(Math.round(diff / 60), "minute");
  if (abs < 22 * 3600) return rtf.format(Math.round(diff / 3600), "hour");
  if (abs < 26 * 86400) return rtf.format(Math.round(diff / 86400), "day");
  if (abs < 320 * 86400) return rtf.format(Math.round(diff / (30 * 86400)), "month");
  return rtf.format(Math.round(diff / (365 * 86400)), "year");
}

export function since(start?: string | null, end?: string | null): number | null {
  if (!start) return null;
  const a = new Date(start).getTime();
  const b = end ? new Date(end).getTime() : Date.now();
  return Math.max(0, (b - a) / 1000);
}

export const sum = (values: number[]): number => values.reduce((a, b) => a + b, 0);

/** snake_case / UPPER_CASE backend value -> "Sentence case" label. */
export function humanize(value: string): string {
  const s = value.replaceAll("_", " ").toLowerCase();
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export const shortHash = (hash?: string | null, n = 12): string => (hash ? `${hash.slice(0, n)}…` : "—");

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}
