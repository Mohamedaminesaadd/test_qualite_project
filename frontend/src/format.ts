export const fmtDate = (value?: string | null): string =>
  value ? new Date(value).toLocaleString(undefined, { dateStyle: "short", timeStyle: "medium" }) : "—";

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

export function since(start?: string | null, end?: string | null): number | null {
  if (!start) return null;
  const a = new Date(start).getTime();
  const b = end ? new Date(end).getTime() : Date.now();
  return Math.max(0, (b - a) / 1000);
}

export const sum = (values: number[]): number => values.reduce((a, b) => a + b, 0);
