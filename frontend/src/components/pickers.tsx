import { useEffect } from "react";
import { useApi } from "../hooks";
import { setQuery, useLocation } from "../router";
import type { ScanList, ScanStatus, Target } from "../types";
import { Select } from "./ui";

/** Scan selector bound to ?scan=. Defaults to the most recent matching scan. */
export function ScanPicker({ statuses, label = "Scan", targetId }: {
  statuses?: ScanStatus[];
  label?: string;
  targetId?: string;
}) {
  const { query } = useLocation();
  const qs = targetId ? `&target_id=${encodeURIComponent(targetId)}` : "";
  const { data } = useApi<ScanList>(`/api/v1/scans?limit=100${qs}`, 15000);
  const items = (data?.items ?? []).filter((s) => !statuses || statuses.includes(s.status));
  const selected = query.get("scan") ?? "";
  useEffect(() => {
    if (data && items.length && !items.some((s) => s.scan_id === selected)) setQuery("scan", items[0].scan_id);
  }, [data, selected, items]);
  return (
    <Select label={label} value={selected} onChange={(v) => setQuery("scan", v)}>
      {!items.length && <option value="">no scans</option>}
      {items.map((s) => (
        <option key={s.scan_id} value={s.scan_id}>
          {s.scan_id} · {s.target_id} · {s.status}{s.execution_mode === "simulated" ? " · SIMULATED" : ""}
        </option>
      ))}
    </Select>
  );
}

export function useSelectedScan(): string | null {
  return useLocation().query.get("scan");
}

/** Target selector bound to ?target=. */
export function TargetPicker({ filter, label = "Target" }: { filter?: (t: Target) => boolean; label?: string }) {
  const { query } = useLocation();
  const { data } = useApi<Target[]>("/api/v1/targets");
  const items = (data ?? []).filter((t) => !filter || filter(t));
  const selected = query.get("target") ?? "";
  useEffect(() => {
    if (data && items.length && !items.some((t) => t.target_id === selected)) setQuery("target", items[0].target_id);
  }, [data, selected, items]);
  return (
    <Select label={label} value={selected} onChange={(v) => setQuery("target", v)}>
      {items.map((t) => (
        <option key={t.target_id} value={t.target_id}>
          {t.name} ({t.target_id}){t.execution_mode === "simulated" ? " · SIMULATED" : ""}
        </option>
      ))}
    </Select>
  );
}

export function useSelectedTarget(): string | null {
  return useLocation().query.get("target");
}
