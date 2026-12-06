import { useEffect } from "react";
import { enc } from "../api";
import { useApi } from "../hooks";
import { Link, setQuery, useLocation } from "../router";
import type { Scan, ScanList, ScanStatus, Target } from "../types";
import { Icon, type IconName } from "./icons";
import { cx, ModeBadge, Select, StatusBadge, statusSpec } from "./ui";

/** Scan selector bound to ?scan=. Defaults to the most recent matching scan. */
export function ScanPicker({ statuses, label = "Scan", targetId, className }: {
  statuses?: ScanStatus[];
  label?: string;
  targetId?: string;
  className?: string;
}) {
  const { query } = useLocation();
  const qs = targetId ? `&target_id=${enc(targetId)}` : "";
  const { data } = useApi<ScanList>(`/api/v1/scans?limit=100${qs}`, 15000);
  const items = (data?.items ?? []).filter((s) => !statuses || statuses.includes(s.status));
  const selected = query.get("scan") ?? "";
  useEffect(() => {
    if (data && items.length && !items.some((s) => s.scan_id === selected)) setQuery("scan", items[0].scan_id);
  }, [data, selected, items]);
  return (
    <Select label={label} value={selected} onChange={(v) => setQuery("scan", v)} className={className}>
      {!data && <option value={selected}>{selected || "Loading scans…"}</option>}
      {data && !items.length && <option value="">No scans yet</option>}
      {items.map((s) => (
        <option key={s.scan_id} value={s.scan_id}>
          {s.scan_id} · {s.target_id} · {statusSpec(s.status).label}{s.execution_mode === "simulated" ? " · SIMULATED" : ""}
        </option>
      ))}
    </Select>
  );
}

export function useSelectedScan(): string | null {
  return useLocation().query.get("scan");
}

/** Target selector bound to ?target=. */
export function TargetPicker({ filter, label = "Target", className }: { filter?: (t: Target) => boolean; label?: string; className?: string }) {
  const { query } = useLocation();
  const { data } = useApi<Target[]>("/api/v1/targets");
  const items = (data ?? []).filter((t) => !filter || filter(t));
  const selected = query.get("target") ?? "";
  useEffect(() => {
    if (data && items.length && !items.some((t) => t.target_id === selected)) setQuery("target", items[0].target_id);
  }, [data, selected, items]);
  return (
    <Select label={label} value={selected} onChange={(v) => setQuery("target", v)} className={className}>
      {!data && <option value={selected}>{selected || "Loading targets…"}</option>}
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

const VIEWS: { to: string; label: string; icon: IconName }[] = [
  { to: "/workflow", label: "Workflow", icon: "workflow" },
  { to: "/agents", label: "Executions", icon: "cpu" },
  { to: "/analysis", label: "Test plan", icon: "checklist" },
  { to: "/findings", label: "Findings", icon: "bug" },
  { to: "/evidence", label: "Evidence", icon: "evidence" },
  { to: "/reports", label: "Report", icon: "report" },
];

/**
 * The bar shared by every per-scan view: pick a scan, see its state, and move between the
 * views of the same scan without losing the selection.
 */
export function ScanContextBar({ statuses }: { statuses?: ScanStatus[] }) {
  const { path } = useLocation();
  const scanId = useSelectedScan();
  const scan = useApi<Scan>(scanId ? `/api/v1/scans/${enc(scanId)}` : null, 15000);
  return (
    <div className="space-y-3 rounded-2xl border border-line bg-surface p-3 shadow-card sm:p-4">
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2.5">
        <ScanPicker statuses={statuses} className="min-w-0 flex-1 sm:flex-none" />
        {scan.data && (
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge status={scan.data.status} />
            <ModeBadge mode={scan.data.execution_mode} />
            <span className="text-[13px] text-fg-subtle">target <span className="font-medium text-fg-muted">{scan.data.target_id}</span></span>
          </div>
        )}
        {scanId && (
          <Link to={`/scans/${enc(scanId)}`} className="ml-auto inline-flex items-center gap-1 text-[13px] font-medium text-accent-fg hover:underline">
            Scan overview<Icon name="chevronRight" className="size-3.5" />
          </Link>
        )}
      </div>
      {scanId && (
        <nav aria-label="Views of this scan" className="-mx-1 flex gap-1 overflow-x-auto px-1">
          {VIEWS.map((v) => {
            const active = path === v.to;
            return (
              <Link key={v.to} to={`${v.to}?scan=${enc(scanId)}`} aria-current={active ? "page" : undefined}
                className={cx("inline-flex h-8 shrink-0 items-center gap-1.5 rounded-full px-3 text-[13px] font-medium transition",
                  active ? "bg-accent-fg/12 text-accent-fg" : "text-fg-muted hover:bg-fg/[0.05] hover:text-fg")}>
                <Icon name={v.icon} className="size-3.5" />{v.label}
              </Link>
            );
          })}
        </nav>
      )}
    </div>
  );
}
