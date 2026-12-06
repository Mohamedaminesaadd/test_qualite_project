import { useEffect } from "react";
import { enc } from "../api";
import { Icon } from "../components/icons";
import {
  Button, Empty, ErrorBox, LinkButton, Loading, ModeBadge, Page, RelTime, Segmented, Select, StatusBadge,
} from "../components/ui";
import { useMe } from "../context";
import { fmtDuration, humanize, since } from "../format";
import { useApi } from "../hooks";
import { Link, navigate, setQuery, useLocation } from "../router";
import type { Dashboard, Scan, ScanList, ScanStatus, Target } from "../types";

const STATUSES: ScanStatus[] = ["RUNNING", "PENDING", "WAITING_FOR_APPROVAL", "COMPLETED", "FAILED", "CANCELLED"];
const SHORT: Record<string, string> = { RUNNING: "Running", PENDING: "Pending", WAITING_FOR_APPROVAL: "Awaiting approval", COMPLETED: "Completed", FAILED: "Failed", CANCELLED: "Cancelled" };
const PAGE = 25;

function Approval({ s }: { s: Scan }) {
  if (s.approval_decision) return <StatusBadge status={s.approval_decision.decision} />;
  if (s.status === "WAITING_FOR_APPROVAL") return <StatusBadge status="awaiting_human_approval" />;
  return <span className="text-fg-subtle">—</span>;
}

function duration(s: Scan): string {
  return s.started_at ? fmtDuration(since(s.started_at, s.finished_at)) : "—";
}

export default function Scans() {
  const me = useMe();
  const { query } = useLocation();
  // Old links (/scans?target=…&spec=…) opened the creation form here: it is now its own page.
  useEffect(() => {
    if (query.get("spec")) navigate(`/scans/new${location.search}`, true);
  }, [query]);

  const status = query.get("status") ?? "";
  const targetFilter = query.get("target_filter") ?? "";
  const page = Math.max(0, Number(query.get("page") ?? 0) || 0);
  const params = new URLSearchParams({ limit: String(PAGE), offset: String(page * PAGE) });
  if (status) params.set("status", status);
  if (targetFilter) params.set("target_id", targetFilter);
  const scans = useApi<ScanList>(`/api/v1/scans?${params}`, 5000);
  const targets = useApi<Target[]>("/api/v1/targets");
  const counts = useApi<Dashboard>("/api/v1/dashboard", 15000);
  const by = counts.data?.scans.by_status;
  const total = scans.data?.total ?? 0;
  const items = scans.data?.items ?? [];
  const from = total ? page * PAGE + 1 : 0, to = Math.min(total, (page + 1) * PAGE);

  return (
    <Page title="Security Scans"
      subtitle="Each scan runs the multi-agent workflow: planning by agents 1–4, a deterministic policy gate, a human approval, then execution, analysis and reporting by agents 5–7."
      actions={me.can_start_scans && <LinkButton tone="primary" icon="plus" to="/scans/new">New scan</LinkButton>}>
      <div className="flex flex-wrap items-center gap-3">
        <Segmented label="Status" value={status || "all"} onChange={(v) => { setQuery("page", null); setQuery("status", v === "all" ? null : v); }}
          options={[
            { value: "all", label: "All", count: targetFilter ? undefined : counts.data?.scans.total },
            ...STATUSES.map((s) => ({ value: s, label: SHORT[s], count: targetFilter ? undefined : by?.[s] })),
          ]} />
        <Select label="Target" value={targetFilter} onChange={(v) => { setQuery("page", null); setQuery("target_filter", v || null); }} className="sm:ml-auto">
          <option value="">All targets</option>
          {targets.data?.map((t) => <option key={t.target_id} value={t.target_id}>{t.name} ({t.target_id})</option>)}
        </Select>
      </div>

      {scans.error && <ErrorBox error={scans.error} onRetry={scans.reload} />}

      <section className="rounded-2xl border border-line bg-surface shadow-card">
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-5 py-3">
          <h2 className="text-[15px] font-semibold text-fg">{status ? SHORT[status] ?? humanize(status) : "All scans"}{targetFilter ? ` · ${targetFilter}` : ""}</h2>
          <span className="flex items-center gap-2 text-[12.5px] text-fg-subtle">
            {scans.loading && scans.data && <Icon name="refresh" className="size-3.5 animate-spin" />}
            {scans.data ? `${from}–${to} of ${total}` : ""}
          </span>
        </header>
        {!scans.data ? <div className="p-5"><Loading rows={5} /></div> : !items.length ? (
          <div className="p-5">
            <Empty icon="radar" title={status || targetFilter ? "No scan matches these filters" : "No scans yet"}
              action={me.can_start_scans && !status && !targetFilter && <LinkButton tone="primary" icon="plus" to="/scans/new">Start a scan</LinkButton>}>
              {status || targetFilter ? "Try another status or target." : "Import a specification for a target, then start a scan."}
            </Empty>
          </div>
        ) : (
          <>
            {/* phones: cards */}
            <ul className="divide-y divide-line md:hidden">
              {items.map((s) => (
                <li key={s.scan_id}>
                  <Link to={`/scans/${enc(s.scan_id)}`} className="block px-4 py-3.5 active:bg-fg/[0.04]">
                    <div className="flex items-center justify-between gap-2"><span className="truncate font-mono text-[13px] text-fg">{s.scan_id}</span><Icon name="chevronRight" className="size-4 text-fg-subtle" /></div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5"><StatusBadge status={s.status} /><ModeBadge mode={s.execution_mode} /></div>
                    <div className="mt-1.5 text-[12.5px] text-fg-subtle">{s.target_id} · {s.created_by} · <RelTime value={s.created_at} /> · {s.counts.vulnerabilities ?? 0} findings</div>
                  </Link>
                </li>
              ))}
            </ul>
            {/* larger screens: table */}
            <div className="hidden overflow-x-auto md:block">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-line text-[11.5px] tracking-wide text-fg-subtle uppercase">
                  <tr>{["Scan", "Target", "Mode", "Status", "Phase", "Approval", "Findings", "Duration"].map((h) => <th key={h} className="px-4 py-2.5 font-medium whitespace-nowrap first:pl-5">{h}</th>)}</tr>
                </thead>
                <tbody className="divide-y divide-line">
                  {items.map((s) => (
                    <tr key={s.scan_id} className="cursor-pointer transition hover:bg-fg/[0.03]" onClick={() => navigate(`/scans/${enc(s.scan_id)}`)}>
                      <td className="px-4 py-3 pl-5">
                        <Link to={`/scans/${enc(s.scan_id)}`} className="font-mono text-[13px] text-accent-fg hover:underline" onClick={(e) => e.stopPropagation()}>{s.scan_id}</Link>
                        <div className="text-[12px] text-fg-subtle">{s.created_by} · <RelTime value={s.created_at} /></div>
                      </td>
                      <td className="px-4 py-3 text-fg">{s.target_id}</td>
                      <td className="px-4 py-3"><ModeBadge mode={s.execution_mode} /></td>
                      <td className="px-4 py-3"><StatusBadge status={s.status} />{s.cancel_requested && s.status === "RUNNING" && <div className="mt-1 text-[12px] text-fg-subtle">cancelling…</div>}</td>
                      <td className="px-4 py-3 text-fg-muted">{humanize(s.phase)}</td>
                      <td className="px-4 py-3"><Approval s={s} /></td>
                      <td className="px-4 py-3 text-fg tabular-nums">{s.counts.vulnerabilities ?? "—"}</td>
                      <td className="px-4 py-3 whitespace-nowrap text-fg-muted tabular-nums">{duration(s)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {total > PAGE && (
              <footer className="flex items-center justify-between gap-2 border-t border-line px-5 py-3">
                <Button size="sm" icon="chevronLeft" disabled={page === 0} onClick={() => setQuery("page", page - 1 ? String(page - 1) : null)}>Newer</Button>
                <span className="text-[12.5px] text-fg-subtle">Page {page + 1} of {Math.ceil(total / PAGE)}</span>
                <Button size="sm" disabled={to >= total} onClick={() => setQuery("page", String(page + 1))}>Older<Icon name="chevronRight" className="size-4" /></Button>
              </footer>
            )}
          </>
        )}
      </section>
    </Page>
  );
}
