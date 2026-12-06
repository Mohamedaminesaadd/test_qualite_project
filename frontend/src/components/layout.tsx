import { useEffect, useRef, useState, type ReactNode } from "react";
import { useMe, usePendingApprovals, useSystem, type Health } from "../context";
import { useStoredState } from "../hooks";
import { findNav, isActive, MOBILE_TABS, NAV, visibleNav, type NavItem } from "../nav";
import { Link, useLocation } from "../router";
import { useTheme, type ThemePref } from "../theme";
import { Icon, Logo, type IconName } from "./icons";
import { cx, IconButton, Segmented } from "./ui";

const ROLE_LABEL: Record<string, string> = { viewer: "Viewer", analyst: "Analyst", approver: "Approver", admin: "Administrator" };

// -- system status ---------------------------------------------------------------------------

export const HEALTH_SPEC: Record<Health, { label: string; dot: string; text: string }> = {
  healthy: { label: "All systems ready", dot: "bg-success", text: "text-success" },
  degraded: { label: "Degraded", dot: "bg-warning", text: "text-warning" },
  unavailable: { label: "API unavailable", dot: "bg-danger", text: "text-danger" },
  unknown: { label: "Checking…", dot: "bg-fg-subtle", text: "text-fg-subtle" },
};

function SystemPill() {
  const { health } = useSystem();
  const spec = HEALTH_SPEC[health];
  return (
    <Link to="/system" title="System health (liveness and readiness)"
      className="hidden h-8 items-center gap-2 rounded-full px-3 text-[12.5px] font-medium text-fg-muted ring-1 ring-line transition ring-inset hover:bg-fg/[0.05] hover:text-fg md:inline-flex">
      <span className={cx("size-2 rounded-full", spec.dot, health === "healthy" && "shadow-[0_0_0_3px_color-mix(in_srgb,var(--success)_20%,transparent)]")} />
      {spec.label}
    </Link>
  );
}

// -- popover menu ------------------------------------------------------------------------------

function Popover({ button, children, label }: { button: (open: boolean) => ReactNode; children: (close: () => void) => ReactNode; label: string }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => { if (!ref.current?.contains(e.target as Node)) setOpen(false); };
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("pointerdown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("pointerdown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);
  return (
    <div ref={ref} className="relative">
      <button type="button" aria-haspopup="menu" aria-expanded={open} aria-label={label} onClick={() => setOpen(!open)} className="rounded-full">
        {button(open)}
      </button>
      {open && (
        <div role="menu" className="glass absolute top-[calc(100%+8px)] right-0 z-40 w-72 animate-pop rounded-2xl border border-line p-2 shadow-pop">
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}

const THEME_OPTIONS: { value: ThemePref; label: ReactNode }[] = [
  { value: "dark", label: <><Icon name="moon" className="size-3.5" />Dark</> },
  { value: "light", label: <><Icon name="sun" className="size-3.5" />Light</> },
  { value: "system", label: <><Icon name="monitor" className="size-3.5" />Auto</> },
];

export function ThemeSwitcher({ className }: { className?: string }) {
  const { pref, setPref } = useTheme();
  return <Segmented label="Appearance" value={pref} onChange={setPref} options={THEME_OPTIONS} className={className} />;
}

function ThemeToggle() {
  const { resolved, setPref } = useTheme();
  return (
    <IconButton icon={resolved === "dark" ? "sun" : "moon"} label={resolved === "dark" ? "Switch to light appearance" : "Switch to dark appearance"}
      onClick={() => setPref(resolved === "dark" ? "light" : "dark")} />
  );
}

function Avatar({ name, className }: { name: string; className?: string }) {
  return (
    <span className={cx("flex items-center justify-center rounded-full bg-linear-to-br from-[#5e5ce6] to-[#0a84ff] font-semibold text-white uppercase", className ?? "size-8 text-[13px]")}>
      {name.slice(0, 1)}
    </span>
  );
}

function UserMenu({ onSignOut }: { onSignOut: () => void }) {
  const me = useMe();
  const caps: [boolean, string][] = [[true, "View results"], [me.can_start_scans, "Start scans and imports"], [me.can_approve, "Approve test plans"], [me.is_admin, "Administer targets and audit"]];
  return (
    <Popover label="Account and appearance" button={(open) => <span className={cx("flex items-center rounded-full p-0.5 transition", open ? "ring-2 ring-accent-fg/50" : "hover:ring-2 hover:ring-line-strong")}><Avatar name={me.username} /></span>}>
      {(close) => (
        <div className="space-y-2">
          <div className="flex items-center gap-3 rounded-xl px-2 py-2">
            <Avatar name={me.username} className="size-10 text-base" />
            <div className="min-w-0">
              <div className="truncate text-sm font-semibold text-fg">{me.username}</div>
              <div className="text-[12.5px] text-fg-muted">{ROLE_LABEL[me.role] ?? me.role}</div>
            </div>
          </div>
          <ul className="space-y-1 border-t border-line px-2 pt-2 text-[12.5px]">
            {caps.map(([ok, label]) => (
              <li key={label} className={cx("flex items-center gap-2", ok ? "text-fg" : "text-fg-subtle line-through decoration-fg-subtle/50")}>
                <Icon name={ok ? "check" : "close"} className={cx("size-3.5", ok ? "text-success" : "text-fg-subtle")} />{label}
              </li>
            ))}
          </ul>
          <div className="border-t border-line px-2 pt-2.5">
            <div className="mb-1.5 text-[12px] font-medium text-fg-subtle">Appearance</div>
            <ThemeSwitcher className="w-full justify-between" />
          </div>
          <button type="button" role="menuitem" onClick={() => { close(); onSignOut(); }}
            className="flex w-full items-center gap-2 rounded-xl border-t border-line px-2 pt-2.5 pb-1.5 text-sm font-medium text-danger hover:bg-danger/[0.06]">
            <Icon name="logout" className="size-4" />Sign out
          </button>
        </div>
      )}
    </Popover>
  );
}

// -- navigation list -----------------------------------------------------------------------------

function NavBadge({ item, collapsed }: { item: NavItem; collapsed?: boolean }) {
  const { count } = usePendingApprovals();
  if (item.badge !== "approvals" || !count) return null;
  return collapsed ? (
    <span className="absolute top-1 right-1 size-2 rounded-full bg-warning ring-2 ring-surface" aria-label={`${count} pending`} />
  ) : (
    <span className="ml-auto rounded-full bg-warning/20 px-1.5 text-[11px] font-semibold text-warning tabular-nums" aria-label={`${count} pending`}>{count}</span>
  );
}

function NavList({ collapsed, onNavigate }: { collapsed?: boolean; onNavigate?: () => void }) {
  const me = useMe();
  const { path } = useLocation();
  return (
    <nav aria-label="Main" className="space-y-5">
      {visibleNav(me).map((group) => (
        <div key={group.label}>
          {collapsed ? <div className="mx-auto mb-1.5 h-px w-6 bg-line" aria-hidden /> : (
            <div className="mb-1 px-3 text-[11px] font-semibold tracking-[0.06em] text-fg-subtle uppercase">{group.label}</div>
          )}
          <ul className="space-y-0.5">
            {group.items.map((item) => {
              const active = isActive(item, path);
              return (
                <li key={item.to}>
                  <Link to={item.to} onClick={onNavigate} aria-current={active ? "page" : undefined} title={collapsed ? item.label : item.description}
                    className={cx("relative flex items-center gap-3 rounded-xl text-[14px] font-medium transition",
                      collapsed ? "mx-auto size-10 justify-center" : "h-9 px-3",
                      active ? "bg-accent-fg/12 text-fg" : "text-fg-muted hover:bg-fg/[0.05] hover:text-fg")}>
                    {active && !collapsed && <span className="absolute top-2 bottom-2 left-0 w-[3px] rounded-full bg-accent-fg" aria-hidden />}
                    <Icon name={item.icon} className={cx("size-[18px]", active ? "text-accent-fg" : "")} />
                    {!collapsed && <span className="truncate">{item.label}</span>}
                    <NavBadge item={item} collapsed={collapsed} />
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

// -- breadcrumbs -----------------------------------------------------------------------------------

function crumbs(path: string): string[] {
  const hit = findNav(path);
  if (!hit) return [];
  const out = [hit.group.label, hit.item.label];
  if (path === "/scans/new") out.push("New scan");
  else if (path.startsWith("/scans/")) out.push(decodeURIComponent(path.slice(7)));
  else if (path === "/specifications/import" || path === "/import") out.push("Import");
  return path === "/" ? ["Overview"] : out;
}

function Breadcrumbs() {
  const { path } = useLocation();
  const parts = crumbs(path);
  const hit = findNav(path);
  return (
    <nav aria-label="Breadcrumb" className="min-w-0">
      <ol className="flex min-w-0 items-center gap-1.5 text-[13px]">
        {parts.map((p, i) => {
          const last = i === parts.length - 1;
          const href = i === 1 && hit && !last ? hit.item.to : null;
          return (
            <li key={i} className={cx("flex min-w-0 items-center gap-1.5", i < parts.length - 2 && "hidden sm:flex")}>
              {i > 0 && <Icon name="chevronRight" className="size-3.5 text-fg-subtle" />}
              {href ? <Link to={href} className="truncate text-fg-muted hover:text-fg">{p}</Link>
                : <span className={cx("truncate", last ? "font-medium text-fg" : "text-fg-subtle")} aria-current={last ? "page" : undefined}>{p}</span>}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

// -- phone navigation ------------------------------------------------------------------------------

function NavSheet({ open, onClose, onSignOut }: { open: boolean; onClose: () => void; onSignOut: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  const me = useMe();
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    else if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog ref={ref} onCancel={(e) => { e.preventDefault(); onClose(); }} onClick={(e) => { if (e.target === ref.current) onClose(); }}
      aria-label="Navigation"
      className="fixed inset-y-0 right-auto left-0 m-0 h-dvh max-h-none w-[min(320px,88vw)] overflow-hidden rounded-r-3xl border-r border-line bg-elevated p-0 text-fg shadow-pop open:animate-sheet-left">
      {open && (
        <div className="flex h-full flex-col">
          <div className="flex items-center gap-3 px-4 pt-[max(1rem,env(safe-area-inset-top))] pb-3">
            <Logo className="size-8" />
            <div className="min-w-0 flex-1"><div className="text-[15px] font-semibold">AISec</div><div className="text-xs text-fg-subtle">API security testing</div></div>
            <IconButton icon="close" label="Close navigation" onClick={onClose} />
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto px-3 py-2"><NavList onNavigate={onClose} /></div>
          <div className="space-y-3 border-t border-line px-4 pt-3 pb-[max(1rem,env(safe-area-inset-bottom))]">
            <ThemeSwitcher className="w-full justify-between" />
            <div className="flex items-center gap-3">
              <Avatar name={me.username} />
              <div className="min-w-0 flex-1 text-sm"><div className="truncate font-medium">{me.username}</div><div className="text-xs text-fg-subtle">{ROLE_LABEL[me.role] ?? me.role}</div></div>
              <button type="button" onClick={() => { onClose(); onSignOut(); }} className="rounded-full px-3 py-1.5 text-sm font-medium text-danger hover:bg-danger/[0.08]">Sign out</button>
            </div>
          </div>
        </div>
      )}
    </dialog>
  );
}

function TabBar({ onMore }: { onMore: () => void }) {
  const { path } = useLocation();
  const items = MOBILE_TABS.map((to) => NAV.flatMap((g) => g.items).find((i) => i.to === to)!);
  const tab = (active: boolean) => cx("relative flex flex-1 flex-col items-center gap-0.5 pt-2 pb-1 text-[10.5px] font-medium transition", active ? "text-accent-fg" : "text-fg-subtle");
  const short: Record<string, string> = { "/": "Home", "/scans": "Scans", "/approvals": "Approvals", "/findings": "Findings" };
  return (
    <nav aria-label="Quick navigation" className="glass fixed inset-x-0 bottom-0 z-30 flex border-t border-line pb-[env(safe-area-inset-bottom)] lg:hidden">
      {items.map((item) => {
        const active = isActive(item, path);
        return (
          <Link key={item.to} to={item.to} aria-current={active ? "page" : undefined} className={tab(active)}>
            <span className="relative"><Icon name={item.icon} className="size-6" /><NavBadge item={item} collapsed /></span>
            {short[item.to] ?? item.label}
          </Link>
        );
      })}
      <button type="button" onClick={onMore} className={tab(false)}>
        <Icon name="menu" className="size-6" />More
      </button>
    </nav>
  );
}

// -- the shell ---------------------------------------------------------------------------------------

export function AppLayout({ children, onSignOut }: { children: ReactNode; onSignOut: () => void }) {
  const [sidebar, setSidebar] = useStoredState<"expanded" | "collapsed">("aisec.sidebar", "expanded");
  const [sheet, setSheet] = useState(false);
  const collapsed = sidebar === "collapsed";
  const { path } = useLocation();
  useEffect(() => setSheet(false), [path]);

  return (
    <div className="flex min-h-dvh">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-full focus:bg-accent focus:px-4 focus:py-2 focus:text-white">Skip to content</a>
      <aside className={cx("sticky top-0 hidden h-dvh shrink-0 flex-col border-r border-line bg-surface/70 transition-[width] duration-300 lg:flex", collapsed ? "w-[76px]" : "w-[264px]")}>
        <div className={cx("flex h-16 items-center gap-3", collapsed ? "justify-center px-2" : "px-5")}>
          <Link to="/" className="flex min-w-0 items-center gap-3" title="AISec — Dashboard">
            <Logo className="size-9" />
            {!collapsed && (
              <span className="min-w-0">
                <span className="block text-[15px] leading-tight font-semibold tracking-[-0.01em] text-fg">AISec</span>
                <span className="block truncate text-[12px] text-fg-subtle">AI-assisted API security</span>
              </span>
            )}
          </Link>
        </div>
        <div className={cx("min-h-0 flex-1 overflow-y-auto pb-4", collapsed ? "px-2" : "px-3")}><NavList collapsed={collapsed} /></div>
        <div className={cx("border-t border-line p-3", collapsed && "flex justify-center")}>
          <button type="button" onClick={() => setSidebar(collapsed ? "expanded" : "collapsed")} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"} title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className={cx("flex items-center gap-3 rounded-xl text-[13px] font-medium text-fg-subtle transition hover:bg-fg/[0.05] hover:text-fg", collapsed ? "size-10 justify-center" : "h-9 w-full px-3")}>
            <Icon name="sidebar" className="size-[18px]" />{!collapsed && "Collapse"}
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="glass sticky top-0 z-20 flex h-14 items-center gap-2 border-b border-line px-3 pt-[env(safe-area-inset-top)] sm:px-5 lg:h-16 lg:px-8">
          <IconButton icon="menu" label="Open navigation" onClick={() => setSheet(true)} className="lg:hidden" />
          <Link to="/" className="mr-1 lg:hidden" aria-label="Dashboard"><Logo className="size-7" /></Link>
          <div className="min-w-0 flex-1"><Breadcrumbs /></div>
          <SystemPill />
          <ThemeToggle />
          <UserMenu onSignOut={onSignOut} />
        </header>
        <main id="main" className="min-w-0 flex-1" tabIndex={-1}>{children}</main>
      </div>

      <TabBar onMore={() => setSheet(true)} />
      <NavSheet open={sheet} onClose={() => setSheet(false)} onSignOut={onSignOut} />
    </div>
  );
}

/** Consistent section icon + title used inside pages. */
export function SectionTitle({ icon, children, aside }: { icon?: IconName; children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-3">
      <h2 className="flex items-center gap-2 text-[17px] font-semibold tracking-[-0.01em] text-fg">
        {icon && <Icon name={icon} className="size-[18px] text-fg-subtle" />}{children}
      </h2>
      {aside}
    </div>
  );
}
