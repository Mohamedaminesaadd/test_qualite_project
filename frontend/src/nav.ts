// Navigation: every entry is a page backed by an existing API endpoint. Entries a role cannot
// use are hidden (the API enforces the same rules; this only keeps the menu honest).
import type { IconName } from "./components/icons";
import type { Me } from "./types";

export interface NavItem {
  to: string;
  label: string;
  icon: IconName;
  description: string;
  /** extra path prefixes that count as this entry (old URLs, sub-pages) */
  also?: string[];
  visible?: (me: Me) => boolean;
  badge?: "approvals";
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const NAV: NavGroup[] = [
  {
    label: "Overview",
    items: [
      { to: "/", label: "Dashboard", icon: "dashboard", description: "Platform status at a glance" },
      { to: "/system", label: "System Health", icon: "pulse", description: "Liveness and readiness of the API and its dependencies" },
    ],
  },
  {
    label: "Security Testing",
    items: [
      { to: "/targets", label: "Targets", icon: "target", description: "Authorized laboratory targets and their scope" },
      { to: "/specifications", label: "API Specifications", icon: "file", also: ["/import", "/discovery"], description: "Imported OpenAPI documents and their operations" },
      { to: "/scans", label: "Security Scans", icon: "radar", description: "Start scans and follow their progress" },
    ],
  },
  {
    label: "Multi-Agent System",
    items: [
      { to: "/workflow", label: "Agent Workflow", icon: "workflow", description: "The seven agents and the deterministic gates, live" },
      { to: "/agents", label: "Agent Executions", icon: "cpu", description: "Every recorded agent run, with metrics and errors" },
      { to: "/analysis", label: "Test Plan", icon: "checklist", description: "Inventory, risks and test scenarios produced by agents 1–4" },
    ],
  },
  {
    label: "Security Analysis",
    items: [
      { to: "/findings", label: "Vulnerabilities", icon: "bug", description: "Findings tied to executed tests and evidence" },
      { to: "/evidence", label: "Evidence", icon: "evidence", description: "Test inputs, observed responses and signals" },
      { to: "/zap", label: "OWASP ZAP", icon: "bolt", description: "Passive ZAP runs and alerts on lab targets" },
      { to: "/comparison", label: "AI vs ZAP", icon: "compare", description: "Both systems scored against the ground truth" },
      { to: "/reports", label: "Reports", icon: "report", description: "Scan reports: overview, Markdown, PDF and JSON" },
    ],
  },
  {
    label: "Governance",
    items: [
      { to: "/approvals", label: "Approval Center", icon: "shieldCheck", badge: "approvals", description: "Human decisions on test plans" },
      { to: "/audit", label: "Audit Log", icon: "scroll", visible: (me) => me.is_admin, description: "Hash-chained journal of every action (administrators)" },
    ],
  },
];

export function isActive(item: NavItem, path: string): boolean {
  if (item.to === "/") return path === "/";
  return [item.to, ...(item.also ?? [])].some((p) => path === p || path.startsWith(p + "/"));
}

export function findNav(path: string): { group: NavGroup; item: NavItem } | null {
  for (const group of NAV) for (const item of group.items) if (isActive(item, path)) return { group, item };
  return null;
}

export const visibleNav = (me: Me): NavGroup[] =>
  NAV.map((g) => ({ ...g, items: g.items.filter((i) => !i.visible || i.visible(me)) })).filter((g) => g.items.length);

/** The iOS-style tab bar on phones: the four most used places plus "More". */
export const MOBILE_TABS = ["/", "/scans", "/approvals", "/findings"];
