/* Navigation model for the app shell: groups, role visibility and page titles. */
import {
  Activity,
  Bot,
  FileText,
  FolderSearch,
  Gauge,
  GitBranch,
  LayoutDashboard,
  ListChecks,
  Monitor,
  PackageCheck,
  ScanSearch,
  Server,
  Settings,
  ShieldHalf,
  Waypoints,
  Zap,
  type LucideIcon,
} from "lucide-react";

export type NavItem = {
  href: string;
  label: string;
  /** Shorter text for the tab row; the full label stays the accessible name. */
  short?: string;
  icon: LucideIcon;
  /** Extra words the command palette matches on. */
  keywords?: string;
  /** Roles allowed to see the item; omitted means every signed-in role. */
  roles?: readonly string[];
};
export type NavGroup = { id: string; label: string; items: NavItem[] };

/** Roles the backend lets change tenant configuration (KPIs, risk policy, settings). */
export const ADMIN_ROLES = [
  "super_admin",
  "tenant_admin",
  "soc_manager",
] as const;
/** Everyone except read-only viewers: configuration pages are hidden from viewers. */
const CONFIG_ROLES = [
  ...ADMIN_ROLES,
  "soc_analyst",
  "threat_hunter",
  "intelligence_analyst",
  "security_engineer",
] as const;
const INTEL_ROLES = [
  ...ADMIN_ROLES,
  "soc_analyst",
  "intelligence_analyst",
] as const;

export const NAV_GROUPS: NavGroup[] = [
  {
    id: "command",
    label: "Command & Posture",
    items: [
      {
        href: "/dashboard",
        label: "Dashboard",
        icon: LayoutDashboard,
        keywords: "executive home rating overview command center",
      },
      {
        href: "/ciso",
        label: "CISO Intelligence",
        short: "CISO",
        icon: ShieldHalf,
        keywords: "board posture risk policy report",
      },
      {
        href: "/risks",
        label: "Risks",
        icon: ListChecks,
        keywords: "findings indicators",
      },
      {
        href: "/kpis",
        label: "KPIs",
        icon: Gauge,
        keywords: "metrics mttr thresholds",
      },
    ],
  },
  {
    id: "secops",
    label: "Security Operations",
    items: [
      {
        href: "/soc-overview",
        label: "SOC Overview",
        short: "SOC",
        icon: Activity,
        keywords: "alert intake operations autonomy automation",
      },
      {
        href: "/workflow",
        label: "Alert Workflow",
        short: "Workflow",
        icon: GitBranch,
        keywords:
          "lifecycle pipeline ingest detection triage remediation studio",
      },
      {
        href: "/cases",
        label: "Investigations",
        icon: FolderSearch,
        keywords: "cases queue alerts escalated",
      },
      {
        href: "/attack-path",
        label: "Attack Paths",
        icon: Waypoints,
        keywords: "graph lateral movement",
      },
      {
        href: "/intel",
        label: "Threat Intel",
        short: "Intel",
        icon: ScanSearch,
        keywords: "intel ioc research intelligence",
      },
      {
        href: "/detection",
        label: "Detection Engineering",
        short: "Detection",
        icon: Zap,
        keywords: "rules cql candidates opportunities risk application",
      },
      {
        href: "/patch-management",
        label: "Patch Management",
        short: "Patches",
        icon: PackageCheck,
        keywords:
          "patch management vulnerability remediation patchpilot cve kev epss trivy zero-hitl autopilot agents approvals",
      },
    ],
  },
  {
    id: "endpoints",
    label: "Endpoints & Operations",
    items: [
      {
        href: "/endpoints",
        label: "Endpoints",
        icon: Monitor,
        keywords: "assets hosts crowdstrike falcon beh chaos game upg gitlab",
      },
      {
        href: "/reports",
        label: "Reports",
        icon: FileText,
        keywords: "pdf export",
      },
      {
        href: "/operations",
        label: "Operations",
        icon: Server,
        keywords: "health workers ingest monitor",
      },
      {
        href: "/agents",
        label: "Agents & Policies",
        short: "Agents",
        icon: Bot,
        keywords:
          "agents registry workers model triage deep advanced correlation policy inventory",
      },
      {
        href: "/settings",
        label: "Settings",
        short: "Settings",
        icon: Settings,
        keywords: "departments sources notifications integrations",
        roles: CONFIG_ROLES,
      },
    ],
  },
];

export type CreateAction = NavItem & {
  short: string;
  context: readonly string[];
};
export const CREATE_ACTIONS: CreateAction[] = [
  {
    href: "/workflow",
    label: "Simulate alert workflow",
    short: "Simulate alert",
    icon: GitBranch,
    roles: CONFIG_ROLES,
    context: ["/workflow"],
  },
  {
    href: "/intel",
    label: "New intel research",
    short: "New research",
    icon: ScanSearch,
    roles: INTEL_ROLES,
    context: ["/intel"],
  },
  {
    href: "/kpis?create=1",
    label: "New KPI",
    short: "New KPI",
    icon: Gauge,
    roles: ADMIN_ROLES,
    context: ["/kpis"],
  },
];

export const allowed = (item: { roles?: readonly string[] }, role: string) =>
  !item.roles || item.roles.includes(role);

/** Groups with only the items this role may see; empty groups are dropped. */
export function visibleGroups(
  role: string,
  groups: NavGroup[] = NAV_GROUPS,
): NavGroup[] {
  return groups
    .map((g) => ({ ...g, items: g.items.filter((i) => allowed(i, role)) }))
    .filter((g) => g.items.length > 0);
}

/** The Create action that matches the current page, if any. */
export function contextualCreate(
  path: string,
  role: string,
): CreateAction | null {
  return (
    CREATE_ACTIONS.find((a) => a.context.includes(path) && allowed(a, role)) ??
    null
  );
}

export type Crumb = { label: string; href?: string };
/** Breadcrumbs for the current page: group, then page, then the record (if any). */
export function crumbsFor(current: string, caseId = ""): Crumb[] {
  if (current === "/account" || current === "/audit")
    return [
      { label: "Account" },
      { label: current === "/audit" ? "Audit log" : "Account & access" },
    ];
  for (const group of NAV_GROUPS) {
    const item = group.items.find((i) => i.href === current);
    if (!item) continue;
    const crumbs: Crumb[] = [
      { label: group.label },
      { label: item.label, href: "#" + item.href },
    ];
    if (caseId) crumbs.push({ label: caseId });
    return crumbs;
  }
  return [];
}

/** Case-insensitive match on label, group and keywords; every word must hit. */
export function matchItem(item: NavItem, group: string, q: string): boolean {
  const hay = `${item.label} ${group} ${item.keywords ?? ""}`.toLowerCase();
  return q
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((w) => hay.includes(w));
}
