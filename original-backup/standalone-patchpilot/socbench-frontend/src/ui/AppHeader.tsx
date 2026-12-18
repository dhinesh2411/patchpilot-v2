import { useEffect, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  Bell,
  ChevronRight,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  X,
} from "lucide-react";
import { Mark } from "../Login";
import { date, fetchRisks, human } from "../api";
import { crumbsFor, visibleGroups } from "./nav";
import { lastDays } from "./logic";
import { CommandPalette } from "./CommandPalette";

/** Closes a popover on outside click or Escape, returning focus to its trigger. */
function usePopover() {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const down = (e: PointerEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        root.current
          ?.querySelector<HTMLButtonElement>("[aria-haspopup]")
          ?.focus();
      }
    };
    document.addEventListener("pointerdown", down);
    document.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("pointerdown", down);
      document.removeEventListener("keydown", key);
    };
  }, [open]);
  return { open, setOpen, root };
}

const isMac =
  typeof navigator !== "undefined" &&
  /Mac|iPhone|iPad/.test(navigator.platform);

/** Page name shown after the module group in the top bar. */
function pageTitle(current: string, caseId: string): string {
  if (caseId) return "Investigation";
  if (current === "/account" || current === "/audit") return "Account settings";
  return crumbsFor(current).at(-1)?.label ?? "Workspace";
}

const COLLAPSE_KEY = "soc-sidebar-collapsed";

/** Sidebar state: collapsed to icons on desktop (remembered), open as a drawer on small screens. */
export function useShellNav() {
  const [collapsed, setCollapsedState] = useState(() => {
    try {
      return localStorage.getItem(COLLAPSE_KEY) === "1";
    } catch {
      return false;
    }
  });
  const [open, setOpen] = useState(false);
  const setCollapsed = (v: boolean) => {
    setCollapsedState(v);
    try {
      localStorage.setItem(COLLAPSE_KEY, v ? "1" : "0");
    } catch {
      /* storage unavailable */
    }
  };
  useEffect(() => {
    if (!open) return;
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        document.querySelector<HTMLButtonElement>(".navtrigger")?.focus();
      }
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, [open]);
  return { collapsed, setCollapsed, open, setOpen };
}
export type ShellNav = ReturnType<typeof useShellNav>;

/** Left navigation: brand, module groups and the collapse control. */
export function Sidebar({
  current,
  role,
  tenant,
  nav,
  onPrefetch,
}: {
  current: string;
  role: string;
  tenant: string;
  nav: ShellNav;
  onPrefetch?: (href: string) => void;
}) {
  const { collapsed, setCollapsed, open, setOpen } = nav;
  return (
    <>
      {open && (
        <button
          type="button"
          className="sb-scrim"
          aria-label="Close navigation"
          tabIndex={-1}
          onClick={() => setOpen(false)}
        />
      )}
      <aside
        className="sidebar"
        data-open={open || undefined}
        aria-label="Workspace"
      >
        <a href="#/dashboard" className="brand sb-brand" title="Defentra">
          <Mark />
          <div className="sb-text">
            <b>Defentra</b>
          </div>
        </a>
        <nav
          id="workspace-nav"
          className="worknav"
          aria-label="Primary"
          onClick={(e) => {
            if ((e.target as Element).closest("a")) setOpen(false);
          }}
        >
          {visibleGroups(role).map((group) => (
            <div
              key={group.id}
              className="nav-group"
              role="group"
              aria-labelledby={"nav-" + group.id}
            >
              <p className="nav-group-label" id={"nav-" + group.id}>
                <span className="sb-text">{group.label}</span>
              </p>
              {group.items.map(({ href, label, icon: Icon }) => (
                <a
                  key={href}
                  href={"#" + href}
                  title={collapsed ? label : undefined}
                  aria-current={current === href ? "page" : undefined}
                  onPointerEnter={() => onPrefetch?.(href)}
                  onFocus={() => onPrefetch?.(href)}
                >
                  <Icon size={17} aria-hidden="true" />
                  <span className="sb-text">{label}</span>
                </a>
              ))}
            </div>
          ))}
        </nav>
        <div className="sb-foot">
          <p className="sb-tenant" title={"Tenant " + tenant}>
            <span className="sb-live" aria-hidden="true" />
            <span className="sb-text">
              <small>Tenant</small>
              <b className="mono">{tenant}</b>
            </span>
          </p>
          <button
            type="button"
            className="sb-collapse"
            aria-pressed={collapsed}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={() => setCollapsed(!collapsed)}
          >
            {collapsed ? (
              <PanelLeftOpen size={16} aria-hidden="true" />
            ) : (
              <PanelLeftClose size={16} aria-hidden="true" />
            )}
          </button>
        </div>
      </aside>
    </>
  );
}

/** Slim top bar: breadcrumb, search, notifications and the signed-in user. */
export function AppHeader({
  current,
  caseId,
  email,
  role,
  nav,
  onLogout,
}: {
  current: string;
  caseId: string;
  email: string;
  role: string;
  nav: ShellNav;
  onLogout: () => void;
}) {
  const [palette, setPalette] = useState(false);
  const account = current === "/account" || current === "/audit";
  const group = caseId
    ? "Security Operations"
    : account
      ? "Account"
      : crumbsFor(current)[0]?.label;

  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((v) => !v);
      }
    };
    document.addEventListener("keydown", key);
    return () => document.removeEventListener("keydown", key);
  }, []);

  return (
    <header className="topbar">
      <div className="topbar-main">
        <div className="topbar-left">
          <button
            className="navtrigger"
            aria-controls="workspace-nav"
            aria-expanded={nav.open}
            aria-label={nav.open ? "Close navigation" : "Open navigation"}
            onClick={() => nav.setOpen(!nav.open)}
          >
            {nav.open ? <X size={16} /> : <Menu size={16} />}
          </button>
          <a
            href="#/dashboard"
            className="topbar-mark"
            aria-label="Defentra home"
          >
            <Mark />
          </a>
          <div className="context-crumb" aria-label="Current page">
            {group && (
              <>
                <span>{group}</span>
                <ChevronRight size={13} aria-hidden="true" />
              </>
            )}
            <b>{pageTitle(current, caseId)}</b>
          </div>
          <span className="brand-badges" aria-hidden="true">
            <span className="falcon-badge">Next-Gen SIEM</span>
          </span>
        </div>
        <div className="topbar-actions">
          <button
            type="button"
            className="hd-search"
            aria-label="Search or jump to a page"
            aria-keyshortcuts="Control+K Meta+K"
            onClick={() => setPalette(true)}
          >
            <Search size={15} aria-hidden="true" />
            <span className="hd-search-text">Search or jump to…</span>
            <kbd aria-hidden="true">{isMac ? "⌘" : "Ctrl"} K</kbd>
          </button>
          <div id="assistant-slot" className="hd-assistant-slot" />
          <Notifications email={email} />
          <button className="signout-btn" title="Sign out" onClick={onLogout}>
            <LogOut size={15} />
            <span>Sign out</span>
          </button>
          <a
            href="#/account"
            className="identity"
            title={email}
            aria-current={account ? "page" : undefined}
          >
            <span className="avatar" aria-hidden="true">
              {email.slice(0, 1).toUpperCase()}
            </span>
            <div className="identity-meta">
              <b>{email}</b>
              <small>{human(role)}</small>
            </div>
          </a>
        </div>
      </div>
      <CommandPalette
        open={palette}
        role={role}
        onClose={() => setPalette(false)}
      />
    </header>
  );
}

const seenKey = (email: string) => "soc-notify-seen:" + email;
function readSeen(email: string): number {
  try {
    return Number(localStorage.getItem(seenKey(email))) || 0;
  } catch {
    return 0;
  }
}

/** High-risk findings from the last 7 days; the badge counts ones newer than the last time the panel was opened. */
function Notifications({ email }: { email: string }) {
  const pop = usePopover();
  const [seen, setSeen] = useState(() => readSeen(email));
  const range = lastDays(7);
  const result = useQuery({
    queryKey: ["notifications", range.from, range.to],
    queryFn: () =>
      fetchRisks({
        indicator: "high",
        from: range.from,
        to: range.to,
        limit: 6,
        offset: 0,
      }),
    refetchInterval: 60_000,
  });
  const items = [...(result.data?.items ?? [])].sort(
    (a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt),
  );
  const unread = items.filter((i) => Date.parse(i.createdAt) > seen).length;
  function toggle() {
    const next = !pop.open;
    pop.setOpen(next);
    if (next && items.length) {
      const newest = Math.max(
        ...items.map((i) => Date.parse(i.createdAt) || 0),
      );
      setSeen(newest);
      try {
        localStorage.setItem(seenKey(email), String(newest));
      } catch {
        /* storage unavailable */
      }
    }
  }
  return (
    <div className="hd-pop" ref={pop.root}>
      <button
        type="button"
        className="hd-bell"
        aria-haspopup="dialog"
        aria-expanded={pop.open}
        aria-label={
          unread
            ? `Notifications, ${unread} new high-risk findings`
            : "Notifications"
        }
        title="Notifications"
        onClick={toggle}
      >
        <Bell size={15} aria-hidden="true" />
        {unread > 0 && (
          <span className="hd-dot">{unread > 9 ? "9+" : unread}</span>
        )}
      </button>
      {pop.open && (
        <div
          className="hd-menu hd-menu-right hd-notify"
          role="dialog"
          aria-label="Notifications"
        >
          <div className="hd-notify-head">
            <b>High-risk findings</b>
            <small>Last 7 days</small>
          </div>
          {result.isError ? (
            <p className="hd-notify-empty">
              Notifications are unavailable right now.
            </p>
          ) : result.isPending ? (
            <p className="hd-notify-empty">Loading…</p>
          ) : items.length === 0 ? (
            <p className="hd-notify-empty">
              No high-risk findings in the last 7 days.
            </p>
          ) : (
            <ul>
              {items.map((item) => (
                <li key={item.id}>
                  <a
                    href={"#/cases/" + encodeURIComponent(item.id)}
                    onClick={() => pop.setOpen(false)}
                  >
                    <span className="hd-notify-title">{item.title}</span>
                    <small>
                      {item.department || "Unassigned"} ·{" "}
                      <time dateTime={item.createdAt}>
                        {date(item.createdAt)}
                      </time>
                    </small>
                  </a>
                </li>
              ))}
            </ul>
          )}
          <a
            className="hd-notify-all"
            href="#/risks?indicator=high"
            onClick={() => pop.setOpen(false)}
          >
            View all high risks
          </a>
        </div>
      )}
    </div>
  );
}
