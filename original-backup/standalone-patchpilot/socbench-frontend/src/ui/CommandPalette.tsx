import { useEffect, useMemo, useRef, useState } from "react";
import {
  CornerDownLeft,
  FolderSearch,
  ListChecks,
  Search,
  type LucideIcon,
} from "lucide-react";
import { allowed, CREATE_ACTIONS, matchItem, visibleGroups } from "./nav";

type Entry = {
  id: string;
  label: string;
  hint: string;
  href: string;
  icon: LucideIcon;
};

/** Entries for a query: matching pages and actions, plus record searches when there is text. */
export function paletteEntries(q: string, role: string): Entry[] {
  const query = q.trim();
  const pages: Entry[] = visibleGroups(role).flatMap((g) =>
    g.items
      .filter((i) => !query || matchItem(i, g.label, query))
      .map((i) => ({
        id: "page:" + i.href,
        label: i.label,
        hint: g.label,
        href: i.href,
        icon: i.icon,
      })),
  );
  const actions: Entry[] = CREATE_ACTIONS.filter(
    (a) => allowed(a, role) && (!query || matchItem(a, "create", query)),
  ).map((a) => ({
    id: "create:" + a.href,
    label: a.label,
    hint: "Create",
    href: a.href,
    icon: a.icon,
  }));
  const searches: Entry[] = query
    ? [
        {
          id: "q:cases",
          label: `Search investigations for “${query}”`,
          hint: "Investigations",
          href: "/cases?q=" + encodeURIComponent(query),
          icon: FolderSearch,
        },
        {
          id: "q:risks",
          label: `Search risks for “${query}”`,
          hint: "Risks",
          href: "/risks?q=" + encodeURIComponent(query),
          icon: ListChecks,
        },
      ]
    : [];
  return [...pages, ...actions, ...searches];
}

/** Ctrl/⌘+K palette: jump to any page, start a create action or search records. */
export function CommandPalette({
  open,
  role,
  onClose,
}: {
  open: boolean;
  role: string;
  onClose: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [q, setQ] = useState("");
  const [active, setActive] = useState(0);
  const entries = useMemo(() => paletteEntries(q, role), [q, role]);
  const index = Math.min(active, Math.max(0, entries.length - 1));

  useEffect(() => {
    const el = dialog.current;
    if (!el) return;
    if (open && !el.open) {
      setQ("");
      setActive(0);
      el.showModal();
    } else if (!open && el.open) el.close();
  }, [open]);

  useEffect(() => {
    dialog.current
      ?.querySelector(`[data-index="${index}"]`)
      ?.scrollIntoView({ block: "nearest" });
  }, [index]);

  function go(entry: Entry | undefined) {
    if (!entry) return;
    onClose();
    location.hash = entry.href;
  }

  return (
    <dialog
      ref={dialog}
      className="cmdk"
      aria-label="Search and jump to"
      onClose={onClose}
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="cmdk-box">
        <div className="cmdk-input">
          <Search size={17} aria-hidden="true" />
          <input
            autoFocus
            role="combobox"
            aria-expanded="true"
            aria-controls="cmdk-list"
            aria-activedescendant={entries[index] ? "cmdk-" + index : undefined}
            aria-autocomplete="list"
            placeholder="Search pages, actions, cases and risks…"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
              setActive(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActive((index + 1) % Math.max(1, entries.length));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActive(
                  (index - 1 + entries.length) % Math.max(1, entries.length),
                );
              } else if (e.key === "Enter") {
                e.preventDefault();
                go(entries[index]);
              }
            }}
          />
          <kbd>Esc</kbd>
        </div>
        <ul
          id="cmdk-list"
          role="listbox"
          aria-label="Results"
          className="cmdk-list"
        >
          {entries.map((entry, i) => {
            const Icon = entry.icon;
            return (
              <li
                key={entry.id}
                id={"cmdk-" + i}
                data-index={i}
                role="option"
                aria-selected={i === index}
                onPointerMove={() => i !== index && setActive(i)}
                onClick={() => go(entry)}
              >
                <Icon size={16} aria-hidden="true" />
                <span className="cmdk-label">{entry.label}</span>
                <span className="cmdk-hint">{entry.hint}</span>
                {i === index && (
                  <CornerDownLeft
                    size={14}
                    aria-hidden="true"
                    className="cmdk-enter"
                  />
                )}
              </li>
            );
          })}
        </ul>
        {entries.length === 0 && (
          <p className="cmdk-empty">No pages or actions match “{q.trim()}”.</p>
        )}
        <p className="cmdk-foot">
          <span>
            <kbd>↑</kbd> <kbd>↓</kbd> to move
          </span>
          <span>
            <kbd>Enter</kbd> to open
          </span>
        </p>
      </div>
    </dialog>
  );
}
