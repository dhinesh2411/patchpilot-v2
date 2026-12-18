import type { ReactNode } from "react";

export type ChipOption = { key: string; label: ReactNode; count?: number };

/** Single-select chip group with an "All" chip; arrow keys move between chips. */
export function FilterChipGroup({
  label,
  options,
  value,
  onChange,
  allLabel = "All",
}: {
  label: string;
  options: ChipOption[];
  value: string;
  onChange: (key: string) => void;
  allLabel?: string;
}) {
  const all: ChipOption[] = [{ key: "", label: allLabel }, ...options];
  return (
    <div className="chipgroup" role="group" aria-label={label}>
      <span className="chipgroup-label">{label}</span>
      <div
        className="chipgroup-chips"
        onKeyDown={(e) => {
          if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
          const chips = [...e.currentTarget.querySelectorAll<HTMLButtonElement>("button")];
          const i = chips.indexOf(document.activeElement as HTMLButtonElement);
          if (i < 0) return;
          e.preventDefault();
          chips[(i + (e.key === "ArrowRight" ? 1 : chips.length - 1)) % chips.length].focus();
        }}
      >
        {all.map((o) => (
          <button
            key={o.key || "all"}
            type="button"
            className="fchip"
            aria-pressed={value === o.key}
            onClick={() => onChange(o.key)}
          >
            {o.label}
            {o.count != null && <span className="fchip-count">{o.count}</span>}
          </button>
        ))}
      </div>
    </div>
  );
}
