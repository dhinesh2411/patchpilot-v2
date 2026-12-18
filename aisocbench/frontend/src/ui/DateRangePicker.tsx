import { useId, useState } from "react";
import { rangeError } from "./logic";

/** From / To date inputs. Applies only valid ranges; shows why otherwise. */
export function DateRangePicker({
  from,
  to,
  onChange,
  label = "Date range",
  compact = false,
}: {
  from: string;
  to: string;
  onChange: (from: string, to: string) => void;
  label?: string;
  compact?: boolean;
}) {
  const id = useId();
  const [draft, setDraft] = useState({ from, to });
  const [prev, setPrev] = useState({ from, to });
  if (prev.from !== from || prev.to !== to) {
    setPrev({ from, to });
    setDraft({ from, to });
  }
  const error = rangeError(draft.from, draft.to);
  const update = (next: { from: string; to: string }) => {
    setDraft(next);
    if (!rangeError(next.from, next.to)) onChange(next.from, next.to);
  };
  return (
    <fieldset className="daterange" data-compact={compact || undefined}>
      <legend className="sr-only">{label}</legend>
      <label htmlFor={id + "f"}>From</label>
      <input
        id={id + "f"}
        type="date"
        value={draft.from}
        max={draft.to || undefined}
        onChange={(e) => update({ ...draft, from: e.target.value })}
        aria-invalid={Boolean(error) || undefined}
        aria-describedby={error ? id + "e" : undefined}
      />
      <label htmlFor={id + "t"}>To</label>
      <input
        id={id + "t"}
        type="date"
        value={draft.to}
        min={draft.from || undefined}
        onChange={(e) => update({ ...draft, to: e.target.value })}
        aria-invalid={Boolean(error) || undefined}
        aria-describedby={error ? id + "e" : undefined}
      />
      {error && (
        <span id={id + "e"} className="field-error" role="alert">
          {error}
        </span>
      )}
    </fieldset>
  );
}
