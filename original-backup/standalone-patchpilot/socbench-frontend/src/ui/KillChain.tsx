import type { CSSProperties } from "react";

export type Tactics = {
  items: { key: string; label: string; cases: number; techniques: string[] }[];
  observed: number;
  unmapped: string[];
  basis: string;
};

/** Cases per ATT&CK tactic in kill-chain order, shaded by volume. */
export function KillChain({ tactics }: { tactics: Tactics }) {
  const max = Math.max(1, ...tactics.items.map((t) => t.cases));
  return (
    <>
      <ol className="ciso-killchain" aria-label="Cases per ATT&CK tactic, in kill-chain order">
        {tactics.items.map((t, i) => (
          <li
            key={t.key}
            className={t.cases ? "is-seen" : ""}
            style={{ "--heat": t.cases / max } as CSSProperties}
            title={t.techniques.length ? t.techniques.join(", ") : "Not observed"}
          >
            <span className="ciso-tactic-step">{String(i + 1).padStart(2, "0")}</span>
            <span className="ciso-tactic-label">{t.label}</span>
            <b className="ciso-tactic-count">
              {t.cases ? (
                <>
                  <span data-count="">{t.cases}</span>
                  <small> {t.cases === 1 ? "case" : "cases"}</small>
                </>
              ) : (
                <small>Not seen</small>
              )}
            </b>
            {t.techniques.length > 0 && (
              <span className="ciso-tactic-techs">
                {t.techniques.slice(0, 3).join(" · ")}
                {t.techniques.length > 3 ? ` +${t.techniques.length - 3}` : ""}
              </span>
            )}
          </li>
        ))}
      </ol>
      <p className="cc-foot">
        {tactics.basis}
        {tactics.unmapped.length > 0 && ` Not mapped to a tactic: ${tactics.unmapped.join(", ")}.`}
      </p>
    </>
  );
}
