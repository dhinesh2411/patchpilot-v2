import type { ReactNode } from "react";

/** Card with a section title, a big number and optional supporting content. */
export function StatCard({
  title,
  value,
  unit,
  sub,
  actions,
  children,
  className = "",
}: {
  title: string;
  value?: ReactNode;
  unit?: string;
  sub?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
}) {
  return (
    <section className={"ui-card stat-card " + className} aria-label={title}>
      <header className="ui-card-head">
        <h2>{title}</h2>
        {actions && <div className="ui-card-actions">{actions}</div>}
      </header>
      {value !== undefined && (
        <p className="stat-value">
          <b data-count="">{value}</b>
          {unit && <span>{unit}</span>}
        </p>
      )}
      {sub && <p className="stat-sub">{sub}</p>}
      {children}
    </section>
  );
}
