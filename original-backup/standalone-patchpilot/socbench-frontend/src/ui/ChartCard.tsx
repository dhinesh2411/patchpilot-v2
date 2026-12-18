import type { ReactNode } from "react";
import { ArrowRight, RefreshCw } from "lucide-react";

/** Card frame for a chart: title, refresh cadence, controls and a drill-down link. */
export function ChartCard({
  title,
  subtitle,
  refresh,
  actions,
  href,
  hrefLabel,
  children,
  className = "",
}: {
  title: string;
  subtitle?: ReactNode;
  refresh?: string;
  actions?: ReactNode;
  href?: string;
  hrefLabel?: string;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={"ui-card chart-card " + className} aria-label={title}>
      <header className="ui-card-head">
        <div>
          <h2>{title}</h2>
          {(subtitle || refresh) && (
            <p className="ui-card-sub">
              {subtitle}
              {refresh && (
                <span className="refresh-note">
                  <RefreshCw size={12} aria-hidden="true" /> {refresh}
                </span>
              )}
            </p>
          )}
        </div>
        <div className="ui-card-actions">
          {actions}
          {href && (
            <a className="icon-link" href={href} aria-label={hrefLabel ?? "Open details for " + title} title={hrefLabel}>
              <ArrowRight size={16} aria-hidden="true" />
            </a>
          )}
        </div>
      </header>
      <div className="chart-card-body">{children}</div>
    </section>
  );
}
