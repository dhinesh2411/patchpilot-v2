import { type ReactNode } from "react";
import "./console.css";

export interface ConsoleShellProps {
  activeModule?: string;
  activeId?: string;
  title?: string;
  subtitle?: string;
  breadcrumbs?: { label: string; to?: string }[];
  actions?: ReactNode;
  defaultCollapsed?: boolean;
  children: ReactNode;
}

export function ConsoleShell({
  title,
  subtitle,
  breadcrumbs,
  actions,
  children,
}: ConsoleShellProps) {
  return (
    <div className="soc-shell">
      <div className="soc-main">
        {(title || (breadcrumbs && breadcrumbs.length > 0) || actions) && (
          <header className="soc-pagehead">
            <div className="soc-pagehead-copy">
              {breadcrumbs && breadcrumbs.length > 0 && (
                <div className="soc-breadcrumb" aria-label="Breadcrumb">
                  {breadcrumbs.map((crumb, idx) => (
                    <span key={crumb.label + idx}>
                      {idx > 0 && <span aria-hidden="true"> / </span>}
                      {crumb.to ? (
                        <a href={crumb.to}>{crumb.label}</a>
                      ) : (
                        <span>{crumb.label}</span>
                      )}
                    </span>
                  ))}
                </div>
              )}
              {title && <h1>{title}</h1>}
              {subtitle && <p className="soc-pagehead-sub">{subtitle}</p>}
            </div>
            {actions && <div className="soc-pagehead-actions">{actions}</div>}
          </header>
        )}
        {children}
      </div>
    </div>
  );
}
