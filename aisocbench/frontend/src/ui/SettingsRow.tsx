import type { ReactNode } from "react";
import { ChevronRight, type LucideIcon } from "lucide-react";

/** Settings list row: icon, title, helper text and a chevron link. */
export function SettingsRow({
  icon: Icon,
  title,
  helper,
  href,
  meta,
}: {
  icon: LucideIcon;
  title: string;
  helper: ReactNode;
  href: string;
  meta?: ReactNode;
}) {
  return (
    <li>
      <a className="settings-row" href={href}>
        <span className="settings-icon" aria-hidden="true">
          <Icon size={18} />
        </span>
        <span className="settings-text">
          <b>{title}</b>
          <small>{helper}</small>
        </span>
        {meta && <span className="settings-meta">{meta}</span>}
        <ChevronRight size={18} className="settings-chevron" aria-hidden="true" />
      </a>
    </li>
  );
}
