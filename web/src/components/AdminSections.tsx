import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { Icon, type IconName } from './icons';
import './admin-sections.css';

export interface AdminSection {
  id: string;
  label: string;
  icon: IconName;
  attention?: boolean;
}

export function AdminSections({ label, path, sections, active, children }: {
  label: string;
  path: string;
  sections: readonly AdminSection[];
  active: string;
  children: ReactNode;
}) {
  return (
    <div className="admin-workspace">
      <nav aria-label={label} className="admin-sections">
        <ul>
          {sections.map((section, index) => (
            <li key={section.id}>
              <Link to={index === 0 ? path : `${path}?section=${section.id}`} aria-current={active === section.id ? 'page' : undefined}>
                <Icon name={section.icon} size={16} />
                <span>{section.label}</span>
                {section.attention ? <span className="admin-section-attention" title="Requer atenção">
                  <Icon name="warning" size={14} /><span className="sr-only"> · requer atenção</span>
                </span> : null}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
      <div className="admin-section-content">{children}</div>
    </div>
  );
}
