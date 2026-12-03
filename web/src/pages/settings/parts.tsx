import { ContextLink } from '../../components/ContextLink';
import type { ReactNode } from 'react';
import { Icon } from '../../components/icons';
import { Badge } from '../../components/ui';
import { ScopeBadge } from '../../components/ScopeBadge';
import './settings.css';

export { ScopeBadge };

/** The value in use against the recommended one. */
export function PostureBadge({ weaker, fixed }: { weaker: boolean; fixed?: boolean }) {
  if (weaker) {
    return (
      <Badge tone="warning" title="Menos protegido do que o valor recomendado">
        Abaixo do recomendado
      </Badge>
    );
  }
  return (
    <Badge tone="success" title={fixed ? 'Definido pela instalação, com o valor recomendado' : 'Valor recomendado em uso'}>
      Recomendado
    </Badge>
  );
}

/** One setting with its current value and any contextual link or warning. */
export function SettingLine({
  title,
  value,
  badges,
  to,
  toLabel,
}: {
  title: ReactNode;
  value?: ReactNode;
  badges?: ReactNode;
  to?: string;
  toLabel?: string;
}) {
  return (
    <li className="setting-line">
      <div className="setting-line-text">
        <span className="setting-line-title">{title}</span>
      </div>
      <div className="setting-line-value">
        {value !== undefined ? <span className="setting-value">{value}</span> : null}
        {badges}
        {to ? (
          <ContextLink to={to} className="btn btn-small btn-ghost">
            {toLabel ?? 'Abrir'} <Icon name="chevronRight" size={14} />
          </ContextLink>
        ) : null}
      </div>
    </li>
  );
}

export function SettingsCategory({ id, title, summary, children, actions }: {
  id: string;
  title: string;
  summary: string;
  children: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <section className="settings-category" aria-labelledby={`cat-${id}`}>
      <header className="settings-category-head">
        <div className="settings-category-titles">
          <h2 id={`cat-${id}`}>{title}</h2>
          <p>{summary}</p>
        </div>
        {actions}
      </header>
      <ul className="setting-lines">{children}</ul>
    </section>
  );
}
