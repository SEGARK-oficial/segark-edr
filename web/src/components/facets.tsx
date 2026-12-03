import { useEffect, useId, useState, type ReactNode } from 'react';
import type { FacetValue } from '../api/console';
import { formatNumber } from '../lib/format';
import { Icon } from './icons';
import './facets.css';

const VISIBLE = 6;

/** Compact count: 218000 → 218 mil, so a facet row stays short (exact number on hover). */
export function compactCount(n: number): string {
  if (n < 10_000) return formatNumber(n);
  if (n < 1_000_000) return `${formatNumber(Math.round(n / 100) / 10)} mil`;
  return `${formatNumber(Math.round(n / 100_000) / 10)} mi`;
}

/**
 * One facet: values with counts and a bar proportional to the largest count. Checking a value
 * filters the list right away. `single`: picking a value replaces the previous one.
 * The checkbox is named by the value only; the count is its description.
 */
export function FacetGroup({
  title,
  values,
  selected,
  onChange,
  labelFor,
  decorate,
  single,
  defaultOpen = true,
  emptyText = 'Nenhum valor neste filtro.',
}: {
  title: string;
  values: FacetValue[];
  selected: string[];
  onChange: (next: string[]) => void;
  labelFor?: (v: FacetValue) => string;
  decorate?: (v: FacetValue) => ReactNode;
  single?: boolean;
  defaultOpen?: boolean;
  emptyText?: string;
}) {
  const id = useId();
  const [open, setOpen] = useState(defaultOpen || selected.length > 0);
  const [all, setAll] = useState(false);
  // The parent usually applies the change through the URL (a router transition): show the new
  // state at once instead of flickering back until the transition commits.
  const [optimistic, setOptimistic] = useState<string[] | null>(null);
  const selectedKey = selected.join('\u0000');
  useEffect(() => setOptimistic(null), [selectedKey]);
  const current = optimistic ?? selected;
  const max = Math.max(1, ...values.map((v) => v.count));
  const shown = all ? values : values.slice(0, VISIBLE);
  const toggle = (value: string, checked: boolean) => {
    const next = single ? (checked ? [value] : []) : checked ? [...current, value] : current.filter((v) => v !== value);
    setOptimistic(next);
    onChange(next);
  };

  return (
    <section className="facet" aria-labelledby={`${id}-title`}>
      <h3 className="facet-title" id={`${id}-title`}>
        <button type="button" className="facet-toggle" aria-expanded={open} aria-controls={`${id}-body`} onClick={() => setOpen(!open)}>
          <span>{title}</span>
          {current.length ? <span className="facet-active">{current.length}</span> : null}
          <Icon name="chevronDown" className={open ? 'chevron open' : 'chevron'} />
        </button>
      </h3>
      <div id={`${id}-body`} hidden={!open}>
        {values.length === 0 ? <p className="facet-empty">{emptyText}</p> : null}
        <ul className="facet-values">
          {shown.map((v, i) => {
            const text = labelFor ? labelFor(v) : v.label ?? v.value;
            const checked = current.includes(v.value);
            const countId = `${id}-c${i}`;
            return (
              <li key={v.value}>
                <label className={`facet-value${checked ? ' checked' : ''}${v.count === 0 && !checked ? ' zero' : ''}`}>
                  <input
                    type="checkbox"
                    checked={checked}
                    aria-label={text}
                    aria-describedby={countId}
                    onChange={(e) => toggle(v.value, e.target.checked)}
                  />
                  {decorate ? decorate(v) : null}
                  <span className="facet-label" title={text}>
                    {text}
                  </span>
                  <span className="facet-count" id={countId} title={formatNumber(v.count)}>
                    {compactCount(v.count)}
                  </span>
                  <span className="facet-bar" aria-hidden="true">
                    <span style={{ width: `${(v.count / max) * 100}%` }} />
                  </span>
                </label>
              </li>
            );
          })}
        </ul>
        {values.length > VISIBLE ? (
          <button type="button" className="btn-link facet-more" onClick={() => setAll(!all)}>
            {all ? 'Mostrar menos' : `Mostrar todos (${values.length})`}
          </button>
        ) : null}
      </div>
    </section>
  );
}

/** Left column with the facets; a disclosure on narrow screens. */
export function FacetPanel({
  label,
  children,
  activeCount,
  onClear,
  onHide,
  hidden,
}: {
  label: string;
  children: ReactNode;
  activeCount: number;
  onClear: () => void;
  /** Wide screens: hide the column to give the list room (the page shows a "Filtros" button). */
  onHide?: () => void;
  hidden?: boolean;
}) {
  const [open, setOpen] = useState(false);
  if (hidden) return null;
  return (
    <aside className={`facet-panel${open ? ' open' : ''}`} aria-label={label}>
      <div className="facet-panel-head">
        <button type="button" className="facet-panel-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
          <Icon name="filter" />
          <span>Filtros</span>
          {activeCount ? <span className="facet-active">{activeCount}</span> : null}
        </button>
        <span className="facet-panel-tools">
          {activeCount ? (
            <button type="button" className="btn-link" onClick={onClear}>
              Limpar filtros
            </button>
          ) : null}
          {onHide ? (
            <button type="button" className="btn-icon btn-small facet-panel-hide" aria-label="Ocultar os filtros" title="Ocultar os filtros" onClick={onHide}>
              <Icon name="collapse" size={14} />
            </button>
          ) : null}
        </span>
      </div>
      <div className="facet-panel-body">{children}</div>
    </aside>
  );
}

/** Removable chips for the filters in force (also the ones without a facet, like text search). */
export function FilterChips({ chips, onClear }: { chips: { key: string; text: string; onRemove: () => void }[]; onClear: () => void }) {
  // Nothing applied, nothing drawn: a permanent "no filter" line only pushed the table down.
  if (chips.length === 0) return null;
  return (
    <ul className="chips" aria-label="Filtros aplicados">
      {chips.map((c) => (
        <li key={c.key} className="chip">
          <span>{c.text}</span>
          <button type="button" className="chip-remove" aria-label={`Remover filtro ${c.text}`} onClick={c.onRemove}>
            <Icon name="close" size={12} />
          </button>
        </li>
      ))}
      {chips.length > 1 ? (
        <li>
          <button type="button" className="btn-link" onClick={onClear}>
            Limpar tudo
          </button>
        </li>
      ) : null}
    </ul>
  );
}
