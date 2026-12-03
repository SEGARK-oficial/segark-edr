import { useCallback, useEffect, useId, useMemo, useRef, useState, type CSSProperties, type MouseEvent, type ReactNode } from 'react';
import { Icon } from './icons';
import { ErrorBox, Loading, EmptyState } from './ui';
import './dataTable.css';
import { CardTable } from './CardTable';

/**
 * The console's data table (docs/features/design-system.md): sticky header inside its own scroll
 * region, numbers aligned right, client-side sort, columns the viewer can hide (remembered per
 * table in localStorage) and simple windowing above `virtualizeAbove` rows (no library).
 * Kept out of ui.tsx so pages that do not use it keep it out of the initial bundle.
 */

export interface Column<T> {
  key: string;
  header: ReactNode;
  /** Name in the column picker (defaults to the header when it is a string). */
  label?: string;
  cell: (row: T) => ReactNode;
  align?: 'left' | 'right' | 'center';
  width?: string;
  /** The viewer may hide it (the first column never is). Default: true. */
  hideable?: boolean;
  defaultHidden?: boolean;
  /** Client-side sort of the rows on screen. */
  sort?: (a: T, b: T) => number;
  className?: string;
  /** Stays in view while the table scrolls sideways; the value is the column's `left` offset (e.g. "0", "2.75rem"). */
  sticky?: string;
}

const PREFIX = 'openedr.columns.';

function readHidden(storageKey: string | undefined, fallback: string[]): Set<string> {
  if (!storageKey) return new Set(fallback);
  try {
    const raw = window.localStorage.getItem(PREFIX + storageKey);
    const parsed: unknown = raw ? JSON.parse(raw) : null;
    if (Array.isArray(parsed) && parsed.every((k) => typeof k === 'string')) return new Set(parsed as string[]);
  } catch {
    // storage blocked or malformed: defaults
  }
  return new Set(fallback);
}

/** Which columns are hidden; a per-viewer preference (never data). */
export function useColumnVisibility(
  storageKey: string | undefined,
  columns: { key: string; hideable?: boolean; defaultHidden?: boolean }[],
) {
  const defaults = useMemo(() => columns.filter((c) => c.defaultHidden).map((c) => c.key), [columns]);
  const [hidden, setHidden] = useState<Set<string>>(() => readHidden(storageKey, defaults));
  const toggle = useCallback(
    (key: string) =>
      setHidden((current) => {
        const next = new Set(current);
        if (next.has(key)) next.delete(key);
        else next.add(key);
        if (storageKey) {
          try {
            window.localStorage.setItem(PREFIX + storageKey, JSON.stringify([...next]));
          } catch {
            // the choice lasts for this page only
          }
        }
        return next;
      }),
    [storageKey],
  );
  return { hidden, toggle };
}

/** "Colunas" menu: a checkbox per hideable column. Esc or a click outside closes it. */
export function ColumnPicker({
  columns,
  hidden,
  onToggle,
}: {
  columns: { key: string; label: string; hideable?: boolean }[];
  hidden: Set<string>;
  onToggle: (key: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const wrap = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: globalThis.MouseEvent) => {
      if (wrap.current && !wrap.current.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    return () => document.removeEventListener('mousedown', onDown);
  }, [open]);

  const hideable = columns.filter((c) => c.hideable !== false);
  if (hideable.length === 0) return null;
  const shown = columns.length - hidden.size;
  return (
    <div
      className="menu"
      ref={wrap}
      onKeyDown={(e) => {
        if (e.key !== 'Escape' || !open) return;
        // The menu's own Esc: a panel or dialog behind it must not close too.
        e.preventDefault();
        e.stopPropagation();
        setOpen(false);
        button.current?.focus();
      }}
    >
      <button
        ref={button}
        type="button"
        className="btn btn-small"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen((o) => !o)}
      >
        <Icon name="columns" /> Colunas
      </button>
      <div id={id} className="menu-panel" hidden={!open}>
        {/* Only while open: the closed menu must not add labels ("Estado"…) to the page. */}
        {open ? (
          <fieldset>
            <legend>Colunas visíveis</legend>
            {hideable.map((c) => {
              const visible = !hidden.has(c.key);
              return (
                <label key={c.key} className="menu-check">
                  <input
                    type="checkbox"
                    checked={visible}
                    // the last visible column cannot be hidden
                    disabled={visible && shown <= 1}
                    onChange={() => onToggle(c.key)}
                  />
                  {c.label}
                </label>
              );
            })}
          </fieldset>
        ) : null}
      </div>
    </div>
  );
}

type SortState = { key: string; dir: 'asc' | 'desc' } | null;

const OVERSCAN = 8;

export function DataTable<T>({
  caption,
  columns,
  rows,
  rowKey,
  loading,
  error,
  onRetry,
  empty,
  emptyTitle = 'Nada por aqui',
  onRowClick,
  rowClassName,
  rowCurrent,
  storageKey,
  toolbar,
  footer,
  maxHeight,
  virtualizeAbove = 500,
  rowHeight = 37,
}: {
  /** Accessible name of the table (also used by tests and the e2e). */
  caption: string;
  columns: Column<T>[];
  rows: T[] | undefined;
  rowKey: (row: T) => string;
  loading?: boolean;
  error?: unknown;
  onRetry?: () => void;
  /** Empty state text: what to do next. */
  empty?: ReactNode;
  emptyTitle?: ReactNode;
  onRowClick?: (row: T) => void;
  rowClassName?: (row: T) => string | undefined;
  /** The row the viewer is on (the open detail): `aria-current`. */
  rowCurrent?: (row: T) => boolean;
  /** Remembers hidden columns under this name (per viewer). */
  storageKey?: string;
  toolbar?: ReactNode;
  footer?: ReactNode;
  maxHeight?: string;
  virtualizeAbove?: number;
  /** Estimated row height (px) for windowing. */
  rowHeight?: number;
}) {
  const named = useMemo(
    () =>
      columns.map((c, i) => ({
        ...c,
        hideable: i === 0 ? false : c.hideable,
        label: c.label ?? (typeof c.header === 'string' ? c.header : c.key),
      })),
    [columns],
  );
  const { hidden, toggle } = useColumnVisibility(storageKey, named);
  const visible = named.filter((c) => !hidden.has(c.key));
  const [sort, setSort] = useState<SortState>(null);
  const scroller = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewport, setViewport] = useState(600);
  const frame = useRef(0);

  const sorted = useMemo(() => {
    if (!rows) return [];
    const col = sort && named.find((c) => c.key === sort.key);
    if (!col?.sort) return rows;
    const out = [...rows].sort(col.sort);
    return sort?.dir === 'desc' ? out.reverse() : out;
  }, [rows, sort, named]);

  const virtual = sorted.length > virtualizeAbove;
  useEffect(() => {
    if (!virtual || !scroller.current) return;
    setViewport(scroller.current.clientHeight || 600);
  }, [virtual]);
  useEffect(() => () => cancelAnimationFrame(frame.current), []);

  const onScroll = () => {
    if (!virtual) return;
    cancelAnimationFrame(frame.current);
    frame.current = requestAnimationFrame(() => setScrollTop(scroller.current?.scrollTop ?? 0));
  };

  let start = 0;
  let end = sorted.length;
  if (virtual) {
    start = Math.max(0, Math.floor(scrollTop / rowHeight) - OVERSCAN);
    end = Math.min(sorted.length, start + Math.ceil(viewport / rowHeight) + OVERSCAN * 2);
  }
  const windowRows = virtual ? sorted.slice(start, end) : sorted;

  const toggleSort = (key: string) =>
    setSort((s) => (s?.key !== key ? { key, dir: 'asc' } : s.dir === 'asc' ? { key, dir: 'desc' } : null));

  const onClick = (e: MouseEvent<HTMLTableRowElement>, row: T) => {
    if (!onRowClick) return;
    if ((e.target as HTMLElement).closest('a, button, input, label, select, textarea')) return;
    onRowClick(row);
  };

  const head = (
    <div className="toolbar">
      {toolbar}
      {storageKey ? (
        <div className="toolbar-end">
          <ColumnPicker columns={named} hidden={hidden} onToggle={toggle} />
        </div>
      ) : null}
    </div>
  );

  let body: ReactNode;
  if (error) body = <ErrorBox error={error} onRetry={onRetry} />;
  else if (rows === undefined || (loading && rows.length === 0)) body = <Loading kind="table" text={`Carregando: ${caption}…`} />;
  else if (rows.length === 0)
    body = (
      <EmptyState title={emptyTitle} role="status">
        {empty}
      </EmptyState>
    );
  else
    body = (
      <div
        className="table-scroll"
        ref={scroller}
        onScroll={onScroll}
        style={maxHeight ? ({ '--table-max-h': maxHeight } as CSSProperties) : undefined}
        aria-busy={loading || undefined}
      >
        <CardTable className={`table table-dense${onRowClick ? ' clickable-rows' : ''}`} aria-rowcount={virtual ? sorted.length + 1 : undefined}>
          <caption className="sr-only">{caption}</caption>
          <thead>
            <tr>
              {visible.map((c) => {
                const dir = sort?.key === c.key ? sort.dir : null;
                return (
                  <th
                    key={c.key}
                    scope="col"
                    className={
                      [c.align === 'right' ? 'num' : c.align === 'center' ? 'col-center' : '', c.sticky !== undefined ? 'col-sticky' : '']
                        .join(' ')
                        .trim() || undefined
                    }
                    style={c.width || c.sticky !== undefined ? { width: c.width, minWidth: c.sticky !== undefined ? c.width : undefined, left: c.sticky } : undefined}
                    aria-sort={c.sort ? (dir === 'asc' ? 'ascending' : dir === 'desc' ? 'descending' : 'none') : undefined}
                  >
                    {c.sort ? (
                      <button type="button" onClick={() => toggleSort(c.key)}>
                        {c.header}
                        <Icon name="chevronDown" size={12} className={`sort-icon${dir === 'asc' ? ' asc' : ''}`} />
                      </button>
                    ) : (
                      c.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {virtual && start > 0 ? (
              <tr className="virtual-spacer" aria-hidden="true">
                <td colSpan={visible.length} style={{ height: start * rowHeight }} />
              </tr>
            ) : null}
            {windowRows.map((row, i) => (
              <tr
                key={rowKey(row)}
                className={rowClassName?.(row)}
                aria-current={rowCurrent?.(row) ? 'true' : undefined}
                aria-rowindex={virtual ? start + i + 2 : undefined}
                onClick={(e) => onClick(e, row)}
              >
                {visible.map((c) => (
                  <td
                    key={c.key}
                    className={[c.align === 'right' ? 'num' : c.align === 'center' ? 'col-center' : '', c.className ?? '', c.sticky !== undefined ? 'col-sticky' : '']
                      .join(' ')
                      .trim() || undefined}
                    style={c.sticky !== undefined ? { left: c.sticky, minWidth: c.width, maxWidth: c.width } : undefined}
                  >
                    {c.cell(row)}
                  </td>
                ))}
              </tr>
            ))}
            {virtual && end < sorted.length ? (
              <tr className="virtual-spacer" aria-hidden="true">
                <td colSpan={visible.length} style={{ height: (sorted.length - end) * rowHeight }} />
              </tr>
            ) : null}
          </tbody>
        </CardTable>
      </div>
    );

  return (
    <div className="data-table">
      {toolbar || storageKey ? head : null}
      {body}
      {footer ? <div className="data-table-foot">{footer}</div> : null}
    </div>
  );
}
