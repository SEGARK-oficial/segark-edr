import type { ReactNode } from 'react';
import { Icon } from './icons';
import './dataTable.css';

export interface ServerSort<K extends string> {
  key: K;
  order: 'asc' | 'desc';
}

/** The order in the shape of the icon, not only in its colour or the header's weight: one arrow, up or down, for the
 * current column; a pair of small ones for a column that can be sorted. `aria-sort` says the same to a screen reader. */
export function SortIcon({ order }: { order: 'asc' | 'desc' | null }) {
  return <Icon name={order === 'asc' ? 'arrowUp' : order === 'desc' ? 'arrowDown' : 'sortable'} size={order ? 14 : 12} className={`sort-icon${order ? ' is-active' : ''}`} />;
}

/**
 * A column header that asks the server for another order (the list is paged, so the browser only has one page of it).
 * Pressing the active column inverts it; another column starts in its own natural order (`first`).
 */
export function SortTh<K extends string>({
  sortKey,
  sort,
  onSort,
  first = 'asc',
  numeric,
  children,
}: {
  sortKey: K;
  sort: ServerSort<K>;
  onSort: (next: ServerSort<K>) => void;
  first?: 'asc' | 'desc';
  numeric?: boolean;
  children: ReactNode;
}) {
  const active = sort.key === sortKey;
  return (
    <th scope="col" className={numeric ? 'num' : undefined} aria-sort={active ? (sort.order === 'asc' ? 'ascending' : 'descending') : 'none'}>
      <button type="button" onClick={() => onSort({ key: sortKey, order: active ? (sort.order === 'asc' ? 'desc' : 'asc') : first })}>
        {children}
        <SortIcon order={active ? sort.order : null} />
      </button>
    </th>
  );
}
