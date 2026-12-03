import type { ReactNode } from 'react';

/**
 * A list where the whole row is the choice: one click picks it (no select to open, no "Selecionar"
 * button per row). The row marked as current is shown selected and cannot be picked again.
 */
export function PickList<T>({
  label,
  items,
  keyOf,
  isCurrent,
  currentHint,
  disabled,
  onPick,
  children,
}: {
  label: string;
  items: T[];
  keyOf: (item: T) => string;
  isCurrent?: (item: T) => boolean;
  /** Said next to the current row, e.g. "responsável atual". */
  currentHint?: string;
  disabled?: boolean;
  onPick: (item: T) => void;
  children: (item: T) => ReactNode;
}) {
  if (!items.length) return null;
  return (
    <ul className="pick-list" aria-label={label}>
      {items.map((item) => {
        const current = isCurrent?.(item) ?? false;
        return (
          <li key={keyOf(item)}>
            <button
              type="button"
              className="pick-option"
              disabled={disabled || current}
              aria-current={current ? 'true' : undefined}
              onClick={() => onPick(item)}
            >
              <span>{children(item)}</span>
              {current && currentHint ? <span className="muted small">{currentHint}</span> : null}
            </button>
          </li>
        );
      })}
    </ul>
  );
}
