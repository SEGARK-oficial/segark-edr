import type { ReactNode } from 'react';
import { formatNumber } from '../lib/format';
import type { Tone } from './ui';
import './filterTiles.css';

export interface FilterTile<K extends string> {
  key: K;
  label: string;
  /** The same predicate as the list filter of `key`: the tile's number is the size of the list it opens. */
  count: number | undefined;
  tone?: Tone;
  hint?: ReactNode;
}

/**
 * Totals that filter the list below (toggle buttons): pressing one shows exactly the items it counts; pressing the
 * active one again goes back to everything. The urgency is in the label and the side mark, not only in the colour.
 */
export function FilterTiles<K extends string>({
  label,
  tiles,
  value,
  onChange,
}: {
  label: string;
  tiles: FilterTile<K>[];
  value: K | null;
  onChange: (next: K | null) => void;
}) {
  return (
    <div className="ftiles" role="group" aria-label={label}>
      {tiles.map((t) => (
        <button
          key={t.key}
          type="button"
          className={`ftile ${t.tone ? `ftile-${t.tone}` : ''}`}
          aria-pressed={value === t.key}
          onClick={() => onChange(value === t.key ? null : t.key)}
        >
          <span className="ftile-value">{t.count === undefined ? '—' : formatNumber(t.count)}</span>
          <span className="ftile-label">{t.label}</span>
          {t.hint ? <span className="ftile-hint">{t.hint}</span> : null}
        </button>
      ))}
    </div>
  );
}
