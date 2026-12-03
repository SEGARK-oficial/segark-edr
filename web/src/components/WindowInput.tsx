import { useState } from 'react';
import type { QueryVariable } from '../api/liveDiscover';

/** Time windows offered for the `hours` / `days` variables of the event queries (the value stays a number). */
export const WINDOW_PRESETS: Record<string, { value: string; label: string }[]> = {
  hours: [
    { value: '1', label: 'Última hora' },
    { value: '6', label: 'Últimas 6 horas' },
    { value: '24', label: 'Últimas 24 horas' },
    { value: '72', label: 'Últimos 3 dias' },
    { value: '168', label: 'Últimos 7 dias' },
  ],
  days: [
    { value: '1', label: 'Último dia' },
    { value: '7', label: 'Últimos 7 dias' },
    { value: '30', label: 'Últimos 30 dias' },
  ],
};

/** Whether a variable is a time window ("Janela"): an integer `hours` or `days`. */
export const isWindow = (v: QueryVariable) => v.type === 'integer' && v.name in WINDOW_PRESETS;

/**
 * A window as the analyst thinks of it ("Últimas 24 horas"), still sent as the number the SQL expects; "Outro
 * valor" opens the number for anything else (a value that is not a preset opens it directly).
 */
export function WindowInput({ v, value, onValue }: { v: QueryVariable; value: string; onValue: (value: string) => void }) {
  const presets = WINDOW_PRESETS[v.name]!;
  const [custom, setCustom] = useState(value !== '' && !presets.some((p) => p.value === value));
  const unit = v.name === 'days' ? 'dias' : 'horas';
  return (
    <span className="ld-window">
      <select
        aria-label={v.label}
        aria-required={v.required || undefined}
        value={custom ? 'custom' : value}
        onChange={(e) => {
          if (e.target.value === 'custom') {
            setCustom(true);
            return;
          }
          setCustom(false);
          onValue(e.target.value);
        }}
      >
        {value === '' && !custom ? <option value="">Escolha a janela…</option> : null}
        {presets.map((p) => (
          <option key={p.value} value={p.value}>
            {p.label}
          </option>
        ))}
        <option value="custom">Outro valor…</option>
      </select>
      {custom ? (
        <input
          aria-label={`${v.label}: valor em ${unit}`}
          value={value}
          onChange={(e) => onValue(e.target.value)}
          inputMode="numeric"
          placeholder={unit}
          autoComplete="off"
        />
      ) : null}
    </span>
  );
}
