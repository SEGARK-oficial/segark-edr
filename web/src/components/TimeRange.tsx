import { isoToLocalInput, localInputToIso } from '../lib/format';
import { DateTimeInput } from './DateTimeInput';

export type RangePreset = 'any' | '1h' | '6h' | '24h' | '7d' | '30d' | 'custom';

/** `from`/`to` are ISO-8601 UTC strings (custom range only). */
export interface RangeValue {
  preset: RangePreset;
  from?: string;
  to?: string;
}

const PRESET_MS: Record<string, number> = {
  '1h': 3_600_000,
  '6h': 6 * 3_600_000,
  '24h': 86_400_000,
  '7d': 7 * 86_400_000,
  '30d': 30 * 86_400_000,
};

export const PRESET_LABEL: Record<RangePreset, string> = {
  any: 'Qualquer período',
  '1h': 'Última hora',
  '6h': 'Últimas 6 horas',
  '24h': 'Últimas 24 horas',
  '7d': 'Últimos 7 dias',
  '30d': 'Últimos 30 dias',
  custom: 'Personalizado',
};

export function resolveRange(value: RangeValue, now: number = Date.now()): { from?: string; to?: string } {
  if (value.preset === 'any') return {};
  if (value.preset === 'custom') return { from: value.from || undefined, to: value.to || undefined };
  return { from: new Date(now - PRESET_MS[value.preset]).toISOString() };
}

export function rangeSpanMs(value: RangeValue, now: number = Date.now()): number | null {
  const { from, to } = resolveRange(value, now);
  if (!from) return null;
  const end = to ? new Date(to).getTime() : now;
  return end - new Date(from).getTime();
}

export function rangeFromParams(params: URLSearchParams, fallback: RangePreset): RangeValue {
  const preset = (params.get('range') as RangePreset | null) ?? fallback;
  if (!(preset in PRESET_LABEL)) return { preset: fallback };
  if (preset === 'custom') return { preset, from: params.get('from') ?? undefined, to: params.get('to') ?? undefined };
  return { preset };
}

export function rangeToParams(value: RangeValue, params: URLSearchParams): void {
  params.set('range', value.preset);
  params.delete('from');
  params.delete('to');
  if (value.preset === 'custom') {
    if (value.from) params.set('from', value.from);
    if (value.to) params.set('to', value.to);
  }
}

export function TimeRangeFields({
  value,
  onChange,
  presets = ['any', '1h', '24h', '7d', '30d', 'custom'],
  legend = 'Período',
}: {
  value: RangeValue;
  onChange: (next: RangeValue) => void;
  presets?: RangePreset[];
  legend?: string;
}) {
  return (
    <fieldset className="time-range">
      <legend>{legend}</legend>
      <label className="field">
        <span className="field-label sr-only">{legend}</span>
        <select
          value={value.preset}
          onChange={(e) => onChange({ preset: e.target.value as RangePreset, from: value.from, to: value.to })}
          aria-label={legend}
        >
          {presets.map((p) => (
            <option key={p} value={p}>
              {PRESET_LABEL[p]}
            </option>
          ))}
        </select>
      </label>
      {value.preset === 'custom' ? (
        <>
          <label className="field">
            <span className="field-label">De (hora local)</span>
            <DateTimeInput value={isoToLocalInput(value.from)} onChange={(from) => onChange({ ...value, from: localInputToIso(from) })} />
          </label>
          <label className="field">
            <span className="field-label">Até (hora local)</span>
            <DateTimeInput value={isoToLocalInput(value.to)} onChange={(to) => onChange({ ...value, to: localInputToIso(to) })} />
          </label>
        </>
      ) : null}
    </fieldset>
  );
}
