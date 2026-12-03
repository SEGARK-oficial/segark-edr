/**
 * The period of a data lake query: presets, an absolute range and the time zone it is read in. Pure and tested in
 * queries.test.tsx. The API takes ISO-8601 UTC; the zone only decides how the console shows and types times
 * (the views store UTC, so UTC is the default: what the analyst reads is what the SQL compares).
 */

export type PeriodPreset = '15m' | '1h' | '24h' | '7d' | '30d';
export type Zone = 'utc' | 'local';

export interface Period {
  preset: PeriodPreset | 'custom';
  /** ISO-8601 UTC, only when `preset` is `custom`. */
  from?: string;
  to?: string;
}

export const PERIOD_PRESETS: { value: PeriodPreset; label: string; ms: number }[] = [
  { value: '15m', label: '15 min', ms: 15 * 60_000 },
  { value: '1h', label: '1 h', ms: 3_600_000 },
  { value: '24h', label: '24 h', ms: 86_400_000 },
  { value: '7d', label: '7 d', ms: 7 * 86_400_000 },
  { value: '30d', label: '30 d', ms: 30 * 86_400_000 },
];

export const DEFAULT_PERIOD: Period = { preset: '24h' };
/** The contract's window limit (`limits.max_window_days`). */
export const MAX_WINDOW_DAYS = 31;

const PRESET_IDS = new Set<string>(PERIOD_PRESETS.map((p) => p.value));

export function periodFromParams(params: URLSearchParams, fallback: Period = DEFAULT_PERIOD): Period {
  const range = params.get('range');
  if (range === 'custom') {
    const from = params.get('from') ?? undefined;
    const to = params.get('to') ?? undefined;
    if (from && to && !Number.isNaN(Date.parse(from)) && !Number.isNaN(Date.parse(to))) return { preset: 'custom', from, to };
    return fallback;
  }
  return range && PRESET_IDS.has(range) ? { preset: range as PeriodPreset } : fallback;
}

export function periodToParams(period: Period, params: URLSearchParams): void {
  params.delete('from');
  params.delete('to');
  params.set('range', period.preset);
  if (period.preset === 'custom') {
    if (period.from) params.set('from', period.from);
    if (period.to) params.set('to', period.to);
  }
}

export function zoneFromParams(params: URLSearchParams): Zone {
  return params.get('tz') === 'local' ? 'local' : 'utc';
}

/** The window the run asks for. A preset ends now. */
export function resolvePeriod(period: Period, now: number = Date.now()): { from: string; to: string } {
  if (period.preset === 'custom') {
    return { from: period.from ?? new Date(now - 86_400_000).toISOString(), to: period.to ?? new Date(now).toISOString() };
  }
  const ms = PERIOD_PRESETS.find((p) => p.value === period.preset)?.ms ?? 86_400_000;
  return { from: new Date(now - ms).toISOString(), to: new Date(now).toISOString() };
}

/** What stops the run (the window must be positive and at most 31 days), or null. */
export function periodProblem(period: Period): string | null {
  if (period.preset !== 'custom') return null;
  const from = Date.parse(period.from ?? '');
  const to = Date.parse(period.to ?? '');
  if (Number.isNaN(from) || Number.isNaN(to)) return 'Informe o início e o fim do período.';
  if (to <= from) return 'O fim do período precisa ser depois do início.';
  if (to - from > MAX_WINDOW_DAYS * 86_400_000) return `O período passa de ${MAX_WINDOW_DAYS} dias.`;
  return null;
}

const pad = (n: number, size = 2) => String(n).padStart(size, '0');

const NO_ZONE = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}(:\d{2}(\.\d+)?)?$/;

/**
 * A time the API sent, in ms. The views store UTC and ClickHouse prints it without a zone ("2026-11-30 10:00:00.123"):
 * that is UTC, never the browser's local time. NaN when it is not a time.
 */
export function parseUtc(value: string | number): number {
  if (typeof value === 'number') return value;
  const text = value.trim().replace(/(\.\d{3})\d+/, '$1');
  return Date.parse(NO_ZONE.test(text) ? `${text.replace(' ', 'T')}Z` : text);
}

/** "2026-11-30 14:05" in the zone (the format of the absolute fields: unambiguous in any locale). */
export function isoToInput(iso: string | undefined, zone: Zone): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  if (zone === 'utc') {
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}`;
  }
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

const INPUT = /^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})$/;

/** "2026-11-30 14:05" read in the zone to ISO-8601 UTC; undefined when it is not a real date. */
export function inputToIso(text: string, zone: Zone): string | undefined {
  const m = INPUT.exec(text.trim());
  if (!m) return undefined;
  const [y, mo, d, h, mi] = m.slice(1).map(Number);
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59) return undefined;
  const date = zone === 'utc' ? new Date(Date.UTC(y, mo - 1, d, h, mi)) : new Date(y, mo - 1, d, h, mi);
  if (Number.isNaN(date.getTime())) return undefined;
  const same =
    zone === 'utc'
      ? date.getUTCMonth() === mo - 1 && date.getUTCDate() === d
      : date.getMonth() === mo - 1 && date.getDate() === d;
  return same ? date.toISOString() : undefined;
}

/** "2026-11-30 14:05:07.123 UTC" (or without the suffix in local time, with the zone name apart). */
export function formatInZone(value: string | number | Date | null | undefined, zone: Zone, withMs = false): string {
  if (value === null || value === undefined || value === '') return '';
  const d = value instanceof Date ? value : new Date(parseUtc(value));
  if (Number.isNaN(d.getTime())) return String(value);
  const u = zone === 'utc';
  const date = `${u ? d.getUTCFullYear() : d.getFullYear()}-${pad((u ? d.getUTCMonth() : d.getMonth()) + 1)}-${pad(u ? d.getUTCDate() : d.getDate())}`;
  const time = `${pad(u ? d.getUTCHours() : d.getHours())}:${pad(u ? d.getUTCMinutes() : d.getMinutes())}:${pad(u ? d.getUTCSeconds() : d.getSeconds())}`;
  const ms = withMs ? `.${pad(u ? d.getUTCMilliseconds() : d.getMilliseconds(), 3)}` : '';
  return `${date} ${time}${ms}`;
}

/** Short zone name for labels: "UTC" or "Local (UTC-03:00)". */
export function zoneLabel(zone: Zone): string {
  if (zone === 'utc') return 'UTC';
  const offset = -new Date().getTimezoneOffset();
  const sign = offset >= 0 ? '+' : '-';
  const abs = Math.abs(offset);
  return `Local (UTC${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)})`;
}

/** The window around an instant: "±5 min ao redor deste evento". */
export function aroundInstant(iso: string, minutes = 5): Period | null {
  const t = parseUtc(iso);
  if (Number.isNaN(t)) return null;
  const span = minutes * 60_000;
  return { preset: 'custom', from: new Date(t - span).toISOString(), to: new Date(t + span).toISOString() };
}

/** "há 24 h", "últimos 7 d" or the dates: what the period says in one line. */
export function describePeriod(period: Period, zone: Zone): string {
  if (period.preset !== 'custom') {
    return `Últimos ${PERIOD_PRESETS.find((p) => p.value === period.preset)?.label ?? period.preset}`;
  }
  return `${formatInZone(period.from, zone)} a ${formatInZone(period.to, zone)}`;
}
