const LOCAL = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'medium' });
const LOCAL_SHORT = new Intl.DateTimeFormat('pt-BR', { dateStyle: 'short', timeStyle: 'short' });
const NUMBER = new Intl.NumberFormat('pt-BR');

export function parseDate(value: string | number | null | undefined): Date | null {
  if (value === null || value === undefined || value === '') return null;
  // Microsecond precision (…00.725466Z) is trimmed to milliseconds: not every engine parses it.
  const date = typeof value === 'number' ? new Date(value * 1000) : new Date(value.replace(/(\.\d{3})\d+/, '$1'));
  return Number.isNaN(date.getTime()) ? null : date;
}

/** Local time of the browser, e.g. 21/10/2026, 17:33:00. */
export function formatLocal(date: Date): string {
  return LOCAL.format(date);
}

/** Local time to the minute, e.g. 21/10/2026, 17:33: what a table shows (the seconds are in the tooltip). */
export function formatLocalShort(date: Date): string {
  return LOCAL_SHORT.format(date);
}

/** "1 dispositivo" / "12 dispositivos": the count with the right form of the noun, never "dispositivo(s)". */
export function plural(count: number | null | undefined, one: string, many: string): string {
  const n = count ?? 0;
  return `${NUMBER.format(n)} ${n === 1 ? one : many}`;
}

/** UTC, e.g. 2026-10-21 20:33:00 UTC. */
export function formatUtc(date: Date): string {
  return `${date.toISOString().replace('T', ' ').replace(/\.\d+Z$/, '').replace(/Z$/, '')} UTC`;
}

/** How long ago, in one unit: "12 min", "3 h", "4 dias". */
export function ageText(value: string, now = Date.now()): string {
  const min = Math.max(0, Math.floor((now - Date.parse(value)) / 60_000));
  if (min < 60) return min < 1 ? 'menos de 1 min' : `${min} min`;
  if (min < 48 * 60) return `${Math.floor(min / 60)} h`;
  return `${Math.floor(min / 1440)} dias`;
}

/** How long is left, in one unit and rounded down: "6 min", "menos de 1 min", "1 h"; null once it is over. */
export function remainingText(value: string, now = Date.now()): string | null {
  const ms = Date.parse(value) - now;
  if (!(ms > 0)) return null;
  const min = Math.floor(ms / 60_000);
  if (min < 1) return 'menos de 1 min';
  return min < 60 ? `${min} min` : `${Math.floor(min / 60)} h`;
}

export function formatNumber(value: number | null | undefined): string {
  return value === null || value === undefined ? '—' : NUMBER.format(value);
}

export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let n = value;
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i += 1;
  }
  return `${i === 0 ? n : n.toFixed(1)} ${units[i]}`;
}

export function shortId(id: string | null | undefined): string {
  if (!id) return '—';
  return id.length > 12 ? `${id.slice(0, 8)}…` : id;
}

/** Value of an <input type="datetime-local"> (browser local time) → ISO-8601 UTC. */
export function localInputToIso(value: string): string | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
}

/** ISO-8601 → value for an <input type="datetime-local"> in the browser's time zone. */
export function isoToLocalInput(value: string | null | undefined): string {
  const date = parseDate(value);
  if (!date) return '';
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(
    date.getMinutes(),
  )}`;
}

export function stringify(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

export function prettyJson(value: unknown): string {
  try {
    return JSON.stringify(value, null, 2) ?? '';
  } catch {
    return String(value);
  }
}

/** Parses "key=value" lines (tags). Returns the map or an error message. */
export function parseTags(text: string): { tags: Record<string, string> } | { error: string } {
  const tags: Record<string, string> = {};
  const lines = text
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length > 32) return { error: 'No máximo 32 tags.' };
  for (const line of lines) {
    const eq = line.indexOf('=');
    if (eq <= 0) return { error: `Linha inválida: "${line}". Use chave=valor.` };
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(key))
      return { error: `Chave inválida: "${key}" (letras, dígitos, _ . -, até 64 caracteres).` };
    if (value.length > 128) return { error: `Valor da chave "${key}" passa de 128 caracteres.` };
    tags[key] = value;
  }
  return { tags };
}

export function formatTags(tags: Record<string, string> | null | undefined): string {
  if (!tags) return '';
  return Object.entries(tags)
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');
}

export function lines(text: string): string[] {
  return text
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean);
}

/**
 * Who did something, for a table cell: "você", the person's name, or (when the API has no name for
 * that id) the short id. A bare id is a last resort: nobody recognises a colleague by 8 hex digits.
 */
export function personLabel(id: string | null | undefined, name: string | null | undefined, me?: string | null): string {
  if (!id) return '—';
  if (me && id === me) return 'você';
  return name || shortId(id);
}
