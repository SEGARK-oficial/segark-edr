import { isIp } from '../investigation/liveDiscoverModel';
import { processTreeHref } from '../../lib/routes';
import { PREVALENCE, prevalenceRef, queryHref } from './model';

/**
 * What a result cell is (a time, a command line, an IP, a hash…), which command line signals deserve attention, how a
 * value is defanged and where a pivot on it goes. Pure; tested in queries.test.tsx.
 */

export type ValueKind = 'time' | 'cmdline' | 'path' | 'sha256' | 'ip' | 'guid' | 'user' | 'host' | 'domain' | 'severity' | 'number' | 'array' | 'text';

const SHA256 = /^[a-fA-F0-9]{64}$/;
const GUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const DOMAIN = /^(?!-)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,}$/i;

/** The kind of a column, from the names the views use (OCSF/ECS-like) and the ClickHouse type. */
export function columnKind(name: string, type: string): ValueKind {
  const n = name.toLowerCase();
  if (/^(array|tuple)/i.test(type) || /^map/i.test(type)) return 'array';
  if (/^(date|datetime)/i.test(type) || n === 'time' || /(^|_)(time|at|seen)$/.test(n)) return 'time';
  if (n.endsWith('command_line') || n === 'cmdline') return 'cmdline';
  if (n.includes('sha256')) return 'sha256';
  if (n.endsWith('_guid') || n === 'guid') return 'guid';
  if (n === 'severity') return 'severity';
  if (/(^|_)ip$/.test(n) || n === 'resolver' || n.endsWith('_addr')) return 'ip';
  if (n === 'sni' || n === 'query' || n === 'domain') return 'domain';
  if (n === 'device_name' || n === 'hostname' || n === 'host') return 'host';
  if (n.endsWith('user_name') || n === 'user' || n === 'username') return 'user';
  if (/(^|_)(path|file|exe|image)$/.test(n) || n.includes('_path')) return 'path';
  if (/^(u?int|float|decimal)/i.test(type)) return 'number';
  return 'text';
}

/** A value's kind when the column does not say (aggregates, aliases): by what it looks like. */
export function valueKind(column: string, type: string, value: unknown): ValueKind {
  const byColumn = columnKind(column, type);
  if (byColumn !== 'text' || typeof value !== 'string') return byColumn;
  if (SHA256.test(value)) return 'sha256';
  if (GUID.test(value)) return 'guid';
  if (isIp(value)) return 'ip';
  if (value.startsWith('/') || /^[a-zA-Z]:\\/.test(value)) return 'path';
  if (DOMAIN.test(value)) return 'domain';
  return 'text';
}

/** Kinds a value of which can be pivoted on (an atomic value, never free text or a number). */
export const ATOMIC: ReadonlySet<ValueKind> = new Set(['path', 'sha256', 'ip', 'guid', 'user', 'host', 'domain']);

export function cellText(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean' || typeof value === 'bigint') return String(value);
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

// ------------------------------------------------------------------ command line

export interface CmdSegment {
  text: string;
  /** What the signal is (text beside the mark: colour is never the only cue). */
  flag?: string;
}

// Each pattern: [label, regex]. Applied together; the leftmost match wins.
const SIGNALS: [string, string][] = [
  // No lookbehind (Safari < 16.4): the leading space is part of the match and is given back below.
  ['comando codificado', '(?:^|\\s)-(?:enc|ec|encodedcommand)\\b'],
  ['sem perfil', '(?:^|\\s)-nop(?:rofile)?\\b'],
  ['janela oculta', '(?:^|\\s)-w(?:indowstyle)?\\s+hidden\\b'],
  ['execução de texto', '\\b(?:IEX|Invoke-Expression)\\b'],
  ['decodificação', '\\b(?:FromBase64String|DownloadString)\\b'],
  ['baixa e executa', '\\b(?:curl|wget)\\b[^|;&\\n]*\\|\\s*(?:sudo\\s+)?(?:ba|z|da|k)?sh\\b'],
  ['base64 decodificado', '\\bbase64\\s+(?:-d|--decode)\\b'],
  ['shell reverso', '(?:/dev/tcp/|\\bnc(?:at)?\\s+(?:-\\w*e\\w*\\s))'],
];
const SIGNAL_RE = new RegExp(SIGNALS.map(([, re], i) => `(?<s${i}>${re})`).join('|'), 'gi');

/** The command line cut into plain text and suspicious pieces. */
export function highlightCmd(cmd: string): CmdSegment[] {
  const out: CmdSegment[] = [];
  let last = 0;
  for (const m of cmd.matchAll(SIGNAL_RE)) {
    const index = m.index ?? 0;
    if (m[0] === '') continue;
    const which = SIGNALS.findIndex((_, i) => m.groups?.[`s${i}`] !== undefined);
    const lead = /^\s/.test(m[0]) ? 1 : 0;
    if (index + lead > last) out.push({ text: cmd.slice(last, index + lead) });
    out.push({ text: m[0].slice(lead), flag: SIGNALS[which]?.[0] ?? 'suspeito' });
    last = index + m[0].length;
  }
  if (last < cmd.length) out.push({ text: cmd.slice(last) });
  return out;
}

export function cmdSignals(cmd: string): string[] {
  return [...new Set(highlightCmd(cmd).flatMap((s) => (s.flag ? [s.flag] : [])))];
}

/**
 * A command line short enough for one table line without losing what matters: the start (the program), then each
 * suspicious piece with a little context, separated by "…". Whole when it already fits.
 */
export function smartTruncate(cmd: string, max = 140, head = 56, context = 14): CmdSegment[] {
  if (cmd.length <= max) return highlightCmd(cmd);
  const flat = highlightCmd(cmd);
  const out: CmdSegment[] = [];
  let used = 0;
  let pos = 0;
  const push = (seg: CmdSegment) => {
    out.push(seg);
    used += seg.text.length;
  };
  // The head: plain text up to `head`, keeping a signal that starts inside it whole.
  let consumed = 0;
  for (const seg of flat) {
    if (consumed >= head) break;
    const room = head - consumed;
    if (seg.flag || seg.text.length <= room) push(seg);
    else push({ text: seg.text.slice(0, room) });
    consumed += seg.text.length;
    pos = consumed;
    if (!seg.flag && seg.text.length > room) break;
  }
  if (pos >= cmd.length) return out;
  // The signals past the head, each with context, while the budget lasts.
  let at = 0;
  for (const seg of flat) {
    const start = at;
    at += seg.text.length;
    if (!seg.flag || start < pos) continue;
    const before = cmd.slice(Math.max(pos, start - context), start);
    const after = cmd.slice(at, at + context);
    if (used + before.length + seg.text.length + after.length + 2 > max) break;
    push({ text: '… ' });
    if (before) push({ text: before });
    push(seg);
    if (after) push({ text: after });
    pos = at + after.length;
  }
  if (pos < cmd.length) push({ text: ' …' });
  return out;
}

// ------------------------------------------------------------------ defang and pivots

/** `1.2.3.4` → `1[.]2[.]3[.]4`, `http://a.com` → `hxxp://a[.]com`: safe to paste into a ticket or chat. */
export function defang(value: string): string {
  return value.replace(/^http(s?):\/\//i, 'hxxp$1://').replace(/\./g, '[.]');
}

/** The kinds that make sense to defang (an address or a name that can lead somewhere). */
export const DEFANGABLE: ReadonlySet<ValueKind> = new Set(['ip', 'domain']);

export type IocKind = 'ip' | 'domain' | 'sha256' | 'path' | 'user';

/** The data lake search (the structured event search) for a value: the IOC lookup where it knows the kind. */
export function dataLakeSearchHref(kind: ValueKind, value: string): string {
  const ioc: Partial<Record<ValueKind, IocKind>> = { ip: 'ip', domain: 'domain', sha256: 'sha256', path: 'path', user: 'user' };
  const type = ioc[kind];
  const p = type ? new URLSearchParams({ tab: 'ioc', type, value }) : new URLSearchParams({ tab: 'events', text: value });
  return `/investigation?${p.toString()}`;
}

/** The ready prevalence query for a value, or null when its kind has none. */
export function prevalenceHref(kind: ValueKind, value: string): string | null {
  const id = kind === 'sha256' ? 'sha256' : kind === 'path' ? 'path' : kind === 'ip' ? 'ip' : kind === 'domain' ? 'domain' : kind === 'user' ? 'user' : null;
  if (!id) return null;
  const spec = PREVALENCE[id];
  return queryHref(prevalenceRef(id), { [`v.${spec.label}`]: value, range: '30d', autorun: '1' });
}

/** The device's process tree for a process guid (needs the row's device). */
export function processTreeFor(deviceId: string | null, guid: string, at?: string | null): string | null {
  return deviceId ? processTreeHref(deviceId, { guid, at: at ?? undefined }) : null;
}

// ------------------------------------------------------------------ result filters (pivot "=" / "!=")

export interface ResultFilter {
  column: string;
  op: 'eq' | 'neq';
  value: string;
}

/** `?pf=col~=~value` — one per filter. The column never holds the separator. */
export function resultFiltersFromParams(params: URLSearchParams): ResultFilter[] {
  return params.getAll('pf').flatMap((raw) => {
    const m = /^([^~]+)~(eq|neq)~([\s\S]*)$/.exec(raw);
    return m ? [{ column: m[1], op: m[2] as 'eq' | 'neq', value: m[3] }] : [];
  });
}

export function resultFiltersToParams(filters: ResultFilter[], params: URLSearchParams): void {
  params.delete('pf');
  for (const f of filters) params.append('pf', `${f.column}~${f.op}~${f.value}`);
}

export function applyFilters(
  rows: unknown[][],
  columns: { name: string }[],
  filters: ResultFilter[],
  quick: string,
): { row: unknown[]; index: number }[] {
  const idx = new Map(columns.map((c, i) => [c.name, i]));
  const needle = quick.trim().toLowerCase();
  const out: { row: unknown[]; index: number }[] = [];
  rows.forEach((row, index) => {
    for (const f of filters) {
      const i = idx.get(f.column);
      if (i === undefined) continue;
      const same = cellText(row[i]) === f.value;
      if (f.op === 'eq' ? !same : same) return;
    }
    if (needle && !row.some((cell) => cellText(cell).toLowerCase().includes(needle))) return;
    out.push({ row, index });
  });
  return out;
}

export function isGuid(value: string): boolean {
  return GUID.test(value);
}
