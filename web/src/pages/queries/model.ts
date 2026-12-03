import type { HuntCategory, HuntOs, HuntQuery, HuntRunVariable, HuntSource, HuntVariableDef } from '../../api/hunt';
import type { IconName } from '../../components/icons';
import { isIp } from '../investigation/liveDiscoverModel';
import { parseUtc } from './period';

/**
 * The "Consultas" screen as data (contract "Hunting com SQL" section 5): the addresses, the URL state, the `$$…$$`
 * variables and what a value must look like. Pure; tested in queries.test.tsx.
 */

export const QUERIES_PATH = '/investigation/queries';
export const NEW_QUERY_PATH = `${QUERIES_PATH}/new`;

/** `/investigation/queries/query/<ref>`; the ref is URL-encoded (`system%3Adl_process_generic_linux`). */
export function queryHref(ref: string, params?: URLSearchParams | Record<string, string>): string {
  const search = params ? new URLSearchParams(params).toString() : '';
  return `${QUERIES_PATH}/query/${encodeURIComponent(ref)}${search ? `?${search}` : ''}`;
}

/** The ref as the router gives it (some links encode `:` and `/`, some do not). */
export function decodeRef(raw: string | undefined): string | null {
  if (!raw) return null;
  if (!/%[0-9A-Fa-f]{2}/.test(raw)) return raw;
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

// ------------------------------------------------------------------ catalogue

export type SourceFilter = 'all' | HuntSource;

export const SOURCE_LABEL: Record<HuntSource, string> = { datalake: 'Data lake (histórico)', live: 'Ao vivo (endpoints online)' };
export const OS_LABEL: Record<string, string> = { linux: 'Linux', windows: 'Windows' };

export interface CatalogFilters {
  source: SourceFilter;
  category: string;
  q: string;
  os: '' | HuntOs;
}

export function filtersFromParams(p: URLSearchParams): CatalogFilters {
  const source = p.get('source');
  const os = p.get('os');
  return {
    source: source === 'datalake' || source === 'live' ? source : 'all',
    category: p.get('cat') ?? '',
    q: p.get('q') ?? '',
    os: os === 'linux' || os === 'windows' ? os : '',
  };
}

export function filtersToParams(f: CatalogFilters, base = new URLSearchParams()): URLSearchParams {
  const p = new URLSearchParams(base);
  for (const k of ['source', 'cat', 'q', 'os']) p.delete(k);
  if (f.source !== 'all') p.set('source', f.source);
  if (f.category) p.set('cat', f.category);
  if (f.q.trim()) p.set('q', f.q.trim());
  if (f.os) p.set('os', f.os);
  return p;
}

/** How many queries a category holds for the chosen source. */
export function categoryCount(c: HuntCategory, source: SourceFilter): number {
  return source === 'all' ? c.count.datalake + c.count.live : c.count[source];
}

/** The server's icon token → the console's icons (none is decorative on its own: the name is always beside it). */
const CATEGORY_ICONS: Record<string, IconName> = {
  process: 'processes',
  file: 'file',
  network: 'globe',
  dns: 'globe',
  auth: 'users',
  persistence: 'lock',
  privilege: 'user',
  evasion: 'eyeOff',
  detection: 'detections',
  malware: 'reputation',
  container: 'containers',
  device: 'devices',
  windows_registry: 'settings',
  custom: 'cases',
  recent: 'clock',
};

export function categoryIcon(c: { id: string; icon?: string }): IconName {
  const own = (key: string) => (Object.hasOwn(CATEGORY_ICONS, key) ? CATEGORY_ICONS[key] : undefined);
  return own(c.icon ?? '') ?? own(c.id) ?? 'discover';
}

export function categoryTitle(categories: HuntCategory[], id: string): string {
  return categories.find((c) => c.id === id)?.title ?? id;
}

export function matchesQuery(q: HuntQuery, source: SourceFilter, os: '' | HuntOs, needle: string): boolean {
  if (source !== 'all' && q.source !== source) return false;
  if (os && q.os && q.os.length > 0 && !q.os.includes(os)) return false;
  const text = needle.trim().toLowerCase();
  if (!text) return true;
  return [q.title, q.description, q.category, q.ref, ...(q.mitre ?? [])].some((s) => s.toLowerCase().includes(text));
}

// ------------------------------------------------------------------ the draft (what the page edits and runs)

export interface QueryDraft {
  title: string;
  description: string;
  category: string;
  source: HuntSource;
  os: string[];
  mitre: string[];
  sql: string;
  variables: HuntVariableDef[];
  defaultRange: string;
  visibility: 'private' | 'tenant';
}

export function emptyDraft(source: HuntSource = 'datalake'): QueryDraft {
  return {
    title: '',
    description: '',
    category: 'custom',
    source,
    os: source === 'live' ? ['linux'] : [],
    mitre: [],
    sql: '',
    variables: [],
    defaultRange: '24h',
    visibility: 'private',
  };
}

export function draftFromQuery(q: HuntQuery): QueryDraft {
  return {
    title: q.title,
    description: q.description,
    category: q.category,
    source: q.source,
    os: q.os ?? [],
    mitre: q.mitre ?? [],
    sql: q.sql,
    variables: (q.variables ?? []).map((v) => ({ ...v, default: v.default ?? '', label: v.label || v.name })),
    defaultRange: q.default_range ?? '24h',
    visibility: q.visibility === 'tenant' ? 'tenant' : 'private',
  };
}

// ------------------------------------------------------------------ `$$…$$` variables

/**
 * The `$$Nome$$` placeholders of the SQL, in order of first use. Names may hold spaces and signs (`Ignore when > N
 * Duplicates`); they may sit inside a string literal (`'%$$Device$$%'`); comments are skipped.
 */
export function scanVariables(sql: string): string[] {
  const names: string[] = [];
  let i = 0;
  while (i < sql.length) {
    if (sql[i] === '-' && sql[i + 1] === '-') {
      const end = sql.indexOf('\n', i);
      i = end === -1 ? sql.length : end + 1;
      continue;
    }
    if (sql[i] === '/' && sql[i + 1] === '*') {
      const end = sql.indexOf('*/', i + 2);
      i = end === -1 ? sql.length : end + 2;
      continue;
    }
    if (sql[i] === '$' && sql[i + 1] === '$') {
      const close = sql.indexOf('$$', i + 2);
      if (close === -1) break;
      const name = sql.slice(i + 2, close);
      if (name.trim() !== '' && name.length <= 64 && !/[\n$]/.test(name) && !names.includes(name.trim())) names.push(name.trim());
      i = close + 2;
      continue;
    }
    i += 1;
  }
  return names;
}

/** The type a new variable most likely has, from its name (the analyst corrects it in the table). */
export function guessType(name: string): string {
  if (/(^|[\s_])(ip|ip address)([\s_]|$)/i.test(name)) return 'ip';
  if (/sha-?256|hash/i.test(name)) return 'sha256';
  if (/duplicates|count|limit|port|\bn\b|min|max/i.test(name)) return 'int';
  if (/(^|[\s_])list$/i.test(name)) return 'list_string';
  return 'string';
}

/** A row for a `$$name$$` the table does not know yet. */
export function newVariable(name: string): HuntVariableDef {
  const type = guessType(name);
  return { name, label: name, type, default: type === 'string' ? '%' : '', required: false, description: null };
}

/**
 * The variable table follows the SQL: one row per placeholder, in the SQL's order; what the analyst already filled in
 * (label, type, default, required) stays with its row; a placeholder that left the SQL takes its row with it.
 */
export function syncVariables(
  sql: string,
  current: HuntVariableDef[],
  /** Rows that left the SQL: a placeholder that comes back (a typo fixed) gets its configuration back. */
  memory?: Map<string, HuntVariableDef>,
  /** The names the server's validator found, when it answered (it is the truth over the local scan). */
  found?: string[] | null,
): HuntVariableDef[] {
  const byName = new Map(current.map((v) => [v.name, v]));
  const names = found && found.length > 0 ? found : scanVariables(sql);
  if (memory) {
    for (const v of current) memory.set(v.name, v);
  }
  return names.map((name) => byName.get(name) ?? memory?.get(name) ?? newVariable(name));
}

export function sameVariables(a: HuntVariableDef[], b: HuntVariableDef[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

const SHA256 = /^[a-fA-F0-9]{64}$/;

/** The reason a value does not fit its variable, or null (empty is the "required" check's business). */
export function validateValue(v: HuntVariableDef, raw: string): string | null {
  const value = raw.trim();
  if (value === '') return v.required ? 'Obrigatório.' : null;
  switch (v.type) {
    case 'int':
    case 'integer':
    case 'port':
    case 'unix_time':
      return /^-?\d+$/.test(value) ? null : 'Use um número inteiro.';
    case 'float':
      return /^-?\d+([.,]\d+)?$/.test(value) ? null : 'Use um número (ex.: 0,5).';
    case 'ip':
      return isIp(value) ? null : 'Use um endereço IPv4 ou IPv6.';
    case 'sha256':
      return SHA256.test(value) ? null : 'Use um SHA-256 (64 caracteres hexadecimais).';
    case 'datetime':
      return Number.isNaN(Date.parse(value)) ? 'Use uma data e hora (ex.: 2026-11-30 14:05).' : null;
    default:
      return null;
  }
}

/** `list_string` is typed as a list: separated by comma or line. */
export function splitList(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** What the run receives: every variable the SQL uses, with its type and value. */
export function toRunVariables(variables: HuntVariableDef[], values: Record<string, string>): HuntRunVariable[] {
  const out: HuntRunVariable[] = [];
  for (const v of variables) {
    const raw = (values[v.name] ?? '').trim();
    // An optional value left empty is not sent unless it is text (an empty text means "any", the server's `%`).
    if (raw === '' && !v.required && v.type !== 'string' && v.type !== 'list_string') continue;
    out.push({ name: v.name, type: v.type, value: encodeValue(v.type, raw) });
  }
  return out;
}

/** The wire form of a typed value: lists as lists, "0,5" as 0.5, a date as ISO-8601 UTC (typed dates are UTC). */
export function encodeValue(type: string, raw: string): string | string[] {
  if (type === 'list_string') return splitList(raw);
  if (type === 'float') return raw.replace(',', '.');
  if (type === 'datetime') {
    const t = parseUtc(raw);
    return Number.isNaN(t) ? raw : new Date(t).toISOString();
  }
  return raw;
}

/** Every variable empty or a wildcard: the query is not narrowed by anything the analyst typed. */
export function isUnrestricted(variables: HuntVariableDef[], values: Record<string, string>): boolean {
  return variables.length > 0 && variables.every((v) => ['', '%'].includes((values[v.name] ?? '').trim()));
}

export function defaultValues(variables: HuntVariableDef[]): Record<string, string> {
  return Object.fromEntries(variables.map((v) => [v.name, v.default ?? '']));
}

// ------------------------------------------------------------------ URL: values (`v.<name>`)

export function valuesFromParams(params: URLSearchParams): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of params) if (k.startsWith('v.')) out[k.slice(2)] = v.slice(0, 4096);
  return out;
}

export function valuesToParams(values: Record<string, string>, defaults: Record<string, string>, params: URLSearchParams): void {
  for (const k of [...params.keys()]) if (k.startsWith('v.')) params.delete(k);
  for (const [name, value] of Object.entries(values)) {
    // Only what differs from the query's own default travels in the link.
    if (value !== (defaults[name] ?? '')) params.set(`v.${name}`, value);
  }
}

// ------------------------------------------------------------------ built-in queries (pivots)

export interface PrevalenceKind {
  id: string;
  title: string;
  view: string;
  column: string;
  label: string;
}

/** The fleet prevalence of a value: on how many devices, how often, first and last time (one ready query per kind). */
export const PREVALENCE: Record<string, PrevalenceKind> = {
  sha256: { id: 'sha256', title: 'Prevalência do hash na frota', view: 'process', column: 'process_sha256', label: 'SHA-256' },
  path: { id: 'path', title: 'Prevalência do caminho na frota', view: 'process', column: 'process_path', label: 'Caminho' },
  ip: { id: 'ip', title: 'Prevalência do IP de destino na frota', view: 'network', column: 'dst_ip', label: 'IP' },
  domain: { id: 'domain', title: 'Prevalência do domínio na frota', view: 'dns', column: 'query', label: 'Domínio' },
  user: { id: 'user', title: 'Prevalência do usuário na frota', view: 'process', column: 'user_name', label: 'Usuário' },
};

export const BUILTIN_PREFIX = 'builtin:prevalence_';

export function prevalenceRef(kind: string): string {
  return `${BUILTIN_PREFIX}${kind}`;
}

/** The ready query behind `builtin:prevalence_<kind>`, or null. */
export function builtinQuery(ref: string): HuntQuery | null {
  if (!ref.startsWith(BUILTIN_PREFIX)) return null;
  const id = ref.slice(BUILTIN_PREFIX.length);
  const kind = Object.hasOwn(PREVALENCE, id) ? PREVALENCE[id] : undefined;
  if (!kind) return null;
  const sql = [
    `SELECT device_name, count() AS events, min(time) AS first_seen, max(time) AS last_seen`,
    `FROM ${kind.view}`,
    `WHERE ${kind.column} = $$${kind.label}$$`,
    `GROUP BY device_name`,
    `ORDER BY events DESC`,
  ].join('\n');
  return {
    ref,
    source: 'datalake',
    os: null,
    category: 'custom',
    title: kind.title,
    description: `Em quantos dispositivos, quantas vezes e quando o valor apareceu em ${kind.view}.${kind.column}.`,
    mitre: [],
    sql,
    variables: [{ name: kind.label, label: kind.label, type: kind.id === 'sha256' ? 'sha256' : kind.id === 'ip' ? 'ip' : 'string', default: '', required: true }],
    default_range: '30d',
    owner: null,
    visibility: 'system',
    editable: false,
  };
}
