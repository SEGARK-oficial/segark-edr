import type {
  CatalogEntry,
  CatalogParamType,
  DefinitionFilter,
  DefinitionRange,
  EventsDefinition,
  IocDefinition,
  SearchDefinition,
} from '../../api/datalake';
import type { FilterOp, IocType } from '../../api/types';
import { rangeFromParams, rangeToParams, type RangeValue } from '../../components/TimeRange';

/**
 * The data lake search as data: the builder's draft, its URL (state lives in the query string, so going back,
 * reloading or sharing a link brings the same search) and the stored definition of saved and catalog searches
 * (backend `openedr/saved_searches.py`). Everything here is pure: tested in datalake.test.tsx.
 */

/** Where the historical search lives. Older links (`/investigation?tab=ioc…`) keep working. */
export const DATALAKE_PATH = '/investigation';
/** The stable entry for other screens: `/investigation/data-lake?catalog=<id>&v.<var>=<valor>[&run=1]`. */
export const DATALAKE_LINK_PATH = '/investigation/data-lake';
/** The Live Discover page that runs one library query (owned by the Live Discover screens). */
export const LIVE_QUERY_PATH = '/investigation/live-discover/query';

type DraftOp = FilterOp | 'wildcard';

export const FILTER_OPS: { value: DraftOp; label: string }[] = [
  { value: 'eq', label: 'igual a' },
  { value: 'neq', label: 'diferente de' },
  { value: 'contains', label: 'contém' },
  { value: 'prefix', label: 'começa com' },
  { value: 'wildcard', label: 'curinga (*)' },
  { value: 'in', label: 'está na lista' },
  { value: 'cidr', label: 'na faixa de rede (CIDR)' },
  { value: 'gt', label: 'maior que' },
  { value: 'lt', label: 'menor que' },
  { value: 'exists', label: 'existe' },
];

export const FIELD_RE = /^[A-Za-z0-9_.-]{1,64}$/;
export const LIMITS = [50, 100, 200, 500];
const OPS = new Set<string>(FILTER_OPS.map((o) => o.value));
const IOC_KINDS = new Set<string>(['ip', 'domain', 'sha256', 'path', 'user']);
const MAX_COLUMNS = 12;

export interface FilterDraft {
  id: number;
  field: string;
  op: DraftOp;
  value: string;
}

/** The shorthand maps only to existing bounded, parameterized historical filters. */
export function compileWildcard(raw: string): { op: 'prefix' | 'contains'; value: string } | null {
  const pattern = raw.trim();
  const contains = pattern.startsWith('*');
  const literal = pattern.slice(contains ? 1 : 0, -1);
  if (!pattern.endsWith('*') || !literal.trim() || /[*?]/.test(literal)) return null;
  return { op: contains ? 'contains' : 'prefix', value: literal };
}

export interface SearchDraft {
  feed: string;
  deviceId: string;
  range: RangeValue;
  text: string;
  filters: FilterDraft[];
  limit: number;
  /** The fields shown first in each result row (empty: the usual ones). */
  columns: string[];
}

/** One field filter in the query string: `campo~op~valor` (the value may hold more "~"). */
function filtersFromParams(params: URLSearchParams): FilterDraft[] {
  const out: FilterDraft[] = [];
  for (const raw of params.getAll('f')) {
    const [field = '', op = '', ...rest] = raw.split('~');
    if (!FIELD_RE.test(field) || !OPS.has(op)) continue;
    out.push({ id: out.length + 1, field, op: op as DraftOp, value: rest.join('~') });
  }
  return out;
}

export function parseColumns(raw: string): string[] {
  const out: string[] = [];
  for (const c of raw.split(',').map((x) => x.trim())) {
    if (c && FIELD_RE.test(c) && !out.includes(c) && out.length < MAX_COLUMNS) out.push(c);
  }
  return out;
}

export function draftFromParams(params: URLSearchParams): SearchDraft {
  const limit = Number(params.get('limit'));
  return {
    feed: params.get('feed') ?? '',
    deviceId: params.get('device_id') ?? '',
    range: rangeFromParams(params, '24h'),
    text: params.get('text') ?? '',
    filters: filtersFromParams(params),
    limit: LIMITS.includes(limit) ? limit : 100,
    columns: parseColumns(params.get('cols') ?? ''),
  };
}

/** The parameters that say where a search came from (a catalog entry, a saved search): kept across the builder. */
export function originParams(params: URLSearchParams): URLSearchParams {
  const out = new URLSearchParams();
  for (const [k, v] of params) if (k === 'catalog' || k === 'saved' || k.startsWith('v.')) out.append(k, v);
  return out;
}

/** The search as a query string (and `run=1`: opening the link runs it). The inverse of `draftFromParams`. */
export function draftToParams(draft: SearchDraft, origin?: URLSearchParams): URLSearchParams {
  const params = new URLSearchParams({ tab: 'events' });
  if (draft.feed) params.set('feed', draft.feed);
  if (draft.deviceId.trim()) params.set('device_id', draft.deviceId.trim());
  rangeToParams(draft.range, params);
  if (draft.text.trim()) params.set('text', draft.text.trim());
  for (const f of draft.filters) {
    const field = f.field.trim();
    if (field) params.append('f', `${field}~${f.op}~${f.op === 'exists' ? '' : f.value.trim()}`);
  }
  if (draft.limit !== 100) params.set('limit', String(draft.limit));
  if (draft.columns.length) params.set('cols', draft.columns.join(','));
  for (const [k, v] of origin ?? []) params.append(k, v);
  params.set('run', '1');
  return params;
}

function rangeToDefinition(range: RangeValue): DefinitionRange {
  if (range.preset === 'custom') {
    const out: DefinitionRange = { preset: 'custom' };
    if (range.from) out.from = range.from;
    if (range.to) out.to = range.to;
    return out;
  }
  // "any" is not offered by the builder; the API's default window is the last 24 hours.
  return { preset: range.preset === 'any' ? '24h' : range.preset };
}

function rangeFromDefinition(range: DefinitionRange | undefined, fallback: RangeValue['preset']): RangeValue {
  if (!range) return { preset: fallback };
  if (range.preset === 'custom') return { preset: 'custom', from: range.from, to: range.to };
  return { preset: range.preset };
}

/** The draft as a stored definition (what POST /api/saved-searches takes). */
export function draftToDefinition(draft: SearchDraft): EventsDefinition {
  const def: EventsDefinition = { kind: 'events', range: rangeToDefinition(draft.range), limit: draft.limit };
  if (draft.feed) def.feed = draft.feed;
  if (draft.deviceId.trim()) def.device_id = draft.deviceId.trim();
  if (draft.text.trim()) def.text = draft.text.trim();
  const filters: DefinitionFilter[] = [];
  for (const f of draft.filters) {
    const field = f.field.trim();
    if (!field) continue;
    if (f.op === 'exists') filters.push({ field, op: 'exists' });
    else if (f.op === 'in') filters.push({ field, op: 'in', value: f.value.split(',').map((v) => v.trim()).filter(Boolean) });
    else if (f.op === 'wildcard') {
      const filter = compileWildcard(f.value);
      if (filter) filters.push({ field, ...filter });
    } else filters.push({ field, op: f.op, value: f.value.trim() });
  }
  if (filters.length) def.filters = filters;
  if (draft.columns.length) def.columns = draft.columns;
  return def;
}

export function definitionToDraft(def: EventsDefinition): SearchDraft {
  return {
    feed: def.feed ?? '',
    deviceId: def.device_id ?? '',
    range: rangeFromDefinition(def.range, '24h'),
    text: def.text ?? '',
    filters: (def.filters ?? []).map((f, i) => ({
      id: i + 1,
      field: f.field,
      op: f.op,
      value: f.op === 'exists' ? '' : Array.isArray(f.value) ? f.value.join(', ') : String(f.value ?? ''),
    })),
    limit: LIMITS.includes(def.limit ?? 100) ? (def.limit ?? 100) : 100,
    columns: def.columns ?? [],
  };
}

export function iocToParams(def: IocDefinition, origin?: URLSearchParams): URLSearchParams {
  const params = new URLSearchParams({ tab: 'ioc', type: def.ioc.type, value: def.ioc.value });
  rangeToParams(rangeFromDefinition(def.range, '7d'), params);
  for (const [k, v] of origin ?? []) params.append(k, v);
  return params;
}

/** The URL of the tool that runs this definition (builder or indicator lookup), with where it came from. */
export function definitionToParams(def: SearchDefinition, origin?: URLSearchParams, execute = true): URLSearchParams {
  const params = def.kind === 'ioc' ? iocToParams(def, origin) : draftToParams(definitionToDraft(def), origin);
  if (!execute) {
    params.delete('run');
    params.set('draft', '1');
  }
  return params;
}

/** The indicator lookup of the URL, as a definition (for "Salvar busca" on the IOC tab). */
export function iocDefinitionFrom(type: IocType, value: string, range: RangeValue): IocDefinition {
  return { kind: 'ioc', ioc: { type, value: value.trim() }, range: rangeToDefinition(range) };
}

export function isIocType(value: string | null): value is IocType {
  return value !== null && IOC_KINDS.has(value);
}

function canonical(def: SearchDefinition): unknown {
  const range = def.range ?? { preset: def.kind === 'ioc' ? '7d' : '24h' };
  if (def.kind === 'ioc') return { kind: 'ioc', type: def.ioc.type, value: def.ioc.value.trim(), range };
  return {
    kind: 'events',
    feed: def.feed || null,
    device: def.device_id || null,
    filters: (def.filters ?? []).map((f) => [
      f.field,
      f.op,
      f.op === 'exists' ? null : Array.isArray(f.value) ? f.value.map(String) : String(f.value ?? ''),
    ]),
    text: def.text || null,
    range: { preset: range.preset, from: range.from ?? null, to: range.to ?? null },
    limit: def.limit ?? 100,
    columns: def.columns ?? [],
  };
}

/** Whether two definitions run the same search (defaults and value types aside). */
export function sameDefinition(a: SearchDefinition, b: SearchDefinition): boolean {
  return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
}

// ------------------------------------------------------------------ catalog parameters

/** `v.<nome>=<valor>` parameters of a link. */
export function readVars(params: URLSearchParams): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of params) if (k.startsWith('v.') && k.length > 2) out[k.slice(2)] = v;
  return out;
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6 = /^[0-9A-Fa-f:.]{2,45}$/;
const DOMAIN = /^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9-]{1,63}$/;

function isIp(v: string): boolean {
  return IPV4.test(v) || (v.includes(':') && IPV6.test(v));
}

/** The value of one typed parameter, normalised as the API does (`openedr.datalake_library.check_param`). */
export function checkParam(type: CatalogParamType, raw: string): { value: string } | { error: string } {
  const v = raw.trim();
  if (!v) return { error: 'Informe um valor.' };
  if ([...v].some((ch) => ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127) || v.length > 1024) return { error: 'Valor inválido.' };
  switch (type) {
    case 'ip':
      return isIp(v) ? { value: v.toLowerCase() } : { error: 'Informe um endereço IPv4 ou IPv6 (ex.: 203.0.113.10).' };
    case 'cidr': {
      const [addr, bits, extra] = v.split('/');
      if (extra !== undefined || !isIp(addr)) return { error: 'Informe uma faixa como 203.0.113.0/24 ou 2001:db8::/32.' };
      const v6 = addr.includes(':');
      const max = v6 ? 128 : 32;
      const n = bits === undefined ? max : Number(bits);
      if (!Number.isInteger(n) || n < 0 || n > max) return { error: `O prefixo vai de 0 a ${max}.` };
      if (n < (v6 ? 16 : 8)) return { error: `Faixa larga demais: use ao menos /${v6 ? 16 : 8}.` };
      return { value: `${addr.toLowerCase()}/${n}` };
    }
    case 'sha256':
      return /^[A-Fa-f0-9]{64}$/.test(v) ? { value: v.toLowerCase() } : { error: 'Um SHA-256 tem 64 caracteres hexadecimais.' };
    case 'domain': {
      const d = v.toLowerCase().replace(/\.$/, '');
      return DOMAIN.test(d) ? { value: d } : { error: 'Informe um domínio (ex.: exemplo.com).' };
    }
    case 'port': {
      const n = Number(v);
      return /^\d+$/.test(v) && n >= 1 && n <= 65535 ? { value: String(n) } : { error: 'Uma porta vai de 1 a 65535.' };
    }
    case 'guid':
      return /^[A-Za-z0-9{}_.:-]{1,64}$/.test(v) ? { value: v } : { error: 'GUID inválido.' };
    case 'container':
      return /^[A-Za-z0-9_.-]{1,128}$/.test(v) ? { value: v.toLowerCase() } : { error: 'ID de contêiner inválido.' };
    case 'path':
      return /^(\/|\\|[A-Za-z]:[\\/])/.test(v) ? { value: v } : { error: 'Informe um caminho absoluto (/…, C:\\… ou \\\\…).' };
    default:
      return v.length > 256 && type !== 'text' ? { error: 'No máximo 256 caracteres.' } : { value: v };
  }
}

const TEMPLATE = /\{\{([a-z][a-z0-9_]{0,31})\}\}/g;

function templatesOf(value: unknown): string[] {
  if (typeof value === 'string') return Array.from(value.matchAll(TEMPLATE), (m) => m[1]);
  if (Array.isArray(value)) return value.flatMap(templatesOf);
  if (value && typeof value === 'object') return Object.values(value).flatMap(templatesOf);
  return [];
}

function fill<T>(value: T, values: Record<string, string>): T {
  if (typeof value === 'string') return value.replace(TEMPLATE, (_, name: string) => values[name] ?? '') as T;
  if (Array.isArray(value)) return value.map((v) => fill(v, values)) as T;
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, fill(v, values)])) as T;
  }
  return value;
}

/** Each parameter's value checked and normalised, or the first problem by parameter name. */
export function checkValues(
  entry: CatalogEntry,
  raw: Record<string, string>,
): { values: Record<string, string> } | { errors: Record<string, string> } {
  const values: Record<string, string> = {};
  const errors: Record<string, string> = {};
  for (const p of entry.params) {
    const v = (raw[p.name] ?? '').trim();
    if (!v) {
      if (p.required) errors[p.name] = 'Obrigatório.';
      continue;
    }
    const checked = checkParam(p.type, v);
    if ('error' in checked) errors[p.name] = checked.error;
    else values[p.name] = checked.value;
  }
  return Object.keys(errors).length ? { errors } : { values };
}

/** The catalog entry's definition with these (checked) values; an optional value left empty drops its filters. */
export function resolveCatalog(entry: CatalogEntry, values: Record<string, string>, preset?: DefinitionRange['preset']): SearchDefinition {
  const def = JSON.parse(JSON.stringify(entry.definition)) as SearchDefinition;
  if (def.kind === 'events' && def.filters) {
    def.filters = def.filters.filter((f) => templatesOf(f).every((name) => values[name]));
    if (!def.filters.length) delete def.filters;
  }
  if (preset && preset !== 'custom') def.range = { preset };
  return fill(def, values);
}

/** "Conferir agora nos endpoints": the Live Discover query with the same values, or null without one. */
export function liveDiscoverHref(entry: CatalogEntry, values: Record<string, string>): string | null {
  const live = entry.live_discover;
  if (!live) return null;
  if (!templatesOf(live.vars).every((name) => values[name])) return null;
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(fill(live.vars, values))) params.set(`v.${k}`, v);
  params.set('os', live.sistema);
  return `${LIVE_QUERY_PATH}/${encodeURIComponent(live.id)}?${params.toString()}`;
}

/** The stable link to one catalog search with its values (for other screens and for sharing). */
export function catalogHref(id: string, values: Record<string, string>, opts: { run?: boolean } = {}): string {
  const params = new URLSearchParams({ catalog: id });
  for (const [k, v] of Object.entries(values)) if (v) params.set(`v.${k}`, v);
  if (opts.run) params.set('run', '1');
  return `${DATALAKE_LINK_PATH}?${params.toString()}`;
}
