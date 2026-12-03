import { isApiError } from '../../api/client';
import {
  MATCH_TYPES,
  type Library,
  type LibraryCategory,
  type LibraryQuery,
  type MatchMode,
  type QueryOs,
  type QueryVariable,
  type RunDevice,
  type RunOutcome,
  type RunSummary,
  type SavedQuery,
  type VariableType,
} from '../../api/liveDiscover';
import type { Tone } from '../../components/ui';
import { describeError } from '../../lib/errors';
import { formatNumber } from '../../lib/format';

// ------------------------------------------------------------------ catalogue

export const OS_LABEL: Record<QueryOs, string> = { linux: 'Linux', windows: 'Windows' };

/** A system query with the platforms whose library lists it. */
export interface CatalogQuery extends LibraryQuery {
  os: QueryOs[];
}

export interface Catalog {
  categories: LibraryCategory[];
  queries: CatalogQuery[];
}

/**
 * The catalogue from the server's merged library (`GET /library?os=all`: one request, each query with its
 * platforms). A query without `os` (an older server) is a Linux one.
 */
export function toCatalog(library: Library | undefined): Catalog {
  if (!library) return { categories: [], queries: [] };
  return {
    categories: library.categories,
    queries: library.queries.map((q) => ({ ...q, os: q.os?.length ? q.os : ['linux'] })),
  };
}

export function categoryLabel(categories: LibraryCategory[], id: string): string {
  if (id === 'custom') return 'Personalizada';
  return categories.find((c) => c.id === id)?.label ?? id;
}

/** What the editor is working on: a library query, a saved query or a new (blank) one. */
export interface QuerySource {
  /** `agent:…`/`hunt:…` (library), `saved:<uuid>` or null (new query). */
  ref: string | null;
  title: string;
  description: string;
  category: string;
  mitre: string[];
  sql: string;
  variables: QueryVariable[];
  falsePositives?: string | null;
  references?: string[];
  /** Platforms of a system query (unknown for saved and new queries). */
  os?: QueryOs[];
  library?: LibraryQuery;
  saved?: SavedQuery;
}

export const NEW_QUERY: QuerySource = {
  ref: null,
  title: 'Nova consulta',
  description: '',
  category: 'custom',
  mitre: [],
  sql: '',
  variables: [],
};

export function fromLibrary(q: LibraryQuery | CatalogQuery): QuerySource {
  return {
    ref: q.id,
    os: 'os' in q ? q.os : undefined,
    title: q.title,
    description: q.description,
    category: q.category,
    mitre: q.mitre,
    sql: q.sql,
    variables: q.variables,
    falsePositives: q.false_positives ?? null,
    references: q.references ?? [],
    library: q,
  };
}

export function fromSaved(q: SavedQuery): QuerySource {
  return {
    ref: `saved:${q.id}`,
    title: q.name,
    description: q.description,
    category: q.category,
    mitre: q.mitre,
    sql: q.sql,
    variables: q.variables,
    saved: q,
  };
}

// ------------------------------------------------------------------ placeholders

export const VARIABLE_NAME_RE = /^[a-z][a-z0-9_]{0,31}$/;

export interface PlaceholderScan {
  /** `$$name$$` outside string literals and comments, in order of first use. */
  names: string[];
  /** Placeholders written inside a quoted string (the server refuses them). */
  quoted: string[];
}

/** Finds `$$name$$` placeholders, skipping comments; reports those inside '…' or "…" literals. */
export function scanPlaceholders(sql: string): PlaceholderScan {
  const names: string[] = [];
  const quoted: string[] = [];
  const add = (list: string[], name: string) => {
    if (!list.includes(name)) list.push(name);
  };
  const placeholder = /\$\$([a-z][a-z0-9_]{0,31})\$\$/g;
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (ch === '-' && next === '-') {
      const end = sql.indexOf('\n', i);
      i = end === -1 ? sql.length : end + 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      const end = sql.indexOf('*/', i + 2);
      i = end === -1 ? sql.length : end + 2;
      continue;
    }
    if (ch === "'" || ch === '"') {
      let j = i + 1;
      while (j < sql.length) {
        if (sql[j] === ch) {
          if (sql[j + 1] === ch) {
            j += 2;
            continue;
          }
          break;
        }
        j += 1;
      }
      const literal = sql.slice(i + 1, j);
      for (const m of literal.matchAll(/\$\$([a-z][a-z0-9_]{0,31})\$\$/g)) add(quoted, m[1]);
      i = j + 1;
      continue;
    }
    if (ch === '$' && next === '$') {
      placeholder.lastIndex = i;
      const m = placeholder.exec(sql);
      if (m && m.index === i) {
        add(names, m[1]);
        i += m[0].length;
        continue;
      }
    }
    i += 1;
  }
  return { names, quoted };
}

/** The declared variables used by the SQL, plus string declarations for undeclared placeholders. */
export function effectiveVariables(
  sql: string,
  declared: QueryVariable[],
  extraTypes: Record<string, VariableType> = {},
): { used: QueryVariable[]; undeclared: string[] } {
  const { names } = scanPlaceholders(sql);
  const byName = new Map(declared.map((v) => [v.name, v]));
  const undeclared = names.filter((n) => !byName.has(n));
  const used = names.map(
    (n) =>
      byName.get(n) ?? { name: n, label: n, type: extraTypes[n] ?? 'string', required: true, description: null },
  );
  return { used, undeclared };
}

// ------------------------------------------------------------------ typed values

// The same rules as the server (openedr/livediscover.py `literal`): liveDiscoverVariableCases.json is checked by
// both test suites.

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
// Control characters the server refuses in text (tab is allowed).
// eslint-disable-next-line no-control-regex
const CONTROL = /[\x00-\x08\x0a-\x1f\x7f]/;
const ISO_8601 = /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,6}))?)?(Z|[+-]\d{2}:\d{2})?)?$/;
const MAX_UNIX_TIME = 4_102_444_800; // 2100-01-01

/** The eight 16-bit groups of an IPv6 address, or null when it is not one (an IPv4 tail counts as two). */
export function ipv6Groups(value: string): number[] | null {
  if (!value.includes(':') || value.length > 45 || !/^[0-9a-fA-F:.]+$/.test(value)) return null;
  const halves = value.split('::');
  if (halves.length > 2) return null;
  const part = (s: string) => (s === '' ? [] : s.split(':'));
  const head = part(halves[0]);
  const tail = halves.length === 2 ? part(halves[1]) : [];
  const all = [...head, ...tail];
  if (all.some((g) => g === '')) return null; // a single leading/trailing ':' or ':::'
  const last = all[all.length - 1] ?? '';
  const v4 = last.includes('.') ? last : null;
  if (v4 !== null && !IPV4.test(v4)) return null;
  const hex = (list: string[]) => {
    const out: number[] = [];
    for (const g of list) {
      if (g.includes('.')) {
        const [a, b, c, d] = g.split('.').map(Number);
        out.push(a * 256 + b, c * 256 + d);
      } else if (/^[0-9a-fA-F]{1,4}$/.test(g)) out.push(parseInt(g, 16));
      else return null;
    }
    return out;
  };
  if (all.slice(0, -1).some((g) => g.includes('.'))) return null; // the IPv4 tail can only be last
  const h = hex(head);
  const t = hex(tail);
  if (!h || !t) return null;
  if (halves.length === 2) {
    if (h.length + t.length > 7) return null;
    return [...h, ...Array<number>(8 - h.length - t.length).fill(0), ...t];
  }
  return h.length === 8 ? h : null;
}

export function isIp(value: string): boolean {
  return IPV4.test(value) || ipv6Groups(value) !== null;
}

/** An `ip_or_cidr` value: an address or `address/prefix`. */
export function parseNetwork(raw: string): { version: 4 | 6; prefix: number; groups: number[] } | null {
  const value = raw.trim();
  if (!/^[0-9A-Fa-f:.]+(\/\d{1,3})?$/.test(value)) return null;
  const [addr, len] = value.split('/');
  if (IPV4.test(addr)) {
    const prefix = len === undefined ? 32 : Number(len);
    return prefix <= 32 ? { version: 4, prefix, groups: addr.split('.').map(Number) } : null;
  }
  const groups = ipv6Groups(addr);
  if (!groups) return null;
  const prefix = len === undefined ? 128 : Number(len);
  return prefix <= 128 ? { version: 6, prefix, groups } : null;
}

/**
 * Whether a range compiles to the agent's `ip_in_cidr` (exige agentes que anunciam `liveQueryCidr`): IPv4 /8 /16 /24
 * and IPv6 prefixes of whole non-zero groups are a text prefix every agent matches; a single address is an equality.
 */
export function needsCidrFunction(raw: string): boolean {
  const net = parseNetwork(raw);
  if (!net) return false;
  if (net.version === 4) return ![8, 16, 24, 32].includes(net.prefix);
  if (net.prefix === 128) return false;
  if (net.prefix === 0 || net.prefix % 16 !== 0) return true;
  return net.groups.slice(0, net.prefix / 16).some((g) => g === 0);
}

function unixTimeError(value: string): string | null {
  const message = 'Informe segundos desde 1970 ou uma data ISO-8601 (ex.: 2026-01-31T08:00).';
  let seconds: number;
  if (/^-?\d{1,12}$/.test(value)) seconds = Number(value);
  else {
    const m = ISO_8601.exec(value);
    if (!m) return message;
    const [, y, mo, d, h = '0', mi = '0', s = '0', , offset] = m;
    const parts = [y, mo, d, h, mi, s].map(Number);
    const utc = Date.UTC(parts[0], parts[1] - 1, parts[2], parts[3], parts[4], parts[5]);
    const back = new Date(utc);
    if (
      back.getUTCFullYear() !== parts[0] ||
      back.getUTCMonth() !== parts[1] - 1 ||
      back.getUTCDate() !== parts[2] ||
      back.getUTCHours() !== parts[3] ||
      back.getUTCMinutes() !== parts[4] ||
      back.getUTCSeconds() !== parts[5]
    )
      return message;
    let shift = 0;
    if (offset && offset !== 'Z') {
      const [oh, om] = offset.slice(1).split(':').map(Number);
      if (oh > 23 || om > 59) return message;
      shift = (offset[0] === '-' ? -1 : 1) * (oh * 3600 + om * 60);
    }
    seconds = Math.floor(utc / 1000) - shift;
  }
  return seconds >= 0 && seconds <= MAX_UNIX_TIME ? null : 'Informe um horário entre 1970 e 2100.';
}

export const VARIABLE_TYPE_LABEL: Record<VariableType, string> = {
  string: 'Texto',
  integer: 'Número inteiro',
  path: 'Caminho absoluto',
  sha256: 'SHA-256',
  md5: 'MD5',
  ip: 'Endereço IP',
  ip_or_cidr: 'IP ou faixa (CIDR)',
  username: 'Nome de usuário',
  process_name: 'Nome de processo',
  port: 'Porta',
  unix_time: 'Horário (Unix ou ISO-8601)',
};

const PLACEHOLDER_HINT: Partial<Record<VariableType, string>> = {
  path: '/usr/bin/exemplo',
  sha256: '64 caracteres hexadecimais',
  md5: '32 caracteres hexadecimais',
  ip: '203.0.113.10',
  ip_or_cidr: '203.0.113.10 ou 10.0.0.0/8',
  port: '0–65535',
  unix_time: 'ex.: 1760000000 ou 2026-01-31T08:00',
};

export function variablePlaceholder(type: VariableType): string | undefined {
  return PLACEHOLDER_HINT[type];
}

/** Client-side check mirroring the server's typed substitution; returns a pt-BR error or null. */
export function validateVariable(v: QueryVariable, raw: string | undefined, mode: MatchMode = 'exact'): string | null {
  const value = (raw ?? '').trim();
  if (value === '') return v.required ? 'Obrigatório.' : null;
  if (CONTROL.test(value)) return 'Caractere de controle não é aceito.';
  switch (v.type) {
    case 'string':
      return value.length > 1024 ? 'No máximo 1024 caracteres.' : null;
    case 'integer':
      return /^-?\d{1,18}$/.test(value) ? null : 'Informe um número inteiro.';
    case 'unix_time':
      return unixTimeError(value);
    case 'port': {
      const message = 'Informe uma porta entre 0 e 65535.';
      if (!/^-?\d{1,18}$/.test(value)) return message;
      const n = Number(value);
      return n >= 0 && n <= 65535 ? null : message;
    }
    case 'path':
      if (value.length > 4096) return 'No máximo 4096 caracteres.';
      if (mode === 'contains') return null; // a piece of a path
      return value.startsWith('/') || /^[A-Za-z]:[\\/]/.test(value) || value.startsWith('\\\\')
        ? null
        : 'Informe um caminho absoluto (ex.: /var/log ou C:\\Windows).';
    case 'sha256':
      return /^[0-9a-fA-F]{64}$/.test(value) ? null : 'SHA-256 tem 64 caracteres hexadecimais.';
    case 'md5':
      return /^[0-9a-fA-F]{32}$/.test(value) ? null : 'MD5 tem 32 caracteres hexadecimais.';
    case 'ip':
      if (value.includes('%') || value.includes('/'))
        return 'Informe um único endereço IPv4 ou IPv6 (sem % nem /): esta consulta não aceita faixas.';
      return isIp(value) ? null : 'Informe um endereço IPv4 ou IPv6.';
    case 'ip_or_cidr':
      if (value.includes('%') || value.includes('*'))
        return 'Para uma faixa, use a notação CIDR (ex.: 10.0.0.0/8 ou 192.168.1.0/24), não % ou *.';
      return parseNetwork(value) ? null : 'Informe um IP (203.0.113.10) ou uma faixa CIDR (10.0.0.0/8).';
    case 'username':
      return /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}\$?$/.test(value)
        ? null
        : 'Nome de usuário inválido (letras, números, _ . -; pode terminar em $).';
    case 'process_name':
      return value.length <= 255 && !value.includes('/') ? null : 'Só o nome do processo, sem "/".';
    default:
      return null;
  }
}

// ------------------------------------------------------------------ match modes

export const MATCH_LABEL: Record<MatchMode, string> = {
  exact: 'é igual a',
  contains: 'contém',
  prefix: 'começa com',
};

/** The comparisons a variable offers (the first is the declared `match`'s position in that list). */
export function matchModes(v: QueryVariable): MatchMode[] {
  return v.match_modes?.length ? v.match_modes : [v.match ?? 'exact'];
}

export function defaultMatch(v: QueryVariable): MatchMode {
  return v.match ?? matchModes(v)[0];
}

export function acceptsMatch(type: VariableType): boolean {
  return MATCH_TYPES.includes(type);
}

/**
 * A non-blocking hint for what was typed: a `%`/`*` in a variable compared by pattern is searched as text (the
 * selector does "contém"/"começa com"); a range that needs `ip_in_cidr`.
 */
export function variableHint(v: QueryVariable, raw: string | undefined): string | null {
  const value = (raw ?? '').trim();
  if (!value) return null;
  if (acceptsMatch(v.type) && /[%*]/.test(value)) {
    return matchModes(v).length > 1
      ? `“${value.includes('%') ? '%' : '*'}” é procurado como texto: para buscar parte do valor, escolha “contém” ou “começa com”.`
      : `“${value.includes('%') ? '%' : '*'}” é procurado como texto, não como curinga.`;
  }
  if (v.type === 'ip_or_cidr' && parseNetwork(value) && needsCidrFunction(value)) {
    return 'Esta faixa usa a função ip_in_cidr: só agentes com suporte a ela executam. /8, /16 e /24 funcionam em qualquer agente.';
  }
  return null;
}

// ------------------------------------------------------------------ labels

export const COST_LABEL: Record<string, string> = { low: 'custo baixo', medium: 'custo médio', high: 'custo alto' };
export const COST_TONE: Record<string, Tone> = { low: 'success', medium: 'warning', high: 'danger' };

export const PRIVILEGE_LABEL: Record<string, string> = {
  root_optional: 'root opcional',
  root_required: 'requer root',
};

export const NEEDS_LABEL: Record<string, string> = {
  sensor: 'requer sensor',
  log_sources: 'requer logs',
  root: 'requer root',
};

export const VALIDATION_LABEL: Record<string, string> = {
  unavailable: 'indisponível no teste',
  truncated: 'truncada no teste',
  not_run: 'não validada',
  invalid: 'inválida no teste',
  failed: 'falhou no teste',
  timeout: 'tempo esgotado no teste',
  too_large: 'grande demais no teste',
  too_expensive: 'cara demais no teste',
};

export function validationLabel(status: string): string {
  return VALIDATION_LABEL[status] ?? `teste: ${status}`;
}

export const OUTCOME_LABEL: Record<RunOutcome, string> = {
  pending: 'Na fila',
  running: 'Executando',
  ok: 'Concluído',
  empty: 'Sem resultados',
  truncated: 'Resultado descartado pelo agente (acima de 128 KiB): refine a consulta',
  invalid: 'Consulta inválida',
  unavailable: 'Indisponível no host',
  too_large: 'Resultado grande demais (use LIMIT)',
  too_expensive: 'Consulta cara demais: reduza a janela de tempo ou os JOINs',
  timeout: 'Tempo esgotado',
  failed: 'Falhou',
  rejected: 'Rejeitado pelo agente',
  expired: 'Expirado',
  cancelled: 'Cancelado',
};

export const OUTCOME_TONE: Record<RunOutcome, Tone> = {
  pending: 'pending',
  running: 'info',
  ok: 'success',
  empty: 'neutral',
  truncated: 'warning',
  invalid: 'danger',
  unavailable: 'warning',
  too_large: 'warning',
  too_expensive: 'warning',
  timeout: 'danger',
  failed: 'danger',
  rejected: 'danger',
  expired: 'neutral',
  cancelled: 'neutral',
};

export function outcomeLabel(outcome: string): string {
  return Object.prototype.hasOwnProperty.call(OUTCOME_LABEL, outcome) ? OUTCOME_LABEL[outcome as RunOutcome] : outcome;
}

/** A device's situation in a run. A result the agent cut at whole rows (agent contract §6.7) says how many of the
 *  query's rows arrived; an older agent sends a cut result empty, so it keeps the plain label. */
export function deviceOutcomeLabel(d: Pick<RunDevice, 'outcome' | 'rows' | 'rows_total'>): string {
  if (d.outcome === 'truncated' && d.rows !== null && d.rows !== undefined) {
    const total = d.rows_total !== null && d.rows_total !== undefined ? ` de ${formatNumber(d.rows_total)}` : '';
    return `Resultado parcial: ${formatNumber(d.rows)}${total} linhas (o agente envia até 128 KiB): refine a consulta`;
  }
  return outcomeLabel(d.outcome);
}

export function outcomeTone(outcome: string): Tone {
  return Object.prototype.hasOwnProperty.call(OUTCOME_TONE, outcome) ? OUTCOME_TONE[outcome as RunOutcome] : 'neutral';
}

export const COUNT_LABEL: Record<string, string> = {
  pending: 'na fila',
  running: 'executando',
  succeeded: 'concluídos',
  failed: 'falharam',
  rejected: 'rejeitados',
  expired: 'expirados',
  cancelled: 'cancelados',
};

export const COUNT_TONE: Record<string, Tone> = {
  pending: 'pending',
  running: 'info',
  succeeded: 'success',
  failed: 'danger',
  rejected: 'danger',
  expired: 'neutral',
  cancelled: 'neutral',
};

const RUN_ERRORS: Record<string, string> = {
  invalid_variable: 'Valor de variável inválido para o tipo declarado.',
  unknown_variable: 'A consulta usa uma variável ($$nome$$) que não foi declarada.',
  missing_variable: 'Preencha todas as variáveis obrigatórias.',
  invalid_sql: 'O SQL foi recusado: só é aceita uma instrução SELECT (ou WITH … SELECT).',
  no_devices: 'Nenhum dispositivo elegível para o alvo escolhido (confira o filtro "Somente online").',
  too_many_devices: 'O alvo passa do limite de dispositivos por execução; refine a seleção.',
  too_many_active_runs: 'Você já tem execuções demais em andamento; aguarde uma terminar.',
  cidr_unsupported:
    'A faixa de IP exige a função ip_in_cidr, que alguns agentes do alvo não têm: use /8, /16 ou /24, restrinja o alvo ou atualize os agentes.',
  name_taken: 'Já existe uma consulta com esse nome.',
};

/** Error text for Live Discover operations (known codes in pt-BR, the rest as the console does). */
export function liveDiscoverError(err: unknown): { title: string; detail?: string } {
  if (isApiError(err) && Object.prototype.hasOwnProperty.call(RUN_ERRORS, err.code)) {
    return { title: RUN_ERRORS[err.code], detail: err.serverMessage || undefined };
  }
  return describeError(err);
}

/** Library text search: title, description, id, tables and MITRE ids. */
export function matchesSearch(q: LibraryQuery, needle: string): boolean {
  if (!needle) return true;
  const n = needle.toLowerCase();
  return (
    q.title.toLowerCase().includes(n) ||
    q.description.toLowerCase().includes(n) ||
    q.id.toLowerCase().includes(n) ||
    q.tables.some((t) => t.toLowerCase().includes(n)) ||
    q.mitre.some((m) => m.toLowerCase().includes(n))
  );
}

// ------------------------------------------------------------------ run results

/** How a device's answer reads in the run summary. */
export type OutcomeGroup = 'done' | 'waiting' | 'noresponse' | 'error';

export const OUTCOME_GROUPS: OutcomeGroup[] = ['done', 'waiting', 'noresponse', 'error'];

export const OUTCOME_GROUP_LABEL: Record<OutcomeGroup, string> = {
  done: 'Concluídos',
  waiting: 'Aguardando',
  noresponse: 'Sem resposta',
  error: 'Com erro',
};

export const OUTCOME_GROUP_HINT: Record<OutcomeGroup, string> = {
  done: 'Responderam (com ou sem linhas).',
  waiting: 'Na fila ou executando: o agente ainda não respondeu.',
  noresponse: 'Não buscaram a consulta a tempo (expirada) ou foram cancelados.',
  error: 'Consulta inválida, indisponível no host, grande demais, tempo esgotado, rejeitada ou falha.',
};

export const OUTCOME_GROUP_TONE: Record<OutcomeGroup, Tone> = {
  done: 'success',
  waiting: 'info',
  noresponse: 'neutral',
  error: 'danger',
};

export function outcomeGroup(outcome: string): OutcomeGroup {
  switch (outcome) {
    case 'ok':
    case 'empty':
      return 'done';
    case 'pending':
    case 'running':
      return 'waiting';
    case 'expired':
    case 'cancelled':
      return 'noresponse';
    default:
      return 'error';
  }
}

/** Sort for result cells (all strings): numbers numerically, the rest in natural order. */
export function compareCells(a: string | undefined, b: string | undefined): number {
  const x = a ?? '';
  const y = b ?? '';
  const nx = x.trim() === '' ? NaN : Number(x);
  const ny = y.trim() === '' ? NaN : Number(y);
  if (!Number.isNaN(nx) && !Number.isNaN(ny)) return nx - ny;
  return x.localeCompare(y, 'pt-BR', { numeric: true, sensitivity: 'base' });
}

/**
 * What to load in the editor to run a past run again: its library or saved query when it still
 * exists (with the same variable values), otherwise the SQL as an ad hoc query.
 */
export function sourceFromRun(
  run: RunSummary,
  catalog: CatalogQuery[],
  saved: SavedQuery[],
): { source: QuerySource; sql: string; values: Record<string, string> } {
  const template = run.template_sql || run.sql;
  const values = run.variables ?? {};
  const ref = run.query_ref;
  let source: QuerySource | null = null;
  if (ref?.startsWith('saved:')) {
    const q = saved.find((s) => `saved:${s.id}` === ref);
    if (q) source = fromSaved(q);
  } else if (ref) {
    const q = catalog.find((c) => c.id === ref);
    if (q) source = fromLibrary(q);
  }
  if (!source) return { source: { ...NEW_QUERY, title: run.name || NEW_QUERY.title }, sql: template, values };
  return { source, sql: template, values: { ...defaultValues(source), ...values } };
}

export function defaultValues(source: QuerySource): Record<string, string> {
  return Object.fromEntries(source.variables.map((v) => [v.name, v.default ?? '']));
}

export function defaultMatches(variables: QueryVariable[]): Record<string, MatchMode> {
  return Object.fromEntries(variables.filter((v) => matchModes(v).length > 1).map((v) => [v.name, defaultMatch(v)]));
}

// ------------------------------------------------------------------ routes (a contract: other screens link here)

export const CATALOG_PATH = '/investigation/live-discover';
export const NEW_QUERY_PATH = `${CATALOG_PATH}/new`;

export interface QueryLinkOptions {
  /** Pre-filled values: `?v.<variável>=<valor>`. */
  values?: Record<string, string>;
  /** Pre-chosen comparisons: `?m.<variável>=exact|contains|prefix`. */
  match?: Record<string, MatchMode>;
  /** The platform the analyst came for: `?os=linux|windows`. */
  os?: QueryOs;
  /** A run whose results open below: `?run=<id>`. */
  run?: string;
}

/**
 * The execution page of a catalogue or saved query: `/investigation/live-discover/query/<id>` (the id URL-encoded,
 * e.g. `hunt%3Aioc_connections_to_ip`; the page also takes it unencoded).
 */
export function queryPath(ref: string, opts: QueryLinkOptions = {}): string {
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(opts.values ?? {})) if (v !== '') params.set(`v.${k}`, v);
  for (const [k, v] of Object.entries(opts.match ?? {})) params.set(`m.${k}`, v);
  if (opts.os) params.set('os', opts.os);
  if (opts.run) params.set('run', opts.run);
  const search = params.toString();
  return `${CATALOG_PATH}/query/${encodeURIComponent(ref)}${search ? `?${search}` : ''}`;
}

const MATCH_SET = new Set<string>(['exact', 'contains', 'prefix']);

/** `?v.<name>` values and `?m.<name>` comparisons of the URL (only names the query declares, only offered modes). */
export function prefillFromParams(
  params: URLSearchParams,
  variables: QueryVariable[],
): { values: Record<string, string>; match: Record<string, MatchMode> } {
  const values: Record<string, string> = {};
  const match: Record<string, MatchMode> = {};
  for (const v of variables) {
    const value = params.get(`v.${v.name}`);
    if (value !== null) values[v.name] = value.slice(0, 4096);
    const mode = params.get(`m.${v.name}`);
    if (mode && MATCH_SET.has(mode) && matchModes(v).includes(mode as MatchMode)) match[v.name] = mode as MatchMode;
  }
  return { values, match };
}

/** Undeclared `?v.<name>` of an ad hoc query (its variables are only known once the SQL is read). */
export function rawPrefill(params: URLSearchParams): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of params) if (k.startsWith('v.') && VARIABLE_NAME_RE.test(k.slice(2))) out[k.slice(2)] = v.slice(0, 4096);
  return out;
}

export function parseOs(value: string | null): QueryOs | null {
  return value === 'linux' || value === 'windows' ? value : null;
}

/** What the run history's "Abrir no editor" opens: the query's page with the run's values, or a new ad hoc query. */
export function reopenLocation(
  run: RunSummary,
  catalog: CatalogQuery[],
  saved: SavedQuery[],
): { path: string; state?: { sql: string; title?: string } } {
  const { source, sql } = sourceFromRun(run, catalog, saved);
  const opts = { values: run.variables ?? {}, match: run.match ?? {}, run: run.id };
  if (source.ref === null) {
    const params = new URLSearchParams({ run: run.id });
    for (const [k, v] of Object.entries(opts.values)) params.set(`v.${k}`, v);
    return { path: `${NEW_QUERY_PATH}?${params}`, state: { sql, title: run.name } };
  }
  return { path: queryPath(source.ref, opts), state: sql !== source.sql ? { sql } : undefined };
}

// ------------------------------------------------------------------ catalogue filters (kept in the URL)

export type OriginFilter = 'all' | 'catalog' | 'saved';
export type OsFilter = 'all' | QueryOs;
export type CostFilter = '' | 'low' | 'medium' | 'high';
export type PrivFilter = '' | 'no_root' | 'root';

export interface CatalogFilters {
  search: string;
  origin: OriginFilter;
  os: OsFilter;
  cost: CostFilter;
  priv: PrivFilter;
  /** Only queries that need neither the sensor nor the log sources. */
  noSources: boolean;
  /** A category id ('' = every category). */
  category: string;
}

export const NO_FILTERS: CatalogFilters = {
  search: '',
  origin: 'all',
  os: 'all',
  cost: '',
  priv: '',
  noSources: false,
  category: '',
};

const ORIGINS: readonly string[] = ['catalog', 'saved'];
const COSTS: readonly string[] = ['low', 'medium', 'high'];
const PRIVS: readonly string[] = ['no_root', 'root'];
const pick = <T extends string>(value: string | null, allowed: readonly string[], fallback: T): T =>
  value !== null && allowed.includes(value) ? (value as T) : fallback;

/** `?search=&origin=catalog|saved&os=linux|windows&cost=low|medium|high&privilege=no_root|root&sources=none&category=` */
export function filtersFromParams(p: URLSearchParams): CatalogFilters {
  return {
    search: (p.get('search') ?? '').slice(0, 200),
    origin: pick<OriginFilter>(p.get('origin'), ORIGINS, 'all'),
    os: parseOs(p.get('os')) ?? 'all',
    cost: pick<CostFilter>(p.get('cost'), COSTS, ''),
    priv: pick<PrivFilter>(p.get('privilege'), PRIVS, ''),
    noSources: p.get('sources') === 'none',
    category: (p.get('category') ?? '').slice(0, 64),
  };
}

export function filtersToParams(f: CatalogFilters, base?: URLSearchParams): URLSearchParams {
  const p = new URLSearchParams(base);
  for (const k of ['search', 'origin', 'os', 'cost', 'privilege', 'sources', 'category']) p.delete(k);
  if (f.search.trim()) p.set('search', f.search);
  if (f.origin !== 'all') p.set('origin', f.origin);
  if (f.os !== 'all') p.set('os', f.os);
  if (f.cost) p.set('cost', f.cost);
  if (f.priv) p.set('privilege', f.priv);
  if (f.noSources) p.set('sources', 'none');
  if (f.category) p.set('category', f.category);
  return p;
}

/** How many of the "Mais filtros" are set. */
export function advancedCount(f: CatalogFilters): number {
  return (f.cost ? 1 : 0) + (f.priv ? 1 : 0) + (f.noSources ? 1 : 0);
}

export function isFiltering(f: CatalogFilters): boolean {
  return f.search.trim() !== '' || f.os !== 'all' || advancedCount(f) > 0 || f.category !== '';
}

export function filterCatalog(queries: CatalogQuery[], f: CatalogFilters): CatalogQuery[] {
  if (f.origin === 'saved') return [];
  const needle = f.search.trim();
  return queries.filter(
    (q) =>
      (f.os === 'all' || q.os.includes(f.os)) &&
      (!f.category || q.category === f.category) &&
      (!f.cost || q.cost === f.cost) &&
      (!f.priv || (f.priv === 'root' ? q.privilege !== 'none' : q.privilege !== 'root_required')) &&
      (!f.noSources || !q.needs.some((n) => n === 'sensor' || n === 'log_sources')) &&
      matchesSearch(q, needle),
  );
}

/** Saved queries carry no platform, cost or privilege: those filters hide them; the search and category do not. */
export function filterSaved(saved: SavedQuery[], f: CatalogFilters): SavedQuery[] {
  if (f.origin === 'catalog' || advancedCount(f) > 0) return [];
  const n = f.search.trim().toLowerCase();
  return saved
    .filter(
      (q) =>
        (!f.category || q.category === f.category) &&
        (!n || q.name.toLowerCase().includes(n) || q.description.toLowerCase().includes(n) || q.sql.toLowerCase().includes(n)),
    )
    .sort((a, b) => a.name.localeCompare(b.name, 'pt-BR'));
}

/** Catalogue queries by category, in the catalogue's category order (unknown categories last). */
export function groupByCategory(
  queries: CatalogQuery[],
  categories: LibraryCategory[],
): { id: string; label: string; description: string; items: CatalogQuery[] }[] {
  const byCat = new Map<string, CatalogQuery[]>();
  for (const q of queries) {
    const list = byCat.get(q.category);
    if (list) list.push(q);
    else byCat.set(q.category, [q]);
  }
  const known = categories.map((c) => c.id);
  const order = [...known, ...[...byCat.keys()].filter((id) => !known.includes(id))];
  return order
    .filter((id) => byCat.has(id))
    .map((id) => ({
      id,
      label: categoryLabel(categories, id),
      description: categories.find((c) => c.id === id)?.description ?? '',
      items: byCat.get(id)!,
    }));
}

export interface RecentQuery {
  ref: string;
  title: string;
  at: string;
  library?: CatalogQuery;
  saved?: SavedQuery;
}

/**
 * "Usadas recentemente": the queries of the user's own runs (newest first, once each) that still exist in the
 * catalogue or among the saved queries. Derived from `GET /runs?mine=true`: nothing else is stored.
 */
export function recentQueries(
  runs: RunSummary[] | undefined,
  catalog: CatalogQuery[],
  saved: SavedQuery[],
  limit = 6,
): RecentQuery[] {
  const out: RecentQuery[] = [];
  const seen = new Set<string>();
  const byId = new Map(catalog.map((q) => [q.id, q]));
  for (const r of runs ?? []) {
    const ref = r.query_ref;
    if (!ref || seen.has(ref)) continue;
    seen.add(ref);
    if (ref.startsWith('saved:')) {
      const q = saved.find((s) => `saved:${s.id}` === ref);
      if (q) out.push({ ref, title: q.name, at: r.created_at, saved: q });
    } else {
      const q = byId.get(ref);
      if (q) out.push({ ref, title: q.title, at: r.created_at, library: q });
    }
    if (out.length >= limit) break;
  }
  return out;
}
