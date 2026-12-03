/** Pure helpers over policy content (immutable updates, comparison, diff, client-side checks). */
import type {
  CustomQuery,
  FieldMeta,
  PolicyContent,
  PolicyTypeMeta,
  ScheduledQueries,
  ScheduledQueryCatalog,
  SectionMeta,
} from '../../api/policies';

export type Path = readonly string[];

export function pathKey(path: Path): string {
  return JSON.stringify(path);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function clone<T>(value: T): T {
  return value === undefined ? value : (JSON.parse(JSON.stringify(value)) as T);
}

export function getAt(obj: unknown, path: Path): unknown {
  let node: unknown = obj;
  for (const key of path) {
    if (!isRecord(node)) return undefined;
    node = node[key];
  }
  return node;
}

/** Returns a copy of `obj` with `value` at `path` (`undefined` removes the key). */
export function setAt<T extends Record<string, unknown>>(obj: T, path: Path, value: unknown): T {
  if (path.length === 0) return value as T;
  const [head, ...rest] = path;
  const copy: Record<string, unknown> = { ...obj };
  if (rest.length === 0) {
    if (value === undefined) delete copy[head];
    else copy[head] = value;
    return copy as T;
  }
  const child = isRecord(copy[head]) ? (copy[head] as Record<string, unknown>) : {};
  copy[head] = setAt(child, rest, value);
  return copy as T;
}

export function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((item, i) => deepEqual(item, b[i]));
  }
  if (isRecord(a) && isRecord(b)) {
    const ka = Object.keys(a).filter((k) => a[k] !== undefined);
    const kb = Object.keys(b).filter((k) => b[k] !== undefined);
    if (ka.length !== kb.length) return false;
    return ka.every((k) => deepEqual(a[k], b[k]));
  }
  // null and absent mean the same thing for nullable settings
  return (a === null || a === undefined) && (b === null || b === undefined);
}

export function allFields(meta: PolicyTypeMeta): FieldMeta[] {
  return meta.sections.flatMap((s: SectionMeta) => s.fields);
}

/** Telemetry tables compared without `paths` (edited by the separate path_list field). */
export function withoutPaths(tables: unknown): Record<string, unknown> {
  if (!isRecord(tables)) return {};
  const out: Record<string, unknown> = {};
  for (const [name, cfg] of Object.entries(tables)) {
    if (isRecord(cfg)) {
      const { paths: _paths, ...rest } = cfg;
      out[name] = rest;
    } else {
      out[name] = cfg;
    }
  }
  return out;
}

/** A field's value, or what the agent applies when the key is absent (`absent`, e.g. Windows AMSI flags). */
export function effectiveAt(meta: PolicyTypeMeta, content: PolicyContent, path: string[]): unknown {
  const value = getAt(content, path);
  if (value !== undefined) return value;
  return allFields(meta).find((f) => deepEqual(f.path, path))?.absent ?? undefined;
}

export function fieldDeviates(field: FieldMeta, content: PolicyContent): boolean {
  if (!field.advisory) return false;
  const value = getAt(content, field.path) ?? field.absent ?? undefined;
  if (field.type === 'telemetry_tables') return !deepEqual(withoutPaths(value), withoutPaths(field.recommended));
  return !deepEqual(value, field.recommended);
}

export function countDeviations(meta: PolicyTypeMeta, content: PolicyContent): number {
  return allFields(meta).filter((f) => fieldDeviates(f, content)).length;
}

/** Settings `after` changes relative to `before` in a way that weakens protection: an advisory setting moved
 * away from the recommended value, or entries added to a risky list (exclusions, isolation exceptions). */
export function weakenings(meta: PolicyTypeMeta, before: PolicyContent, after: PolicyContent): FieldMeta[] {
  return allFields(meta).filter((f) => {
    if (!f.advisory && !f.risky) return false;
    const a = effectiveAt(meta, before, f.path);
    const b = effectiveAt(meta, after, f.path);
    if (deepEqual(a, b)) return false;
    if (Array.isArray(b)) {
      if (!f.risky) return fieldDeviates(f, after);
      const old = Array.isArray(a) ? a : [];
      return b.some((x) => !old.some((y) => deepEqual(x, y)));
    }
    return fieldDeviates(f, after) || (f.risky && !f.advisory && deepEqual(a, f.recommended));
  });
}

/** Content with the recommended value of one field (telemetry tables keep the watched paths). */
export function restoreField(field: FieldMeta, content: PolicyContent): PolicyContent {
  if (field.type === 'telemetry_tables') {
    const current = getAt(content, field.path);
    const restored = clone(field.recommended) as Record<string, Record<string, unknown>>;
    if (isRecord(current)) {
      for (const [name, cfg] of Object.entries(current)) {
        if (isRecord(cfg) && cfg.paths !== undefined && isRecord(restored[name])) restored[name].paths = cfg.paths;
      }
    }
    return setAt(content, field.path, restored);
  }
  return setAt(content, field.path, clone(field.recommended));
}

// ------------------------------------------------------------------ diff

export interface Leaf {
  path: string[];
  value: unknown;
}

/** Flattens objects to leaves; arrays and primitives are leaves. */
export function flatten(value: unknown, prefix: string[] = [], out: Map<string, Leaf> = new Map()): Map<string, Leaf> {
  if (isRecord(value) && Object.keys(value).length > 0) {
    for (const [k, v] of Object.entries(value)) flatten(v, [...prefix, k], out);
  } else if (prefix.length > 0) {
    out.set(pathKey(prefix), { path: prefix, value });
  }
  return out;
}

export interface Change {
  path: string[];
  before: unknown;
  after: unknown;
}

export function diffContent(before: unknown, after: unknown): Change[] {
  const a = flatten(before);
  const b = flatten(after);
  const keys = new Set([...a.keys(), ...b.keys()]);
  const changes: Change[] = [];
  for (const key of keys) {
    const va = a.get(key);
    const vb = b.get(key);
    if (!deepEqual(va?.value, vb?.value)) {
      changes.push({ path: (va ?? vb)!.path, before: va?.value, after: vb?.value });
    }
  }
  return changes.sort((x, y) => pathKey(x.path).localeCompare(pathKey(y.path)));
}

/** Human label for a content path: the deepest field whose path is a prefix, plus the rest. */
export function labelForPath(meta: PolicyTypeMeta | undefined, path: Path): string {
  let best: FieldMeta | undefined;
  for (const field of meta ? allFields(meta) : []) {
    const prefix = field.path.length <= path.length && field.path.every((k, i) => path[i] === k);
    if (prefix && (!best || field.path.length > best.path.length)) best = field;
  }
  if (!best) return path.join(' › ');
  const rest = path.slice(best.path.length);
  if (best.tables && rest.length > 0) {
    const table = best.tables.find((t) => t.name === rest[0]);
    if (table) return [best.label, table.label, ...rest.slice(1)].join(' › ');
  }
  return [best.label, ...rest].join(' › ');
}

export function formatValue(value: unknown): string {
  if (value === undefined || value === null) return '—';
  if (value === true) return 'Ligado';
  if (value === false) return 'Desligado';
  if (Array.isArray(value)) {
    if (value.length === 0) return '(vazio)';
    return value.map((v) => (typeof v === 'object' ? JSON.stringify(v) : String(v))).join(', ');
  }
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

// ------------------------------------------------------------------ client-side checks (the server validates again)

export const SHA256_RE = /^[0-9a-f]{64}$/;
export const QUERY_NAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const CIDR_RE = /^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F:]+)\/[0-9]{1,3}$/;

export function checkPath(p: string): string | null {
  if (!p.startsWith('/')) return 'O caminho precisa ser absoluto (começar com /).';
  if ([...p].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)) return 'O caminho tem caracteres de controle.';
  if (p.split('/').some((s) => s === '..' || s === '.')) return 'O caminho não pode ter "." ou "..".';
  if (p.length > 1024) return 'Caminho longo demais.';
  return null;
}

/** Shape of a Windows scan exclusion; the server applies the agent's full grammar (system trees, executables). */
export function checkWindowsPattern(p: string): string | null {
  if ([...p].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)) return 'O padrão tem caracteres de controle.';
  if (/["<>|/]/.test(p)) return 'Use \\ como separador; " < > | e / não são aceitos.';
  if (p.startsWith('\\\\')) return 'Caminhos de rede (\\\\servidor) não são aceitos.';
  if (new TextEncoder().encode(p).length > 512) return 'Padrão longo demais.';
  if (!p.includes('\\')) return p.includes(':') ? 'Nome de arquivo inválido.' : null;
  if (!/^([A-Za-z]:|%[A-Za-z0-9()]+%)\\/.test(p)) return 'Comece com a letra do drive (C:\\) ou uma variável como %ProgramData%\\.';
  if (p.split('\\').some((s, i, all) => (s === '' && i !== all.length - 1) || s === '.' || s === '..' || s.includes('**')))
    return 'O padrão não pode ter níveis vazios, "." , ".." ou "**".';
  return null;
}

/** Shape of a FIM rule path; the server applies the agent's full grammar (variables, 8.3 names, limits). */
export function checkFimPath(kind: 'file' | 'registry', p: string): string | null {
  if (!p) return 'Informe o caminho.';
  if ([...p].some((c) => c.charCodeAt(0) < 32 || (c.charCodeAt(0) >= 127 && c.charCodeAt(0) <= 159)))
    return 'O caminho tem caracteres de controle.';
  if (new TextEncoder().encode(p).length > 512) return 'Caminho longo demais.';
  const parts = (p.endsWith('\\') ? p.slice(0, -1) : p).split('\\');
  if (kind === 'registry') {
    if (!/^(HKLM|HKEY_LOCAL_MACHINE|HKU|HKEY_USERS|HKCU|HKEY_CURRENT_USER|HKCR|HKEY_CLASSES_ROOT)$/i.test(parts[0]))
      return 'Comece com HKLM\\, HKCU\\, HKU\\ ou HKCR\\.';
    if (parts.slice(1).some((s) => s === '')) return 'O caminho não pode ter níveis vazios.';
    return null;
  }
  if (/["<>|/]/.test(p)) return 'Use \\ como separador; " < > | e / não são aceitos.';
  if (p.startsWith('\\\\')) return 'Caminhos de rede (\\\\servidor) não são aceitos.';
  if (!/^([A-Za-z]:|%[A-Za-z0-9()]+%)(\\|$)/.test(p)) return 'Comece com a letra do drive (C:\\) ou uma variável como %SystemRoot%.';
  if (parts.slice(1).some((s) => s === '' || s === '.' || s === '..' || s.includes('**')))
    return 'O caminho não pode ter níveis vazios, ".", ".." ou "**".';
  return null;
}

export function checkEntry(type: FieldMeta['type'], entry: string): string | null {
  if (!entry) return 'Informe um valor.';
  if (type === 'path_list') return checkPath(entry);
  if (type === 'windows_path_list') return checkWindowsPattern(entry);
  if (type === 'sha256_list') return SHA256_RE.test(entry) ? null : 'Informe um SHA-256 com 64 caracteres hexadecimais.';
  if (type === 'ip_list') return checkIpOrCidr(entry);
  if (entry.length > 4096 || [...entry].some((c) => c.charCodeAt(0) < 32)) return 'Valor inválido.';
  return null;
}

const IPV4_RE = /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/;

/** An IPv6 address in text form (`::` at most once, 1 to 8 groups, an optional dotted IPv4 tail). */
function isIpv6(a: string): boolean {
  if (!/^[0-9a-fA-F:.]+$/.test(a) || a.split('::').length > 2) return false;
  let groups = a.split(':');
  const last = groups[groups.length - 1];
  let extra = 0;
  if (last.includes('.')) {
    if (!IPV4_RE.test(last)) return false;
    groups = groups.slice(0, -1);
    extra = 2;
  }
  const compressed = a.includes('::');
  const filled = groups.filter((g) => g !== '');
  if (!filled.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  const total = filled.length + extra;
  return compressed ? total <= 7 : total === 8 && groups.every((g) => g !== '');
}

/** An IP address or a CIDR (v4 up to /32, v6 up to /128): the agent's `valid_cidr` for RansomGuard `never_block`. */
export function checkIpOrCidr(value: string): string | null {
  const [addr, bits, ...rest] = value.trim().split('/');
  const v4 = IPV4_RE.test(addr);
  if (rest.length || (!v4 && !isIpv6(addr))) return `"${value}" não é um IP nem uma rede (ex.: 10.0.0.0/8, 192.168.1.10).`;
  if (bits !== undefined && (!/^[0-9]{1,3}$/.test(bits) || Number(bits) > (v4 ? 32 : 128)))
    return `Prefixo inválido: até /${v4 ? 32 : 128}.`;
  return null;
}

export function checkCidr(cidr: string): string | null {
  if (!CIDR_RE.test(cidr.trim())) return `"${cidr}" não é uma rede no formato endereço/prefixo (ex.: 10.20.0.0/16).`;
  return null;
}

export function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length;
}

/** Scheduled queries that the generated pack would run (custom mode). */
export function scheduledCount(value: ScheduledQueries, catalog: ScheduledQueryCatalog): number {
  const pack = catalog.queries.filter((q) => value.overrides[q.name]?.enabled ?? true).length;
  return pack + value.custom.length;
}

export function checkCustomQuery(
  query: CustomQuery,
  catalog: ScheduledQueryCatalog,
  others: CustomQuery[],
): string | null {
  if (!QUERY_NAME_RE.test(query.name)) return 'Nome: 1 a 64 caracteres entre letras, números, "_", "." e "-".';
  if (catalog.queries.some((q) => q.name === query.name) || others.some((q) => q.name === query.name)) {
    return `Já existe uma consulta chamada "${query.name}".`;
  }
  if (!query.sql.trim()) return 'Informe o SQL.';
  if (!/^\s*(select|with)\b/i.test(query.sql)) return 'Só consultas de leitura (SELECT ou WITH) são aceitas pelo agente.';
  if (utf8Length(query.sql) > catalog.max_sql_bytes) return `O SQL passa de ${catalog.max_sql_bytes} bytes.`;
  if (!Number.isInteger(query.interval) || query.interval < catalog.min_interval || query.interval > catalog.max_interval) {
    return `Intervalo entre ${catalog.min_interval} e ${catalog.max_interval} segundos.`;
  }
  return null;
}

/** Problems that block saving a version (ranges, required values, agent limits). */
export function validateContent(
  meta: PolicyTypeMeta,
  content: PolicyContent,
  catalog: ScheduledQueryCatalog | undefined,
): string[] {
  const issues: string[] = [];
  for (const field of allFields(meta)) {
    const value = getAt(content, field.path);
    if (field.type === 'int') {
      if (value === undefined || value === null) {
        if (!field.nullable) issues.push(`${field.label}: informe um valor.`);
      } else if (typeof value !== 'number' || !Number.isInteger(value)) {
        issues.push(`${field.label}: informe um número inteiro.`);
      } else if ((field.min !== undefined && value < field.min) || (field.max !== undefined && value > field.max)) {
        issues.push(`${field.label}: valor entre ${field.min} e ${field.max}.`);
      }
    } else if (field.type === 'time') {
      if (typeof value !== 'string' || !/^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(value)) issues.push(`${field.label}: horário HH:MM.`);
    } else if (field.type === 'weekdays') {
      if (!Array.isArray(value) || value.length === 0) issues.push(`${field.label}: escolha ao menos um dia.`);
    } else if (field.type === 'fim_rules' && Array.isArray(value)) {
      value.forEach((rule, i) => {
        const r = isRecord(rule) ? rule : {};
        const problem = checkFimPath(r.kind === 'registry' ? 'registry' : 'file', String(r.path ?? ''));
        if (problem) issues.push(`${field.label}, linha ${i + 1}: ${problem}`);
      });
    } else if (field.type === 'isolation_rules' && Array.isArray(value)) {
      value.forEach((rule, i) => {
        const cidr = isRecord(rule) ? String(rule.cidr ?? '') : '';
        const problem = checkCidr(cidr);
        if (problem) issues.push(`${field.label}, linha ${i + 1}: ${problem}`);
      });
    } else if (field.type === 'telemetry_tables' && isRecord(value)) {
      for (const table of field.tables ?? []) {
        const cfg = value[table.name];
        if (!isRecord(cfg)) continue;
        const rate = cfg.max_rate_per_sec;
        if (rate !== undefined && (typeof rate !== 'number' || rate < 1 || rate > 10_000)) {
          issues.push(`${table.label}: taxa máxima entre 1 e 10000 linhas/s.`);
        }
        const win = cfg.window_secs;
        if (win !== undefined && (typeof win !== 'number' || win < 1 || win > 300)) {
          issues.push(`${table.label}: janela entre 1 e 300 segundos.`);
        }
      }
    } else if (field.type === 'scheduled_queries' && catalog && isRecord(value)) {
      const sq = value as unknown as ScheduledQueries;
      if (sq.mode === 'custom') {
        const n = scheduledCount(sq, catalog);
        if (n > catalog.max_queries) {
          issues.push(`Consultas agendadas: ${n} de no máximo ${catalog.max_queries} aceitas pelo agente.`);
        }
      }
    }
  }
  return issues;
}
