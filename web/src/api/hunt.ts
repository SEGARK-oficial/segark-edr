import { describeError } from '../lib/errors';
import { api, isApiError, saveBlob, seg, type Query } from './client';

/**
 * Hunting with SQL on the data lake and the unified query library (contract "Hunting com SQL", sections 3.x):
 * the stable views' schema, the SQL validator, asynchronous runs (progress, cancel, CSV), the library that merges the
 * system data lake queries, the Live Discover ones and the tenant's saved queries.
 * Live runs keep going through `api/liveDiscover.ts`; this module only lists them.
 */

export type HuntSource = 'datalake' | 'live';
export type HuntOs = 'linux' | 'windows';

/** `Variable.type` of the API (data lake). Live queries carry their own type names, so the field stays a string. */
export type HuntVariableType = 'string' | 'int' | 'float' | 'datetime' | 'ip' | 'sha256' | 'list_string';
export const HUNT_VARIABLE_TYPES: HuntVariableType[] = ['string', 'int', 'float', 'datetime', 'ip', 'sha256', 'list_string'];

/** A variable as the library and the saved queries describe it. */
export interface HuntVariableDef {
  /** The text between the `$$`: `Command Line`. */
  name: string;
  /** Descriptive name shown in the form. */
  label: string;
  type: string;
  default: string;
  required: boolean;
  description?: string | null;
  /** Live queries: how a text value is compared (`exact`, `contains`, `prefix`) and the ones the form offers. */
  match?: string;
  match_modes?: string[] | null;
}

/** A variable with its value, as a run receives it. `list_string` goes as a list of strings. */
export interface HuntRunVariable {
  name: string;
  type: string;
  value: string | string[];
}

// ------------------------------------------------------------------ schema

export interface HuntColumn {
  name: string;
  type: string;
  description?: string;
  example?: string;
}

export interface HuntView {
  name: string;
  description?: string;
  columns: HuntColumn[];
}

export interface HuntSchema {
  dialect: string;
  views: HuntView[];
  functions_hint: string[];
  limits: { max_rows: number; max_window_days: number; timeout_s: number; max_sql_bytes: number };
}

export interface HuntValidationOk {
  ok: true;
  variables_found: string[];
  views: string[];
}

/** The place of a validation error in the SQL (1-based). */
export interface HuntSqlIssue {
  message: string;
  line: number | null;
  column: number | null;
  token: string | null;
}

// ------------------------------------------------------------------ runs

export type HuntRunStatus = 'running' | 'done' | 'error' | 'cancelled';

export interface HuntRunBody {
  sql: string;
  variables: HuntRunVariable[];
  from: string;
  to: string;
  limit?: number;
  query_ref: string | null;
  /** The name the run shows in "Executadas recentemente". */
  name?: string;
}

export interface HuntRunColumn {
  name: string;
  type: string;
}

export interface HuntRun {
  id: string;
  status: HuntRunStatus;
  progress?: { read_rows: number; read_bytes: number; elapsed_ms: number; total_rows_approx?: number | null } | null;
  /** The rows were kept 24 h and are gone: run again. */
  expired?: boolean;
  /** false: the run was started from a library or saved query whose SQL was then changed ("(modificada)"). */
  ref_matches?: boolean;
  /** The views the SQL read. */
  views?: string[];
  columns: HuntRunColumn[];
  rows: unknown[][];
  row_count: number;
  truncated: boolean;
  error: string | { code?: string; message?: string } | null;
  started_at?: string | null;
  finished_at?: string | null;
  sql_sha256?: string;
  /** Optional (not in the contract yet): the SQL that ran, so the console can show it next to the result. */
  sql?: string;
  /** Optional: the whole window's histogram computed by the server (replaces the one made from the loaded rows). */
  histogram?: { t: string; count: number }[];
  from: string;
  to: string;
  time_column: string | null;
}

// ------------------------------------------------------------------ library

export interface HuntCategory {
  id: string;
  title: string;
  description: string;
  icon: string;
  count: { datalake: number; live: number };
}

export type HuntVisibility = 'system' | 'private' | 'tenant';

export interface HuntQuery {
  /** `system:<id>`, `saved:<uuid>` or the Live Discover id. */
  ref: string;
  source: HuntSource;
  os?: string[] | null;
  category: string;
  title: string;
  description: string;
  mitre: string[];
  sql: string;
  variables: HuntVariableDef[];
  default_range?: string | null;
  owner?: string | null;
  visibility: HuntVisibility;
  editable: boolean;
  /** When the user last ran it ("executada por último"). */
  last_run_at?: string | null;
  /** The Live Discover category a live query was mapped from. */
  live_category?: string | null;
}

export interface HuntLibrary {
  categories: HuntCategory[];
  queries: HuntQuery[];
}

export interface HuntLibraryQuery extends Query {
  source?: 'all' | HuntSource;
  os?: HuntOs;
  category?: string;
  q?: string;
}

export interface HuntSavedBody {
  title: string;
  description: string;
  category: string;
  source: HuntSource;
  os: string[];
  sql: string;
  variables: HuntVariableDef[];
  default_range: string;
  visibility: 'private' | 'tenant';
  mitre: string[];
}

const BASE = '/api/hunt';

/** The form edits a default as text: a number or a list from an older server never reaches it as such. */
function asText(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (Array.isArray(value)) return value.map(String).join(', ');
  return typeof value === 'string' ? value : String(value);
}

function withTextDefaults<Q extends { variables?: HuntVariableDef[] | null }>(query: Q): Q {
  return query.variables ? { ...query, variables: query.variables.map((v) => ({ ...v, default: asText(v.default as unknown) })) } : query;
}

export const huntApi = {
  schema: (signal?: AbortSignal) => api.get<HuntSchema>(`${BASE}/schema`, undefined, signal),
  validate: (body: { sql: string; variables: HuntRunVariable[] }, signal?: AbortSignal) =>
    api.post<HuntValidationOk>(`${BASE}/validate`, body, signal),
  createRun: (body: HuntRunBody) => api.post<{ id: string; status: HuntRunStatus }>(`${BASE}/runs`, body),
  run: (id: string, query: { offset?: number; limit?: number }, signal?: AbortSignal) =>
    api.get<HuntRun>(`${BASE}/runs/${seg(id)}`, query, signal),
  cancel: (id: string) => api.delete<{ status: HuntRunStatus }>(`${BASE}/runs/${seg(id)}`),
  exportCsv: async (id: string) => {
    const { blob } = await api.download(`${BASE}/runs/${seg(id)}/export.csv`);
    saveBlob(blob, `hunt-${id.slice(0, 8)}.csv`);
  },

  library: async (query: HuntLibraryQuery, signal?: AbortSignal) => {
    const lib = await api.get<HuntLibrary>(`${BASE}/library`, query, signal);
    return { ...lib, queries: lib.queries.map(withTextDefaults) };
  },
  getQuery: async (id: string, signal?: AbortSignal) => withTextDefaults(await api.get<HuntQuery>(`${BASE}/queries/${seg(id)}`, undefined, signal)),
  createQuery: async (body: HuntSavedBody) => withTextDefaults(await api.post<HuntQuery>(`${BASE}/queries`, body)),
  updateQuery: async (id: string, body: Partial<HuntSavedBody>) => withTextDefaults(await api.patch<HuntQuery>(`${BASE}/queries/${seg(id)}`, body)),
  deleteQuery: (id: string) => api.delete<void>(`${BASE}/queries/${seg(id)}`),
};

/** A failure of the hunting API in Portuguese, with the next step; the server's own text is the technical detail. */
export function huntError(err: unknown): { title: string; detail?: string } {
  const e = err as { status?: number; code?: string; serverMessage?: string } | null;
  const detail = e?.serverMessage || undefined;
  switch (e?.code) {
    case 'too_many_runs':
      return { title: 'Você já tem 3 execuções em andamento: espere uma terminar ou cancele uma.', detail };
    case 'variable_required':
      return { title: 'Preencha as variáveis obrigatórias.', detail };
    case 'sql_invalid':
      return { title: 'O SQL foi recusado: veja a linha marcada no editor.', detail };
    case 'window_too_large':
    case 'invalid_window':
      return { title: 'O período é inválido ou passa de 31 dias: escolha até 31 dias, com o fim depois do início.', detail };
    case 'sql_too_large':
      return { title: 'O SQL passa de 32 KiB: encurte a consulta.', detail };
    case 'variable_unknown':
      return { title: 'O SQL usa uma variável que não foi enviada: confira a tabela de variáveis.', detail };
    case 'variable_invalid':
      return { title: 'O valor de uma variável não combina com o tipo dela: corrija o campo marcado.', detail };
    case 'live_query':
      return { title: 'Esta consulta é ao vivo: execute-a escolhendo dispositivos (ela não roda no data lake).', detail };
    case 'hunting_unavailable':
      return { title: 'A caça no data lake está desativada nesta plataforma. Peça a um administrador para rodar `openedr provision-roles` e conferir a autoverificação.', detail };
    case 'too_many_runs_tenant':
      return { title: 'A organização já tem execuções demais em andamento: espere algumas terminarem e tente de novo.', detail };
    case 'rate_limited':
      return { title: 'Você passou de 30 execuções por minuto. Espere um instante e execute de novo.', detail };
    case 'result_quota':
      return { title: 'A organização usou a cota de resultados guardados (512 MiB em 24 h). Espere execuções antigas expirarem ou refine as consultas.', detail };
    case 'datalake_unavailable':
      return { title: 'O data lake não respondeu. Tente de novo em instantes.', detail };
  }
  return huntFailureText(detail ?? '') ?? { title: describeError(err).title, detail: describeError(err).detail };
}

/** The `error` of a run that ended badly (`{code, message}` from the server; a bare text from older answers). */
export function huntRunFailure(error: string | { code?: string; message?: string } | null | undefined): { title: string; detail?: string } {
  const message = typeof error === 'string' ? error : (error?.message ?? '');
  const code = typeof error === 'string' ? '' : (error?.code ?? '');
  const detail = message || undefined;
  switch (code) {
    case 'timeout':
      return { title: 'A consulta passou do tempo limite (30 s). Reduza o período ou acrescente filtros nas variáveis.', detail };
    case 'memory_limit':
      return { title: 'A consulta usou memória demais. Reduza o período, filtre mais ou agregue por menos colunas.', detail };
    case 'access_denied':
      return { title: 'O data lake negou o acesso a algo que a consulta lê: use só as views do esquema.', detail };
    case 'datalake_unavailable':
      return { title: 'O data lake não respondeu. Tente de novo em instantes.', detail };
    case 'too_much_data':
      return { title: 'A consulta leu dados demais. Reduza o período ou acrescente filtros nas variáveis.', detail };
    case 'quota_exceeded':
      return { title: 'O resultado não coube na cota de resultados guardados da organização. Refine a consulta ou espere execuções antigas expirarem.', detail };
    case 'busy':
      return { title: 'O data lake está ocupado. Tente de novo em instantes.', detail };
    case 'interrupted':
      return { title: 'A execução foi interrompida (a plataforma reiniciou ou perdeu a consulta). Execute de novo.', detail };
  }
  return huntFailureText(message) ?? { title: 'A consulta falhou. Confira o SQL e as variáveis.', detail };
}

/** What ClickHouse said when a run died (timeout, memory, row limit), as an operator would read it. */
export function huntFailureText(text: string): { title: string; detail?: string } | null {
  if (/timeout|time limit|TIMEOUT_EXCEEDED/i.test(text)) {
    return { title: 'A consulta passou do tempo limite (30 s). Reduza o período ou acrescente filtros nas variáveis.', detail: text };
  }
  if (/memory|MEMORY_LIMIT/i.test(text)) {
    return { title: 'A consulta usou memória demais. Reduza o período, filtre mais ou evite GROUP BY em colunas muito variadas.', detail: text };
  }
  if (/too many rows|TOO_MANY_ROWS|rows to read/i.test(text)) {
    return { title: 'A consulta lê linhas demais. Reduza o período ou acrescente filtros.', detail: text };
  }
  return null;
}

/** The `detail` of a 422 `sql_invalid`: where the SQL went wrong. */
export function sqlIssueFrom(err: unknown): HuntSqlIssue | null {
  if (!isApiError(err, 422) || err.code !== 'sql_invalid') return null;
  const e = err;
  const detail = (e.detail ?? null) as { line?: unknown; column?: unknown; token?: unknown } | null;
  const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : null);
  return {
    message: e.serverMessage || 'SQL inválido.',
    line: num(detail?.line),
    column: num(detail?.column),
    token: typeof detail?.token === 'string' ? detail.token : null,
  };
}
