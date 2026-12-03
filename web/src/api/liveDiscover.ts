import { api, saveBlob, seg, type Query } from './client';
import type { Device, OffsetList } from './types';

/**
 * Live Discover API (docs/features/live-discover.md): the system query library, the agent's
 * LiveQuery table schema, the tenant's saved queries and multi-device runs (one LiveQuery action
 * per device, results merged by host).
 */

export type QueryCost = 'low' | 'medium' | 'high';
export type QueryOs = 'linux' | 'windows';
export type QueryPrivilege = 'none' | 'root_optional' | 'root_required';
export type VariableType =
  | 'string'
  | 'integer'
  | 'path'
  | 'sha256'
  | 'md5'
  | 'ip'
  | 'username'
  | 'process_name'
  | 'port'
  | 'unix_time'
  | 'ip_or_cidr';

export const VARIABLE_TYPES: VariableType[] = [
  'string',
  'integer',
  'path',
  'sha256',
  'md5',
  'ip',
  'ip_or_cidr',
  'username',
  'process_name',
  'port',
  'unix_time',
];

/** How a text variable is compared (server: `LIKE $$x$$ ESCAPE '\'` with the value escaped). */
export type MatchMode = 'exact' | 'contains' | 'prefix';
export const MATCH_MODES: MatchMode[] = ['exact', 'contains', 'prefix'];
/** Variable types that accept "contém" / "começa com". */
export const MATCH_TYPES: VariableType[] = ['string', 'path', 'process_name', 'username'];

export interface QueryVariable {
  name: string;
  label: string;
  type: VariableType;
  default?: string | null;
  /** false: the field may stay empty, which reads as "all" (the SQL gets NULL). */
  required: boolean;
  description?: string | null;
  /** The comparison the form starts with (default "exact"). */
  match?: MatchMode;
  /** The comparisons offered ("é igual / contém / começa com"); absent = only `match`. */
  match_modes?: MatchMode[] | null;
}

export interface QueryValidation {
  status: string;
  rows: number | null;
  message: string | null;
  checked_at: string | null;
  environment: string | null;
}

export interface LibraryCategory {
  id: string;
  label: string;
  description: string;
}

/** Where a catalogue query runs: live on the endpoints (this screen) or on the data lake (the search screen). */
export type QueryEngine = 'endpoint' | 'datalake';

export interface LibraryQuery {
  id: string;
  source: 'agent_pack' | 'curated';
  engine?: QueryEngine;
  /** Platforms of the query (only in the `os=all` answer). */
  os?: QueryOs[];
  title: string;
  description: string;
  category: string;
  mitre: string[];
  cost: QueryCost;
  privilege: QueryPrivilege;
  needs: string[];
  tables: string[];
  sql: string;
  variables: QueryVariable[];
  references?: string[];
  false_positives?: string | null;
  validation: QueryValidation | null;
}

export interface Library {
  format: string;
  agent_commit: string;
  validated_at: string | null;
  categories: LibraryCategory[];
  queries: LibraryQuery[];
}

export interface SchemaColumn {
  name: string;
  type: string;
}

export interface SchemaTable {
  name: string;
  group: string;
  description: string;
  columns: SchemaColumn[];
  required_any: string[];
  pushdown: string[];
  hidden_columns: SchemaColumn[];
  needs: string[];
  privilege: string;
  notes: string | null;
}

export interface LiveQuerySchema {
  format: string;
  agent_commit: string;
  functions: string[];
  limits: Record<string, number | string>;
  groups: { id: string; label: string }[];
  tables: SchemaTable[];
}

export interface SavedQuery {
  id: string;
  name: string;
  description: string;
  category: string;
  mitre: string[];
  sql: string;
  variables: QueryVariable[];
  created_by: string | null;
  created_at: string;
  updated_at: string;
  can_edit: boolean;
  /** `private` (an analyst's own) or `tenant`. */
  visibility?: 'private' | 'tenant';
}

export interface SavedQueryBody {
  name: string;
  description: string;
  category: string;
  mitre: string[];
  sql: string;
  variables: QueryVariable[];
}

/** Exactly one selector. */
export interface Target {
  device_ids?: string[];
  group?: string;
  tag?: string;
  all_online?: boolean;
}

export interface TargetDevice {
  id: string;
  hostname: string;
  online: boolean;
  group: string | null;
  tags: Record<string, string> | null;
  os?: QueryOs | string | null;
  /** The agent announces `ip_in_cidr` (`liveQueryCidr`). */
  cidr?: boolean;
}

export interface TargetPreview {
  matched: number;
  eligible: number;
  offline: number;
  inactive: number;
  /** Devices whose agent cannot run LiveQuery (e.g. Windows without the capability). */
  unsupported?: number;
  /** Eligible devices whose agent lacks `ip_in_cidr` (a range other than /8, /16, /24 is refused there). */
  cidr_unsupported?: number;
  too_many: boolean;
  max: number;
  devices: TargetDevice[];
}

export interface DeviceFacets {
  groups: { name: string; count: number }[];
  tags: { tag: string; count: number }[];
}

export interface RunCreate {
  query_ref?: string | null;
  name?: string;
  sql: string;
  variables?: Record<string, string>;
  /** The comparison chosen for variables that offer several. */
  match?: Record<string, MatchMode>;
  variable_defs?: QueryVariable[];
  target: Target;
  online_only?: boolean;
  reason: string;
  ttl_seconds?: number;
}

export interface RunCounts {
  pending: number;
  running: number;
  succeeded: number;
  failed: number;
  rejected: number;
  expired: number;
  cancelled: number;
}

export interface RunSummary {
  id: string;
  name: string;
  query_ref: string | null;
  /** The SQL that ran (variables substituted). */
  sql: string;
  /** The SQL with `$$name$$` placeholders, when variables were applied. */
  template_sql?: string | null;
  /** Variable values applied to the template. */
  variables?: Record<string, string>;
  /** Comparison chosen per variable (contains/prefix). */
  match?: Record<string, MatchMode>;
  /** The SQL differs from the referenced library/saved query. */
  sql_modified?: boolean;
  reason: string;
  target: Record<string, unknown>;
  online_only: boolean;
  device_count: number;
  created_by: string | null;
  created_at: string;
  state: 'running' | 'done';
  counts: RunCounts;
}

export interface RunCreated {
  run: RunSummary;
  skipped: { device_id: string; hostname: string; why: 'offline' | 'inactive' | string }[];
}

export type RunOutcome =
  | 'pending'
  | 'running'
  | 'ok'
  | 'empty'
  | 'truncated'
  | 'invalid'
  | 'unavailable'
  | 'too_large'
  | 'too_expensive'
  | 'timeout'
  | 'failed'
  | 'rejected'
  | 'expired'
  | 'cancelled';

export interface RunDevice {
  device_id: string;
  hostname: string;
  action_id: string;
  state: string;
  outcome: RunOutcome | string;
  message: string | null;
  rows: number | null;
  /** A result the agent cut at whole rows (contract §6.7): `rows` of `rows_total` arrived. Null otherwise. */
  rows_total?: number | null;
  finished_at: string | null;
}

export interface RunRow {
  device_id: string;
  hostname: string;
  values: string[];
}

export interface RunDetail {
  run: RunSummary;
  devices: RunDevice[];
  columns: string[];
  rows: RunRow[];
  total_rows: number;
  offset: number;
  limit: number;
  complete: boolean;
}

export interface RunQuery extends Query {
  offset?: number;
  limit?: number;
  device_id?: string;
  q?: string;
  column?: string;
}

export interface RunListQuery extends Query {
  limit?: number;
  offset?: number;
  mine?: boolean;
}

const BASE = '/api/live-discover';

export const liveDiscoverApi = {
  library: (signal?: AbortSignal, os: QueryOs = 'linux') =>
    api.get<Library>(`${BASE}/library`, os === 'windows' ? { os } : undefined, signal),
  /** Linux and Windows libraries in one answer (`os=all`): each query carries `os`. */
  catalog: (signal?: AbortSignal) => api.get<Library>(`${BASE}/library`, { os: 'all' }, signal),
  schema: (signal?: AbortSignal, os: QueryOs = 'linux') =>
    api.get<LiveQuerySchema>(`${BASE}/schema`, os === 'windows' ? { os } : undefined, signal),

  savedQueries: (signal?: AbortSignal) => api.get<{ items: SavedQuery[] }>(`${BASE}/queries`, undefined, signal),
  createQuery: (body: SavedQueryBody) => api.post<SavedQuery>(`${BASE}/queries`, body),
  updateQuery: (id: string, body: SavedQueryBody) =>
    api.request<SavedQuery>('PUT', `${BASE}/queries/${seg(id)}`, { body }),
  deleteQuery: (id: string) => api.delete<void>(`${BASE}/queries/${seg(id)}`),

  previewTarget: (target: Target, onlineOnly: boolean, signal?: AbortSignal) =>
    api.post<TargetPreview>(`${BASE}/targets/preview`, { target, online_only: onlineOnly }, signal),
  deviceFacets: (signal?: AbortSignal) => api.get<DeviceFacets>(`${BASE}/device-facets`, undefined, signal),
  /** The devices the picker lists; `onlineOnly` hides the offline ones (the same rule the run applies). */
  searchDevices: (q: string, onlineOnly: boolean, signal?: AbortSignal) =>
    api.get<OffsetList<Device>>(
      '/api/devices',
      { q: q.trim() || undefined, state: 'active', online: onlineOnly ? true : undefined, limit: 50 },
      signal,
    ),

  createRun: (body: RunCreate) => api.post<RunCreated>(`${BASE}/runs`, body),
  runs: (query: RunListQuery, signal?: AbortSignal) => api.get<OffsetList<RunSummary>>(`${BASE}/runs`, query, signal),
  run: (id: string, query: RunQuery, signal?: AbortSignal) =>
    api.get<RunDetail>(`${BASE}/runs/${seg(id)}`, query, signal),
  /** Downloads every merged row as CSV (audited by the server) and saves it. */
  exportCsv: async (id: string, filter?: { q?: string; column?: string }) => {
    const { blob } = await api.download(`${BASE}/runs/${seg(id)}/export.csv`, filter);
    saveBlob(blob, `live-discover-${id.slice(0, 8)}.csv`);
  },
};
