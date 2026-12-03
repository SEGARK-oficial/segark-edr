import { api, seg } from './client';
import type { EventRow, FilterOp, IocHit, IocType } from './types';

/**
 * Data lake searches (backend `openedr/saved_searches.py`, `openedr/datalake_library.py`,
 * docs/features/busca-no-data-lake.md): the historical telemetry kept by the platform (ClickHouse), for every
 * device, offline ones included, over a time window. Not to be confused with Live Discover, which asks the online
 * agents now.
 */

export type RangePresetValue = '1h' | '6h' | '24h' | '7d' | '30d';

export interface DefinitionRange {
  preset: RangePresetValue | 'custom';
  from?: string;
  to?: string;
}

export interface DefinitionFilter {
  field: string;
  op: FilterOp;
  value?: string | number | boolean | (string | number)[];
}

/** The search builder's search, as stored. Results are always newest first. */
export interface EventsDefinition {
  v?: 1;
  kind: 'events';
  feed?: string;
  device_id?: string;
  filters?: DefinitionFilter[];
  text?: string;
  range?: DefinitionRange;
  limit?: number;
  /** The fields shown first in each result row. */
  columns?: string[];
}

export interface IocDefinition {
  v?: 1;
  kind: 'ioc';
  ioc: { type: IocType; value: string };
  range?: DefinitionRange;
}

export type SearchDefinition = EventsDefinition | IocDefinition;
export type Visibility = 'private' | 'tenant';

export interface SavedSearch {
  id: string;
  name: string;
  description: string | null;
  visibility: Visibility;
  kind: 'events' | 'ioc';
  definition: SearchDefinition;
  tags: string[];
  owner_id: string;
  owner_name: string | null;
  created_at: string;
  updated_at: string;
  last_run_at: string | null;
  run_count: number;
  can_edit: boolean;
}

export interface SavedSearchInput {
  name: string;
  description?: string | null;
  visibility: Visibility;
  definition: SearchDefinition;
  tags: string[];
}

export type SavedSearchScope = 'all' | 'mine' | 'tenant';

export type SavedRun =
  | { kind: 'events'; items: EventRow[]; next_cursor: string | null; took_ms: number }
  | { kind: 'ioc'; hits: IocHit[] };

export type CatalogParamType =
  | 'ip'
  | 'cidr'
  | 'sha256'
  | 'domain'
  | 'user'
  | 'process'
  | 'path'
  | 'text'
  | 'guid'
  | 'port'
  | 'image'
  | 'container';

export interface CatalogParam {
  name: string;
  label: string;
  type: CatalogParamType;
  required: boolean;
  example?: string;
}

export interface CatalogEntry {
  id: string;
  engine: 'datalake';
  category: string;
  title: string;
  description: string;
  mitre?: string[];
  params: CatalogParam[];
  /** A definition whose values may hold `{{param}}`. */
  definition: SearchDefinition;
  /** The Live Discover query that answers the same question on the online endpoints, now. */
  live_discover?: { id: string; vars: Record<string, string>; sistema: 'linux' | 'windows' };
}

export interface DatalakeLibrary {
  engine: 'datalake';
  default_range: RangePresetValue;
  categories: { id: string; label: string }[];
  searches: CatalogEntry[];
}

export const datalakeApi = {
  library: (signal?: AbortSignal) => api.get<DatalakeLibrary>('/api/datalake/library', undefined, signal),
};

export const savedSearchesApi = {
  list: (query: { scope?: SavedSearchScope; q?: string; tag?: string; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<{ items: SavedSearch[]; total: number }>('/api/saved-searches', query, signal),
  get: (id: string, signal?: AbortSignal) => api.get<SavedSearch>(`/api/saved-searches/${seg(id)}`, undefined, signal),
  create: (body: SavedSearchInput) => api.post<SavedSearch>('/api/saved-searches', body),
  update: (id: string, body: Partial<SavedSearchInput>) => api.patch<SavedSearch>(`/api/saved-searches/${seg(id)}`, body),
  remove: (id: string) => api.delete<void>(`/api/saved-searches/${seg(id)}`),
  run: (id: string, body: { cursor?: string; limit?: number }, signal?: AbortSignal) =>
    api.post<SavedRun>(`/api/saved-searches/${seg(id)}/run`, body, signal),
};
