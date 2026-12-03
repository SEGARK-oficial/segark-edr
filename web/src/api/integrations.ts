import { api, seg } from './client';

/** Scopes of a service account: the SIEM collector (alerts:read, events:read) and the API v1 (docs/features/api-v1.md). */
export type ServiceScope =
  | 'alerts:read'
  | 'alerts:write'
  | 'cases:read'
  | 'cases:write'
  | 'devices:read'
  | 'events:read'
  | 'actions:read'
  | 'response:contain'
  | 'response:remediate'
  | 'response:collect';

export type ServiceRole = 'viewer' | 'analyst' | 'responder';

export interface ServiceAccount {
  id: string;
  name: string;
  scopes: ServiceScope[];
  feeds: string[];
  ip_allowlist: string[];
  max_role: ServiceRole;
  device_group_ids: string[] | null;
  action_cap_per_hour: number;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  last_used_at: string | null;
  last_used_ip: string | null;
  previous_expires_at: string | null;
}

export interface ServiceAccountCreate {
  name: string;
  scopes: ServiceScope[];
  feeds: string[];
  ip_allowlist: string[];
  expires_in_days: number;
  max_role?: ServiceRole;
  device_group_ids?: string[] | null;
  action_cap_per_hour?: number;
}

export interface ServiceAccountPatch {
  name?: string;
  ip_allowlist?: string[];
  device_group_ids?: string[] | null;
  action_cap_per_hour?: number;
  expires_in_days?: number;
}

const path = '/api/service-accounts';
export const integrationsApi = {
  list: (signal?: AbortSignal) => api.get<{ items: ServiceAccount[] }>(path, undefined, signal),
  create: (body: ServiceAccountCreate) => api.post<{ account: ServiceAccount; token: string }>(path, body),
  update: (id: string, body: ServiceAccountPatch) => api.patch<ServiceAccount>(`${path}/${seg(id)}`, body),
  rotate: (id: string, overlapHours: number) =>
    api.post<{ account: ServiceAccount; token: string }>(`${path}/${seg(id)}/rotate`, { overlap_hours: overlapHours }),
  revoke: (id: string) => api.post<ServiceAccount>(`${path}/${seg(id)}/revoke`),
};
