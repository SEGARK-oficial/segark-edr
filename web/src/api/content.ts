import { api, seg } from './client';
import type { ItemsList } from './types';

/** AV content operations (K3, docs/features/content-rings.md): the kill-switch and the content rings. */

export type SuppressionKind = 'rule' | 'hash';

export interface Suppression {
  id: string;
  scope: 'tenant' | 'global';
  kind: SuppressionKind;
  value: string;
  reason: string;
  source: 'manual' | 'auto_rollback';
  pack_id: string | null;
  created_at: string;
  removed_at: string | null;
  devices_changed?: number;
}

export interface ContentGate {
  source: string;
  candidate: { id: string; sequence: number };
  soak_hours: number;
  elapsed_hours: number;
  hosts: number;
  min_hosts: number;
  refused: number;
  max_detect_pct: number;
  worst_rule: string | null;
  detect_pct: number | null;
  worst_tenants: number;
  tenants_needed: number;
  auto: boolean;
  passed: boolean;
  blockers: string[];
}

export interface RingContent {
  ring: string;
  slot: string;
  pack: { id: string; channel: string; sequence: number; version: string } | null;
  since: string | null;
  pinned: boolean;
  gate: ContentGate | null;
  notes: string[];
}

/** A rollback signal of the content job: the slot's track is paused until a platform administrator decides. */
export interface RollbackRequest {
  id: string;
  pack: { id: string; channel: string | null; sequence: number };
  slot: string;
  status: 'pending' | 'confirmed' | 'dismissed';
  hosts: number;
  tenants: number;
  offending: Record<string, { devices: number; weighted: number; tenants: number }>;
  created_at: string;
  decided_at: string | null;
  decision_reason: string;
}

export interface ContentRings {
  rings: string[];
  items: RingContent[];
  auto: boolean;
  soak_hours: number;
  max_detect_pct: number;
  min_tenants: number;
  rollbacks: RollbackRequest[];
}

export const contentApi = {
  suppressions: (signal?: AbortSignal) => api.get<ItemsList<Suppression>>('/api/content/suppressions', undefined, signal),
  addSuppression: (body: { kind: SuppressionKind; value: string; reason: string; scope: 'tenant' | 'global' }) =>
    api.post<Suppression>('/api/content/suppressions', body),
  removeSuppression: (id: string) => api.delete<Suppression>(`/api/content/suppressions/${seg(id)}`),
  rings: (signal?: AbortSignal) => api.get<ContentRings>('/api/content/rings', undefined, signal),
  promote: (ring: string, slot: string, force = false) =>
    api.post<ContentRings>(`/api/content/rings/${seg(ring)}/${seg(slot)}/promote`, { force }),
  stepBack: (ring: string, slot: string) => api.post<ContentRings>(`/api/content/rings/${seg(ring)}/${seg(slot)}/step-back`),
  unpin: (ring: string, slot: string) => api.post<ContentRings>(`/api/content/rings/${seg(ring)}/${seg(slot)}/unpin`),
  confirmRollback: (id: string, reason = '') =>
    api.post<RollbackRequest>(`/api/content/rollbacks/${seg(id)}/confirm`, { reason }),
  dismissRollback: (id: string, reason: string) =>
    api.post<RollbackRequest>(`/api/content/rollbacks/${seg(id)}/dismiss`, { reason }),
};
