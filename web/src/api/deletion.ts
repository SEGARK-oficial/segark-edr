import { api, seg } from './client';

/**
 * Logical delete of detections, cases and devices (backend `openedr/deletion.py`, docs/features/exclusao.md).
 * Administrators only, at once (no second administrator): delete and restore need a reason. Deleted items stay
 * restorable for `retention_days` (default 90), then are removed for good. A deleted detection leaves its case (the
 * case goes with its last detection); a deleted case frees its detections.
 */

export type DeletionKind = 'alert' | 'case' | 'device';

export const KIND_PATH: Record<DeletionKind, string> = { alert: 'alerts', case: 'cases', device: 'devices' };
export const KIND_LABEL: Record<DeletionKind, string> = { alert: 'Detecção', case: 'Caso', device: 'Dispositivo' };
export const KIND_PLURAL: Record<DeletionKind, string> = { alert: 'Detecções', case: 'Casos', device: 'Dispositivos' };
export const DELETED_TEXT: Record<DeletionKind, string> = {
  alert: 'Detecção excluída.',
  case: 'Caso excluído.',
  device: 'Dispositivo excluído.',
};
export const RESTORED_TEXT: Record<DeletionKind, string> = {
  alert: 'Detecção restaurada.',
  case: 'Caso restaurado.',
  device: 'Dispositivo restaurado.',
};
export const NONE_TEXT: Record<DeletionKind, string> = {
  alert: 'Nenhuma detecção excluída',
  case: 'Nenhum caso excluído',
  device: 'Nenhum dispositivo excluído',
};

export const MIN_DELETE_REASON = 4;
export const MAX_DELETE_REASON = 500;

export interface DeletionSettings {
  retention_days: number;
}

export interface DeleteResult {
  state: 'deleted';
  kind: DeletionKind;
  id: string;
  revoked: boolean;
  purge_at: string;
  /** A detection was its case's last one: the case was deleted with it (a restore of the detection brings it back). */
  case_deleted: boolean;
}

/** `POST /api/<kind>s/bulk-delete`: the one-by-one delete for each, in one transaction (up to 100). */
export interface BulkDeleteResult {
  deleted: number;
  ids: string[];
  /** Unknown, of another tenant or already deleted: the rest still went. */
  not_found: string[];
  revoked: number;
  cases_deleted: number;
  purge_at: string;
}

export const BULK_DELETE_MAX = 100;

export interface DeletedItem {
  kind: DeletionKind;
  id: string;
  label: string;
  deleted_at: string;
  deleted_by: string | null;
  deleted_by_name: string | null;
  reason: string | null;
  purge_at: string;
  // alert
  severity?: string;
  status?: string;
  hostname?: string | null;
  // case
  priority?: string;
  // device
  state?: string;
  os?: string;
  /** A deleted device can still get its tamper (uninstall) token while it is inside the window. */
  maintenance_token_available?: boolean;
}

export interface DeletedPage {
  items: DeletedItem[];
  total: number;
  limit: number;
  offset: number;
  retention_days: number;
}

export const deletionApi = {
  settings: (signal?: AbortSignal) => api.get<DeletionSettings>('/api/deletion-settings', undefined, signal),
  remove: (kind: DeletionKind, id: string, reason: string) =>
    api.post<DeleteResult>(`/api/${KIND_PATH[kind]}/${seg(id)}/delete`, { reason }),
  bulkRemove: (kind: DeletionKind, ids: string[], reason: string) =>
    api.post<BulkDeleteResult>(`/api/${KIND_PATH[kind]}/bulk-delete`, { ids, reason }),
  restore: (kind: DeletionKind, id: string, reason: string) =>
    api.post<{ state: 'restored'; kind: DeletionKind; id: string }>(`/api/${KIND_PATH[kind]}/${seg(id)}/restore`, { reason }),
  deleted: (kind: DeletionKind, offset = 0, signal?: AbortSignal) =>
    api.get<DeletedPage>('/api/deleted', { kind, limit: 50, offset }, signal),
};
