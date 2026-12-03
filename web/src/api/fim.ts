import { api, seg } from './client';

/**
 * Windows Server File Integrity Monitoring (agent crate 24): the device's FIM records (feed `fim_events`,
 * table `ev_fim`, `GET /api/devices/{id}/fim`, analyst and up) and the agent's `<fim>` status element.
 */

export type FimChange =
  | 'file_create'
  | 'file_modify'
  | 'file_delete'
  | 'file_rename'
  | 'file_attributes'
  | 'file_security'
  | 'dir_create'
  | 'dir_delete'
  | 'dir_rename'
  | 'dir_attributes'
  | 'dir_security'
  | 'reg_key_create'
  | 'reg_key_delete'
  | 'reg_value_set'
  | 'reg_value_delete'
  | 'fim_overflow'
  | 'fim_rescan';

export const FIM_CHANGE_LABEL: Record<FimChange, string> = {
  file_create: 'Arquivo criado',
  file_modify: 'Arquivo modificado',
  file_delete: 'Arquivo removido',
  file_rename: 'Arquivo renomeado',
  file_attributes: 'Atributos do arquivo',
  file_security: 'Permissões/dono do arquivo',
  dir_create: 'Pasta criada',
  dir_delete: 'Pasta removida',
  dir_rename: 'Pasta renomeada',
  dir_attributes: 'Atributos da pasta',
  dir_security: 'Permissões/dono da pasta',
  reg_key_create: 'Chave criada',
  reg_key_delete: 'Chave removida',
  reg_value_set: 'Valor gravado',
  reg_value_delete: 'Valor removido',
  fim_overflow: 'Excesso resumido',
  fim_rescan: 'Nova linha de base',
};

/** One row of `ev_fim` (numbers parsed by the data lake; 0/empty = not reported by the agent). */
export interface FimEvent {
  event_id: string;
  observed_at: string;
  received_at: string;
  record_id: string;
  change: string;
  target_kind: string;
  path: string;
  old_path: string;
  value_name: string;
  size: number;
  sha256: string;
  hash_state: string;
  /** Why the agent skipped the hash (`hash_state=skipped`): queue_full, backlog, budget, timeout, disabled_by_limit. */
  hash_skip_reason: string;
  security_changed: boolean;
  attributes: string;
  usn_reasons: string;
  value_type: string;
  value_size: number;
  /** reg_value_set: 'true' when the value existed before, 'false' when it was created; '' otherwise. */
  value_existed: string;
  value_redacted: boolean;
  source: string;
  attribution: string;
  attribution_note: string;
  pid: number;
  process: string;
  user: string;
  user_sid: string;
  rule: string;
  rule_origin: string;
  alert: boolean;
  count: number;
  volume: string;
  file_id: string;
  usn: string;
  observed_ns: number;
}

/** The agent's `<fim>` element as the platform stored it (validated tokens and numbers only). */
export interface FimState {
  state?: 'active' | 'disabled' | 'not_applicable' | 'starting' | 'degraded' | 'error';
  applicable?: 'true' | 'false';
  enabled?: 'true' | 'false';
  sources?: string;
  volumes?: string;
  fileRules?: string;
  registryRules?: string;
  registryWatches?: string;
  recorded?: string;
  uploaded?: string;
  pending?: string;
  suppressed?: string;
  dropped?: string;
  rescans?: string;
  truncatedWatches?: string;
  deadWatches?: string;
  pendingWatches?: string;
  journalErrors?: string;
  unresolved?: string;
  hashSkipped?: string;
  parseErrors?: string;
  uploadPaused?: string;
  truncatedRoots?: string;
  lastEventAt?: string;
  lastError?: string;
}

export interface FimPage {
  items: FimEvent[];
  next_cursor: string | null;
  state: FimState | null;
  is_server: boolean | null;
  changes: FimChange[];
}

export interface FimQuery {
  from?: string;
  to?: string;
  path?: string;
  change?: string;
  alerts?: boolean;
  cursor?: string;
  limit?: number;
}

export const fimApi = {
  events: (deviceId: string, query: FimQuery, signal?: AbortSignal) =>
    api.get<FimPage>(`/api/devices/${seg(deviceId)}/fim`, { ...query }, signal),
};
