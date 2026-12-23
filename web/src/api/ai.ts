import { api, seg } from './client';

/**
 * Governança de IA (agente segark-edr-agent PR #268): o inventário contínuo de ativos de IA (fase 2A) e a contenção
 * da instância de um agente de IA (fase 2B). Backend: `openedr/api/routes_ai.py`, `openedr/ai_inventory.py` e
 * `openedr/ai_containment.py`. Leitura: analista; as etapas da contenção: responder.
 */

export type AiAssetType = 'mcp_server' | 'instruction' | 'model';
export type AiRisk = 'high' | 'medium' | 'low' | 'none' | '';
/** Ordem da lista de ativos, aplicada no servidor sobre o universo filtrado (não sobre a página). */
export type AssetSort = 'risk' | 'name' | 'host' | 'last_change';
export type AiChange = 'added' | 'changed' | 'removed' | '';
export type SourceStatus = 'complete' | 'truncated' | 'unreadable' | 'parse_error' | '';

/** Garantia da identidade do ativo (fase 5, `provenance/1` §2.1): "" quando o agente não mandou. */
export type AiIdentity = 'verified' | 'pinned' | 'name_only' | 'unknown' | '';

/**
 * Procedência de um ativo de IA (fase 5, `provenance/1`): de onde veio e quão forte é a identidade. Os textos podem
 * vir vazios ou ausentes (agente anterior, origem que não declara). A assinatura nunca é verificada.
 */
export interface Provenance {
  origin?: string;
  publisher?: string;
  package?: string;
  version?: string;
  repository?: string;
  revision?: string;
  integrity?: 'none' | 'declared' | 'computed' | 'verified' | '';
  sha256?: string;
  declared_sha256?: string;
  assurance?: AiIdentity | string;
  signature?: 'not_checked' | string;
  dependencies?: { name: string; version?: string; origin?: string }[];
  permissions?: string[];
  evidence?: string[];
  rules?: string;
}

/** Campos da cadeia de suprimentos (fase 5): todos opcionais, o agente ou a plataforma anterior não mandam. */
export interface SupplyChainFields {
  sha256?: string | null;
  identity?: AiIdentity | string;
  /** As razões dos sinais de instrução ou do risco de carga do modelo (nunca o texto). */
  signals?: string[];
  /** `complete`, `truncated`, `timeout`, `unsupported`, `unknown_format`, `error`; "" quando ausente. */
  analysis?: string;
  analyzer?: string;
  provenance?: Provenance | null;
  bom_ref?: string;
}

interface AssetFields extends SupplyChainFields {
  device_id: string;
  hostname?: string | null;
  asset_id: string;
  change: AiChange;
  asset_type: AiAssetType | string;
  client: string;
  name: string;
  path: string;
  scope: string;
  uid: number | null;
  user: string;
  risk: AiRisk;
  fingerprint: string;
  previous_fingerprint: string;
  first_seen: string | null;
  last_seen: string | null;
  source: string;
  source_status: SourceStatus;
  scan_id: string;
}

export interface AiAsset extends AssetFields {
  last_change_at: string;
  first_reported: string;
  changes: number;
  /** The source of this asset is incomplete now (truncated, unreadable or not parsed): absence is not removal. */
  source_incomplete: { status: SourceStatus; since: string } | null;
}

export interface AiAssets {
  available: boolean;
  window_days?: number;
  truncated: boolean;
  /** `total` e `counts` são do universo filtrado, não da página. */
  total: number;
  limit?: number;
  offset?: number;
  counts: {
    all: number;
    by_type: Record<AiAssetType, number>;
    high_risk: number;
    source_incomplete: number;
    hosts: number;
  } | null;
  items: AiAsset[];
  incomplete_sources?: number;
}

export interface AiAssetChange extends AssetFields {
  observed_at: string;
  event_id: string;
  /** O que mudou (`dependency`, `permissions`, `state`, `content`, `signals`, `load_risk`); vazio = motivo desconhecido. */
  changed_aspects?: string[];
}

export interface AiChanges {
  available: boolean;
  days: number;
  total: number;
  limit: number;
  offset: number;
  items: AiAssetChange[];
}

export interface AiSourceHealth {
  device_id: string;
  hostname: string;
  source: string;
  status: Exclude<SourceStatus, 'complete' | ''>;
  parent: string;
  since: string;
  last_reported: string;
}

export interface AiInstance {
  device_id: string;
  hostname: string;
  instance: string;
  pid: number;
  detections: number;
  rules: string[];
  last_detection_id: string;
  last_rule_id: string;
  last_rule_title: string;
  severity: string;
  path: string;
  first_seen: string;
  last_seen: string;
  order: { id: string; state: ContainmentState } | null;
  /** Whether this host can take the containment now, and why not. */
  containment?: ContainmentCapability;
}

export interface ContainmentCapability {
  supported: boolean;
  code: 'unsupported_os' | 'inactive' | 'agent_too_old' | 'responder_unavailable' | null;
  text: string | null;
}

export interface DeviceAi {
  os: string;
  app_control_versions: string | null;
  inventory_supported: boolean;
  /** `on_demand`: só a consulta ao vivo mostra os ativos (Windows); `null`: o agente não tem o inventário. */
  inventory_mode?: 'continuous' | 'on_demand' | null;
  containment: ContainmentCapability;
}

export type ContainmentState =
  | 'planning'
  | 'plan_failed'
  | 'plan_expired'
  | 'awaiting_approval'
  | 'approved'
  | 'approval_expired'
  | 'executing'
  | 'confirmed'
  | 'partial'
  | 'failed'
  | 'expired'
  | 'cancelled';

/** One process of the plan or of the receipt (agent `host_response.rs` `kill_process_with`). */
export interface KillProcessEntry {
  pid: number;
  ppid?: number;
  comm?: string;
  startTime?: number | string;
  exe?: string;
  /** A fixed protection refuses it (init, kernel thread, the agent itself, a critical service...). */
  protected?: string;
  killed?: boolean;
  via?: string;
  error?: string;
  resumed?: boolean;
  /** Receipt only: the process no longer exists (or is a zombie). */
  confirmed?: boolean;
  root: boolean;
}

export interface ActionBrief {
  id: string;
  state: string;
  created_at: string | null;
  delivered_at: string | null;
  completed_at: string | null;
  expires_at: string | null;
  result_status?: string | null;
  result_message?: string | null;
  result_reason?: string | null;
}

export interface Person {
  id: string;
  name: string | null;
}

export interface ContainmentOrder {
  id: string;
  state: ContainmentState;
  created?: boolean;
  device: { id: string; hostname: string | null; os: string | null; online: boolean | null };
  detection: { id: string; source: 'observation' | 'alert'; alert_id: string | null; rule_id: string; rule_title: string };
  instance: string;
  pid: number;
  /** No Windows vem em texto: o FILETIME passa de 2^53. */
  start_time: number | string;
  reason: string;
  requested_by: Person | null;
  created_at: string;
  plan: {
    action: ActionBrief | null;
    ready: boolean;
    app: { name?: string; category?: string; appId?: string } | null;
    processes: KillProcessEntry[];
    processes_total: number;
    protected: number;
    digest: string | null;
    expires_at: string | null;
  };
  approval: { by: Person | null; at: string | null; expires_at: string | null; valid: boolean; expect_exe: string | null };
  execution: { action: ActionBrief | null; attempts: number };
  receipt: {
    processes: KillProcessEntry[];
    processes_total: number;
    confirmed: number;
    survivors: number;
    /** Serviços protegidos que o agente poupou de propósito (contam em `survivors`); ausente = o agente não disse. */
    spared?: number | null;
    /** `false`: o agente não terminou de percorrer a árvore. */
    complete?: boolean | null;
    executed: boolean;
  } | null;
  cancelled: { by: Person | null; at: string | null } | null;
  permissions: {
    approve: boolean;
    approve_blocker: 'requester' | 'role' | null;
    execute: boolean;
    cancel: boolean;
  };
  validity: { plan_minutes: number; approval_minutes: number };
  history: (ActionBrief & { dry_run: boolean })[];
}

export interface ContainmentSummary {
  id: string;
  state: ContainmentState;
  device_id: string;
  hostname: string | null;
  instance: string;
  app: { name?: string; category?: string } | null;
  rule_id: string;
  rule_title: string;
  requested_by: Person | null;
  approved_by: Person | null;
  created_at: string;
  attempts: number;
  confirmed: number | null;
  processes: number;
}

export const aiApi = {
  assets: (
    query: { device_id?: string; type?: AiAssetType; risk?: AiRisk; client?: string; q?: string; removed?: boolean; sort?: AssetSort; order?: 'asc' | 'desc'; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) => api.get<AiAssets>('/api/ai/assets', { ...query }, signal),
  changes: (
    query: { days?: number; device_id?: string; change?: AiChange; risk?: AiRisk; type?: AiAssetType; asset_id?: string; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) => api.get<AiChanges>('/api/ai/changes', { ...query }, signal),
  health: (query: { device_id?: string }, signal?: AbortSignal) =>
    api.get<{ available: boolean; items: AiSourceHealth[] }>('/api/ai/health', { ...query }, signal),
  instances: (query: { days?: number; device_id?: string }, signal?: AbortSignal) =>
    api.get<{ available: boolean; days: number; items: AiInstance[] }>('/api/ai/instances', { ...query }, signal),
  device: (deviceId: string, signal?: AbortSignal) => api.get<DeviceAi>(`/api/devices/${seg(deviceId)}/ai`, undefined, signal),
  containments: (query: { device_id?: string; state?: ContainmentState; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<{ items: ContainmentSummary[]; total: number; limit: number; offset: number }>('/api/ai/containments', { ...query }, signal),
  containment: (id: string, signal?: AbortSignal) => api.get<ContainmentOrder>(`/api/ai/containments/${seg(id)}`, undefined, signal),
  prepare: (body: { device_id: string; detection_id: string; reason: string }) =>
    api.post<ContainmentOrder>('/api/ai/containments', body),
  approve: (id: string, body: { device_id: string; instance: string; plan_digest: string }) =>
    api.post<ContainmentOrder>(`/api/ai/containments/${seg(id)}/approve`, body),
  execute: (id: string) => api.post<ContainmentOrder>(`/api/ai/containments/${seg(id)}/execute`),
  cancel: (id: string) => api.post<ContainmentOrder>(`/api/ai/containments/${seg(id)}/cancel`),
};
