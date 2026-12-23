import { api, seg } from './client';

/**
 * Resposta coordenada de IA (governança de IA, fase 3C; contrato `docs/features/resposta-coordenada-ia.md`): a ordem
 * central que contém um agente de IA no gateway MCP, no endpoint e na identidade, em cinco etapas (preparar,
 * autorizar, executar, confirmar, recuperar). Backend: `openedr/api/routes_ai_response.py`. Leitura: analista; as
 * etapas: responder (a escalada para o host inteiro, administrador).
 */

export type LayerName = 'gateway' | 'endpoint' | 'identity';
export type LayerState = 'not_started' | 'pending' | 'confirmed' | 'partial' | 'failed' | 'expired' | 'unsupported';
export type OrderState =
  | 'preparing'
  | 'prepare_failed'
  | 'awaiting_approval'
  | 'approved'
  | 'approval_expired'
  | 'order_expired'
  | 'cancelled'
  | 'pending'
  | 'confirmed'
  | 'partial'
  | 'failed'
  | 'expired';
export type IdentityAction = 'disable_identity' | 'revoke_delegated_grant' | 'remove_app_role_assignment' | 'enable_identity';
export type GatewayScope = 'ai_instance' | 'ai_session' | 'host';

export interface Who {
  id: string;
  name: string | null;
}

export interface GatewayReceipt {
  applied: boolean | null;
  probe: { decision?: string; reason?: string; forwarded?: boolean } | null;
  active_locks: number | null;
  invalidated_approvals: number | null;
  refused_pending: number | null;
  in_flight_unknown: string[];
  at: number | string | null;
  lock_id: string;
  reused: boolean;
}

export interface EndpointProcess {
  pid: number;
  comm?: string;
  exe?: string;
  root?: boolean;
  protected?: string | null;
  confirmed?: boolean;
  killed?: boolean;
}

export interface EndpointReceipt {
  confirmed: number;
  survivors: number;
  processes: EndpointProcess[];
}

export interface IdentityReceipt {
  state: 'pending' | 'accepted' | 'confirmed' | 'failed' | 'expired';
  provider_request_id: string | null;
  confirmed_by: string | null;
  residual_validity: string | null;
  still_possible: string[];
  accepted_at: string | null;
  checked_at: string | null;
}

export interface SharedAgent {
  id: string;
  name: string;
}

export interface ResponseLayer {
  id: string;
  layer: LayerName;
  label: string;
  required: boolean;
  state: LayerState;
  unsupported: { code: string | null; text: string | null } | null;
  target: Record<string, string | null>;
  allowed_actions: string[];
  /** The layer's simulation (gateway coverage, endpoint dryRun plan, identity state and shared impact). */
  preview: Record<string, unknown>;
  attempts: number;
  started_at: string | null;
  confirmed_at: string | null;
  latency_ms: number | null;
  error: { code: string; message: string | null } | null;
  detail: Record<string, string | null>;
  receipt: GatewayReceipt | EndpointReceipt | IdentityReceipt | null;
  links: { lock_id?: string; containment_id?: string };
  /** The host of the gateway and endpoint layers, with its presence (offline keeps the layer pending). */
  device: { id: string; hostname: string | null; online: boolean } | null;
  /** The agent action of the layer (gateway and endpoint): queued, delivered, done, expired. */
  delivery?: { id: string; state: string; delivered_at: string | null; completed_at: string | null; expires_at: string | null } | null;
}

export interface ResponseOrder {
  id: string;
  order_id: string;
  kind: 'contain' | 'release';
  releases: { id: string; order_id: string } | null;
  release_orders: { id: string; order_id: string; state: OrderState }[];
  sequence: number;
  revision: number;
  state: OrderState;
  reason: string;
  source: Record<string, string | null>;
  created_at: string;
  expires_at: string;
  requested_by: Who | null;
  approval: {
    by: Who | null;
    at: string | null;
    expires_at: string | null;
    valid: boolean;
    digest: string | null;
    signature_valid: boolean | null;
    needs_admin: boolean;
  };
  digest: string | null;
  executed: { by: Who | null; at: string | null } | null;
  cancelled: { by: Who | null; at: string | null } | null;
  layers: ResponseLayer[];
  required_layers: LayerName[];
  untouched: { layer: LayerName; text: string }[];
  shared_impact: SharedAgent[];
  evidence: Record<string, unknown>;
  latency: { order_to_effect_ms: number | null; target_ms: number };
  permissions: {
    approve: boolean;
    approve_blocker: 'requester' | 'role' | 'escalation' | null;
    execute: boolean;
    cancel: boolean;
    reconcile: boolean;
    retry: Partial<Record<LayerName, boolean>>;
    release: boolean;
  };
  validity: { order_minutes: number; approval_minutes: number };
  automation: { enabled: boolean };
  created?: boolean;
  reconciled?: number;
}

export interface ResponseOrderSummary {
  id: string;
  order_id: string;
  kind: 'contain' | 'release';
  sequence: number;
  state: OrderState;
  reason: string;
  hostname: string | null;
  instance: string | null;
  identity: string | null;
  layers: { layer: LayerName; state: LayerState }[];
  requested_by: Who | null;
  approved_by: Who | null;
  created_at: string;
  executed_at: string | null;
}

export interface Automation {
  enabled: boolean;
  text: string;
  requirements: string[];
}

export interface LatencyBlock {
  n: number;
  p50_ms: number | null;
  p95_ms: number | null;
  p99_ms: number | null;
}

export interface ResponseMetrics {
  days: number;
  target_ms: number;
  orders: number;
  order_to_effect: LatencyBlock & { within_target: boolean | null };
  layers: Record<
    LayerName,
    LatencyBlock & { label: string; executed: number; failure_rate: number | null; pending: number; expired: number; unsupported: number }
  >;
  note: string;
}

export interface IdentityTarget {
  principal_id: string;
  display_name: string | null;
  external_id: string;
  account_enabled: boolean | null;
  why: string;
  grants: { id: string; kind: 'app_role' | 'delegated'; permission: string; resource: string | null }[];
}

export interface PrepareBody {
  order_id: string;
  source: { device_id?: string; detection_id?: string; principal_id?: string; agent_id?: string };
  reason: string;
  layers: {
    gateway?: { scope: GatewayScope; session?: string };
    endpoint?: boolean;
    identity?: { principal_id: string; action: Exclude<IdentityAction, 'enable_identity'>; grant_id?: string };
  };
  escalation?: { recovery_plan: string };
}

/** `rco-` + 16 hex: the order's idempotency key, generated once per form (a double click repeats, never duplicates). */
export function newOrderId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return `rco-${Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')}`;
}

export const aiResponseApi = {
  list: (query: { open?: boolean; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<{ items: ResponseOrderSummary[]; total: number; limit: number; offset: number; automation: Automation }>(
      '/api/ai/response-orders',
      { ...query },
      signal,
    ),
  metrics: (days = 30, signal?: AbortSignal) => api.get<ResponseMetrics>('/api/ai/response-orders/metrics', { days }, signal),
  targets: (query: { device_id?: string; principal_id?: string; agent_id?: string }, signal?: AbortSignal) =>
    api.get<{ items: IdentityTarget[] }>('/api/ai/response-orders/targets', { ...query }, signal),
  get: (id: string, signal?: AbortSignal) => api.get<ResponseOrder>(`/api/ai/response-orders/${seg(id)}`, undefined, signal),
  prepare: (body: PrepareBody) => api.post<ResponseOrder>('/api/ai/response-orders', body),
  approve: (id: string, body: { revision: number; digest: string; ack_shared_impact: boolean }) =>
    api.post<ResponseOrder>(`/api/ai/response-orders/${seg(id)}/approve`, body),
  execute: (id: string) => api.post<ResponseOrder>(`/api/ai/response-orders/${seg(id)}/execute`),
  retry: (id: string, layer: LayerName) => api.post<ResponseOrder>(`/api/ai/response-orders/${seg(id)}/layers/${seg(layer)}/retry`),
  reconcile: (id: string) => api.post<ResponseOrder>(`/api/ai/response-orders/${seg(id)}/reconcile`),
  cancel: (id: string) => api.post<ResponseOrder>(`/api/ai/response-orders/${seg(id)}/cancel`),
  release: (id: string, body: { order_id: string; reason: string }) =>
    api.post<ResponseOrder>(`/api/ai/response-orders/${seg(id)}/release`, body),
};
