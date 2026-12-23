import { api } from './client';

/**
 * Governança ativa de IA (fase 3A; contrato do agente `docs/contratos/governanca-ativa.md`, segark-edr-agent, branch
 * `feat/governanca-ia-3a`). Backend: `openedr/api/routes_ai_governance.py`, `openedr/ai_governance.py` e
 * `openedr/ai_governance_policy.py`. Leitura e simulação: analista; aprovar, recusar, travar e liberar: responder;
 * salvar a política: administrador.
 */

export type Channel = 'hook' | 'mcp_gateway';
export type GovMode = 'off' | 'audit' | 'enforce';
export type Decision = 'allow' | 'audit' | 'ask' | 'deny';
export type Effective = Decision | 'would_ask' | 'would_deny' | 'invalidated';
/** `invalidated` não é uma chamada: a identidade da ferramenta mudou e o broker invalidou as aprovações dela. */
export type ForwardState =
  | 'refused'
  | 'pending'
  | 'released'
  | 'forwarded'
  | 'completed'
  | 'failed'
  | 'unknown'
  | 'audited'
  | 'invalidated';

export interface Person {
  id: string;
  name: string | null;
}

export interface ActionBrief {
  id: string;
  state: string;
  created_at: string | null;
  delivered_at: string | null;
  completed_at: string | null;
  error: string | null;
  receipt: Record<string, unknown> | null;
}

// ----------------------------------------------------------------------------- política

export interface RuleView {
  id: string;
  decision: Decision;
  label: string | null;
  exception: boolean;
  specificity: number;
  expires_at: string | null;
  expired: boolean;
  approval: { ttl_s: number; four_eyes: boolean } | null;
  match: Record<string, unknown>;
}

export interface PolicyView {
  id: string;
  rev: string;
  version: number | null;
  valid: boolean;
  document: Record<string, unknown>;
  comment: string | null;
  created_at: string;
  created_by: Person | null;
  governance: {
    mode: GovMode;
    unknown: Record<Channel, Decision>;
    contingency: Record<Channel, { low: 'allow' | 'deny'; high: 'allow' | 'deny' }>;
    hold_s: number;
    approval: { ttl_s: number; four_eyes: boolean };
    servers: number;
    tools: number;
    rules: RuleView[];
  } | null;
}

export interface Announcement {
  app_control_versions: number[];
  ai_governance: number;
  channels: string[];
  gateway_lock: number;
}

/** Estado real da entrega do chunk `app_control` a um host (backend `ai_governance.DELIVERY_STATES`). */
export type DeliveryState = 'no_policy' | 'not_announced' | 'failed' | 'outdated' | 'signing' | 'waiting_agent' | 'applied';

export interface Delivery {
  device_id: string;
  hostname: string | null;
  os: string;
  announcement: Announcement;
  chunk_announced: boolean;
  delivers: 1 | 2 | 3 | null;
  governance: 'applies' | 'not_applicable' | 'absent' | null;
  /** Confiança no exec (fase 4B): só na v3; `not_applicable` = cobertura reduzida neste host. */
  exec_trust?: 'applies' | 'not_applicable' | 'absent' | null;
  /** Regras com seletores da v3 que a projeção v2/v1 deixou de fora. */
  dropped_rules?: string[];
  /** O agente só lê a política de captura das conversas (Windows): nenhuma regra é aplicada neste host. */
  conversation_only?: boolean;
  state: DeliveryState;
  /** O chunk que está no manifesto do host (versão e revisão do documento). */
  sent: { version: number | null; rev: string | null; sha256: string } | null;
  manifest: { status: 'pending' | 'signed' | 'failed'; rev: number | null; signed_at: string | null; error: string | null } | null;
  /** A revisão do manifesto que o agente informa ter aplicado (`revApplied`). */
  applied_rev: string | null;
}

export interface PolicyPage {
  current: PolicyView | null;
  versions: { id: string; rev: string; comment: string | null; created_at: string; created_by: Person | null }[];
  delivery: Delivery[];
}

export type Validation =
  | { valid: false; error: { path: string; message: string } }
  | {
      valid: true;
      error: null;
      version: number;
      rev: string;
      governance: { mode: GovMode; rules: number; servers: number; tools: number } | null;
      bytes: number;
    };

export interface SimCall {
  channel: Channel;
  client: string;
  server: string;
  tool: string;
  args?: unknown;
  server_version?: string | null;
  tool_identity?: string | null;
  instance?: string | null;
  session?: string | null;
  read_only_hint?: boolean | null;
  destructive_hint?: boolean | null;
}

export interface Simulation {
  decision: Decision;
  effective: Effective;
  reason: string;
  rule_id: string | null;
  rule: RuleView | null;
  lock_id: string | null;
  unknown_fields: string[];
  approval: { ttl_s: number; four_eyes: boolean } | null;
  policy_rev: string | null;
  forwards: boolean;
  normalized: { action: string; params_hash: string; resource_hash: string | null; arg_keys: string[]; arg_bytes: number } | null;
  at: number;
  policy: { rev: string; version: number } | null;
}

// ----------------------------------------------------------------------------- chamadas

export interface ToolCall {
  device_id: string;
  hostname?: string | null;
  consumer: string;
  seq: number;
  call_id: string;
  at: string;
  channel: Channel | string;
  client: string;
  client_version: string;
  session: string;
  instance: string;
  uid: string;
  server: string;
  server_version: string;
  tool: string;
  tool_identity: string;
  action: string;
  params_hash: string;
  resource_hash: string;
  decision: Decision | string;
  effective: Effective | string;
  reason: string;
  rule_id: string;
  policy_rev: string;
  pending_id: string;
  approval_id: string;
  binding_hash: string;
  forward_state: ForwardState | string;
  result: string;
  contingency: boolean;
  unknown_fields: string[];
  arg_keys: string[];
  arg_bytes: number;
  latency_ms: number;
  states?: string[];
  /** Quantas chamadas a linha vale: mais de 1 quando o agente saturado juntou chamadas iguais. */
  represents?: number;
}

export interface CallsPage {
  available: boolean;
  items: ToolCall[];
  total: number;
  counts: { effective: Record<string, number>; forward_state: Record<string, number>; reason: Record<string, number> } | null;
  truncated?: boolean;
  /** Soma de chamadas por decisão (todas as do período); `total` e `counts` contam linhas. */
  calls_by_effective?: Record<string, number>;
  days: number;
  limit: number;
  offset?: number;
}

// ----------------------------------------------------------------------------- aprovações

export interface CallSummary {
  tool: string;
  server: string;
  server_version: string | null;
  client: string;
  channel: string;
  action: string;
  arg_keys: string[];
  arg_bytes: number;
  rule_id: string | null;
  policy_rev: string | null;
  params_hash: string | null;
  instance: string | null;
  session: string | null;
  unknown_fields: string[];
  at: string;
}

export type Binding = Record<string, string | null>;

export interface PendingCall {
  device_id: string;
  hostname: string | null;
  pending_id: string;
  call_id: string | null;
  summary: CallSummary;
  binding: Binding;
  binding_hash: string;
  broker_binding_hash: string | null;
  binding_matches: boolean;
  params_hash: string | null;
  requirements: { ttl_s: number; four_eyes: boolean; rule_known: boolean; note: string | null };
  pending_at: string;
  expires_at: string;
  last_state: string;
  last_reason: string;
  awaiting_second: { by: Person | null; at: string; id: string; mine: boolean } | null;
  /** O evento da conversa que fez a chamada: é lá que os argumentos podem ser lidos. `null`: sem conversa ligada. */
  conversation?: { session_key: string; event_id: string; has_content: boolean } | null;
  /** A aprovação desta chamada precisa de justificativa (ação destrutiva). */
  note_required?: boolean;
}

export type ApprovalState =
  | 'awaiting_second'
  | 'sending'
  | 'stored'
  | 'consumed'
  | 'denied'
  | 'refused_by_host'
  | 'expired'
  | 'not_delivered'
  | 'failed'
  /** A identidade da ferramenta mudou (fase 5): a aprovação não vale mais. */
  | 'invalidated';

export interface ApprovalView {
  id: string;
  approval_id: string;
  pending_id: string;
  device_id: string;
  hostname?: string | null;
  verdict: 'approve' | 'deny';
  state: ApprovalState;
  four_eyes: boolean;
  ttl_s: number;
  binding: Binding;
  binding_hash: string;
  summary: CallSummary;
  note: string | null;
  first: { by: Person | null; at: string };
  second: { by: Person | null; at: string } | null;
  expires_at: string | null;
  pending_expires_at: string;
  action: ActionBrief | null;
  consumed_call: ToolCall | null;
  can_confirm: boolean;
  is_first: boolean;
  /** Fase 5: quando, por que e por qual reavaliação a aprovação foi invalidada. */
  invalidated?: { at: string; reason: string; assessment_id: string | null } | null;
}

// ----------------------------------------------------------------------------- trava

export type LockScope = 'ai_instance' | 'ai_session' | 'host';
export type LockState = 'locking' | 'lock_failed' | 'active' | 'unlock_requested' | 'unlocking' | 'released' | 'unlock_failed';

export interface LockReceipt {
  lock_id?: string | null;
  op?: string | null;
  applied?: boolean | null;
  active_locks?: number | null;
  invalidated_approvals?: number | null;
  refused_pending?: number | null;
  in_flight_unknown?: string[];
  in_flight_unknown_total?: number;
  probe?: { decision: string | null; reason: string | null; forwarded: boolean | null };
}

export interface LockView {
  id: string;
  lock_id: string;
  device_id: string;
  hostname: string | null;
  scope: LockScope;
  target: string | null;
  order_id: string | null;
  reason: string | null;
  state: LockState;
  requested_by: Person | null;
  created_at: string;
  lock_action: (ActionBrief & { receipt: LockReceipt | null }) | null;
  unlock: {
    reason: string | null;
    requested_by: Person | null;
    requested_at: string;
    approved_by: Person | null;
    approved_at: string | null;
    action: (ActionBrief & { receipt: LockReceipt | null }) | null;
  } | null;
  can_request_unlock: boolean;
  can_approve_unlock: boolean;
  created?: boolean;
}

// ----------------------------------------------------------------------------- cobertura e hosts

export type Route = 'mediated' | 'unmediated' | 'hook_managed' | 'hook_absent';

export interface CoverageItem {
  device_id: string;
  hostname?: string | null;
  kind: 'mcp_server' | 'client_hook' | string;
  client: string;
  name: string | null;
  transport: string | null;
  scope: string | null;
  config_path: string | null;
  uid: string | null;
  user: string | null;
  route: Route | '';
  server_id: string | null;
  observed: boolean;
  seen_at: string;
}

export type CoverageTotals = Record<Route | 'observed', number>;

export interface CoveragePage {
  available: boolean;
  items: CoverageItem[];
  total: number;
  hosts: ({ device_id: string; hostname: string | null } & CoverageTotals)[];
  totals: CoverageTotals | null;
  truncated?: boolean;
}

export interface Capability {
  supported: boolean;
  code: string | null;
  text: string | null;
}

export interface GovHost {
  device_id: string;
  hostname: string | null;
  os: string;
  announcement: Announcement;
  approval: Capability;
  lock: Capability;
}

export const govApi = {
  policy: (signal?: AbortSignal) => api.get<PolicyPage>('/api/ai/governance/policy', undefined, signal),
  validate: (document: Record<string, unknown>) => api.post<Validation>('/api/ai/governance/policy/validate', { document }),
  savePolicy: (document: Record<string, unknown>, comment: string) =>
    api.post<PolicyView>('/api/ai/governance/policy', { document, comment: comment || null }),
  simulate: (body: { document?: Record<string, unknown> | null; call: SimCall; locks?: { scope: LockScope; target?: string | null }[] }) =>
    api.post<Simulation>('/api/ai/governance/simulate', body),
  pending: (query: { device_id?: string }, signal?: AbortSignal) =>
    api.get<{ available: boolean; items: PendingCall[]; total: number; now?: string; conversations_available?: boolean }>('/api/ai/governance/approvals/pending', { ...query }, signal),
  approvals: (query: { limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<{ items: ApprovalView[]; total: number; limit: number; offset: number }>('/api/ai/governance/approvals', { ...query }, signal),
  decide: (body: { device_id: string; pending_id: string; verdict: 'approve' | 'deny'; binding_hash: string; note?: string | null }) =>
    api.post<ApprovalView>('/api/ai/governance/approvals', body),
  calls: (
    query: {
      days?: number;
      device_id?: string;
      effective?: string;
      reason?: string;
      forward_state?: string;
      channel?: string;
      tool?: string;
      limit?: number;
      offset?: number;
    },
    signal?: AbortSignal,
  ) => api.get<CallsPage>('/api/ai/governance/calls', { ...query }, signal),
  coverage: (query: { device_id?: string }, signal?: AbortSignal) => api.get<CoveragePage>('/api/ai/governance/coverage', { ...query }, signal),
  hosts: (signal?: AbortSignal) => api.get<{ items: GovHost[] }>('/api/ai/governance/hosts', undefined, signal),
  locks: (query: { device_id?: string; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<{ items: LockView[]; total: number; limit: number; offset: number }>('/api/ai/governance/locks', { ...query }, signal),
  lock: (body: { device_id: string; scope: LockScope; target?: string | null; order_id?: string | null; reason: string }) =>
    api.post<LockView>('/api/ai/governance/locks', body),
  requestUnlock: (id: string, reason: string) => api.post<LockView>(`/api/ai/governance/locks/${encodeURIComponent(id)}/unlock-request`, { reason }),
  approveUnlock: (id: string) => api.post<LockView>(`/api/ai/governance/locks/${encodeURIComponent(id)}/unlock-approve`),
  cancelUnlock: (id: string) => api.post<LockView>(`/api/ai/governance/locks/${encodeURIComponent(id)}/unlock-cancel`),
};
