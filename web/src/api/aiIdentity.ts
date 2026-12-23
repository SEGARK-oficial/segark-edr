import { api, seg } from './client';

/**
 * Identidade e SaaS dos agentes de IA (governança de IA, fase 3B; contrato `docs/features/identidade-agentes-ia.md`):
 * o inventário somente leitura das identidades não humanas e dos agentes nos provedores (Entra ID, Copilot Studio),
 * com a autoridade efetiva por relação, os estados de governança e o risco explicável, e os conectores que os leem.
 * Backend: `openedr/api/routes_ai_identity.py`. Leitura: analista; conectores e aprovação: admin; vínculos: responder.
 */

export type SubjectKind = 'agent' | 'principal';
export type StateCode = 'unapproved' | 'orphan' | 'dormant' | 'coverage_insufficient' | 'excessive' | 'removed';
export type HealthStatus = 'ok' | 'degraded' | 'no_permission' | 'delayed' | 'never';
export type ResourceStatus = 'complete' | 'partial' | 'forbidden' | 'throttled' | 'error' | 'skipped' | 'never';
export type ConnectorKind = 'entra_id' | 'copilot_studio';
export type ConnectorMode = 'live' | 'simulated';
export type EvidenceConfidence = 'confirmed' | 'reported' | 'unknown';
export type PathStatus = 'reachable' | 'conditional' | 'unknown' | 'not_reachable';
export type ConditionStatus = 'satisfied' | 'unsatisfied' | 'unknown';
export type ApprovalStatus = 'in_review' | 'approved' | 'prohibited';
export type OwnerKind = 'user' | 'group' | 'sponsor' | 'service_principal' | 'application' | 'unknown';

export interface HealthResource {
  name: string;
  label: string;
  core: boolean;
  status: ResourceStatus;
  at: string | null;
  count: number | null;
  message: string | null;
}

export interface Health {
  status: HealthStatus;
  reasons: string[];
  resources: HealthResource[];
}

export interface ConnectorRef {
  id: string;
  name: string;
  kind: ConnectorKind | string;
}

export interface ConnectorWithHealth extends ConnectorRef {
  health: Health;
}

export interface SubjectState {
  code: StateCode;
  detail: string | null;
}

export interface IdentityRow {
  kind: SubjectKind;
  id: string;
  name: string;
  subtitle: string;
  external_id: string;
  connector: ConnectorRef;
  states: SubjectState[];
  risk: { score: 1 | 2 | 3 | 4 | 5; confidence: 'high' | 'reduced' };
  authority: 'known' | 'unknown';
  last_used_at: string | null;
  /** The usage source: `complete` with no `last_used_at` means never seen; anything else means no usable source. */
  usage_source: { status: string; observed_at: string | null };
  owners: { name: string; kind: string; active: boolean | null }[];
  removed_at: string | null;
}

export interface IdentityList {
  items: IdentityRow[];
  total: number;
  counts: { all: number; by_kind: Record<SubjectKind, number>; by_state: Record<StateCode, number> };
  connectors: ConnectorWithHealth[];
}

export interface Evidence {
  source: string | null;
  observed_at: string | null;
  source_status?: string;
  confidence: EvidenceConfidence;
}

export type PathStep =
  | { kind: 'agent'; name: string }
  | { kind: 'principal'; name: string; id: string; app_id: string | null }
  | { kind: 'grant'; grant: 'app_role' | 'delegated'; consent_type: string | null; on_behalf_of: string | null; id: string }
  | { kind: 'resource'; name: string; id: string; permission: string };

export interface Condition {
  key: string;
  text: string;
  status: ConditionStatus;
  source: string;
}

export interface ReachPath {
  permission: string;
  status: PathStatus;
  conditions: Condition[];
  path: PathStep[];
}

export interface ReachContext {
  key: string;
  principal: string;
  principal_name: string;
  token: 'app' | 'delegated';
  resource_id: string;
  resource_name: string;
  on_behalf_of: string | null;
  includes_all_principals?: string[];
  status: PathStatus;
  combination: string[];
  paths: ReachPath[];
}

export interface GrantedRelation {
  principal: string;
  principal_name: string;
  kind: 'app_role' | 'delegated';
  resource_id: string;
  resource_name: string;
  permission: string;
  consent_type: string | null;
  on_behalf_of: string | null;
  expires_at: string | null;
  evidence: Evidence;
  path: PathStep[];
}

export interface Relations {
  configured: { kind: string; name: string; ref?: string }[];
  configured_evidence: Evidence | null;
  granted: GrantedRelation[];
  inherited: { connector: string; name: string; auth: 'maker' | 'user' | 'unknown'; owner: string; text: string }[];
  reachable: ReachContext[];
  exercised: { kind: string; at: string | null; evidence: Evidence }[];
  authority: 'known' | 'unknown';
  pending: { permission: string | null; principal: string; key: string; text: string; status: string; source: string }[];
}

export interface DetailState {
  code: StateCode;
  detail: string | null;
  reasons: string[];
  evidence?: Evidence;
  excess?: { context: string; permission: string; path: PathStep[] }[];
  sources?: { source: string; reason: string }[];
}

export interface Person {
  id: string;
  name: string | null;
}

export interface EndpointLink {
  id: string;
  device_id: string;
  hostname: string | null;
  asset_id: string;
  basis: 'analyst_confirmed' | 'exact_identifier';
  evidence: string;
  created_at: string;
  created_by: Person | null;
}

export interface RunAs {
  principal_id: string;
  external_id: string;
  name: string;
  app_id: string | null;
  basis: string;
  evidence: string;
  created_at: string | null;
}

export interface Approval {
  status: ApprovalStatus;
  allowed: string[];
  note: string;
  decided_at: string | null;
  decided_by: Person | null;
}

export interface IdentityDetail {
  kind: SubjectKind;
  id: string;
  name: string;
  external_id: string;
  subtitle: string;
  connector: ConnectorWithHealth;
  facts: Record<string, string | number | boolean | null>;
  owners: { external_id: string; kind: OwnerKind; name: string; active: boolean | null }[];
  owners_source: { status: string; observed_at: string | null };
  approval: Approval | null;
  relations: Relations;
  states: DetailState[];
  risk: { score: number; confidence: 'high' | 'reduced'; factors: { key: string; points: number; text: string }[] };
  links: EndpointLink[];
  run_as: RunAs[];
  connectors: ConnectorWithHealth[];
  permissions: { approve: boolean; link: boolean };
}

export interface Connector {
  id: string;
  name: string;
  kind: ConnectorKind;
  mode: ConnectorMode;
  enabled: boolean;
  health: Health;
  last_attempt_at: string | null;
  last_success_at: string | null;
  last_error_code: string | null;
  last_error: string | null;
  sync_interval_min: number;
  max_lag_min: number;
  dormancy_days: number;
  counts: { principals: number; agents: number; grants: number };
  /** Administrators only. */
  config?: Record<string, unknown>;
  /** Administrators only: whether a secret is stored, never the secret. */
  credential?: { read: { set_at: string; hint: string | null; expires_at: string | null } | null; response: null };
}

export interface ConfigField {
  key: string;
  label: string;
  type: 'text' | 'list' | 'date' | 'number' | 'bool';
  required: boolean;
  help: string;
}

export interface ConnectorSpec {
  kind: ConnectorKind;
  title: string;
  native_scope: string;
  owners: string;
  execution_identity: string;
  linked_connectors: string;
  usage_events: string;
  usage_semantics?: string;
  pagination: string;
  cursor: string;
  rate_limits: string;
  exclusions: string[];
  read_permissions: { resource: string; permission: string; optional: boolean; note: string }[];
  response_permissions: { action: string; permission: string }[];
  failures: string;
  max_lag_default_min: number;
  config_fields: ConfigField[];
  resources: { name: string; label: string; core: boolean }[];
}

export interface ConnectorInput {
  kind: ConnectorKind;
  name: string;
  mode: ConnectorMode;
  config: Record<string, unknown>;
  sync_interval_min?: number;
  max_lag_min?: number;
  dormancy_days?: number;
}

export interface SyncResult {
  connector: Connector;
  result: {
    status: string;
    resources: Record<string, { status: string; count: number | null; message: string | null }>;
    changes: Record<string, { added: number; updated: number; removed: number }>;
  };
}

const subject = (kind: SubjectKind, id: string) => `/api/ai/identities/${seg(kind)}/${seg(id)}`;
const connector = (id: string) => `/api/ai/connectors/${seg(id)}`;

export const aiIdentityApi = {
  list: (query: { kind?: SubjectKind; state?: StateCode; q?: string }, signal?: AbortSignal) =>
    api.get<IdentityList>('/api/ai/identities', { ...query }, signal),
  detail: (kind: SubjectKind, id: string, signal?: AbortSignal) => api.get<IdentityDetail>(subject(kind, id), undefined, signal),
  approve: (kind: SubjectKind, id: string, body: { status: ApprovalStatus; allowed: string[]; note: string }) =>
    api.request<IdentityDetail>('PUT', `${subject(kind, id)}/approval`, { body }),
  link: (kind: SubjectKind, id: string, body: { device_id: string; asset_id: string; evidence: string }) =>
    api.post<IdentityDetail>(`${subject(kind, id)}/links`, body),
  unlink: (kind: SubjectKind, id: string, linkId: string) =>
    api.delete<IdentityDetail>(`${subject(kind, id)}/links/${seg(linkId)}`),
  addRunAs: (agentId: string, body: { principal_id: string; evidence: string }) =>
    api.post<IdentityDetail>(`${subject('agent', agentId)}/run-as`, body),
  removeRunAs: (agentId: string, principalId: string) =>
    api.delete<IdentityDetail>(`${subject('agent', agentId)}/run-as/${seg(principalId)}`),

  connectors: (signal?: AbortSignal) => api.get<{ items: Connector[]; can_manage: boolean }>('/api/ai/connectors', undefined, signal),
  kinds: (signal?: AbortSignal) => api.get<{ items: ConnectorSpec[] }>('/api/ai/connectors/kinds', undefined, signal),
  create: (body: ConnectorInput) => api.post<Connector>('/api/ai/connectors', body),
  update: (id: string, body: Partial<Omit<ConnectorInput, 'kind'>> & { enabled?: boolean }) => api.patch<Connector>(connector(id), body),
  setCredential: (id: string, secret: string) =>
    api.request<Connector>('PUT', `${connector(id)}/credential`, { body: { secret, purpose: 'read' } }),
  sync: (id: string) => api.post<SyncResult>(`${connector(id)}/sync`),
};
