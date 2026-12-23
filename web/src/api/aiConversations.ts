import { api } from './client';

/**
 * Investigação de conversas com IA (contrato `docs/features/investigacao-conversas-ia.md`). Backend:
 * `openedr/api/routes_ai_conversations.py` e `openedr/ai_conversations.py`. Metadados: analista. Conteúdo: a permissão
 * `ai_content:view` (concedida por um administrador) e uma justificativa por sessão; sem ela, `content` vem `null` e
 * `content_state` = `restricted`.
 */

export type ConvSource = 'transcript' | 'hook' | 'gateway' | 'extension';
export type ConvRole = 'user' | 'assistant' | 'tool_call' | 'tool_result' | 'system' | 'subagent';
export type ConvDecision = '' | 'allow' | 'audit' | 'ask' | 'deny' | 'would_ask' | 'would_deny';
/** Confiança da correlação sessão ↔ instância (contrato do agente `conversas-ia.md` §6); `none` só na extensão. */
export type ConvConfidence = 'high' | 'medium' | 'low' | 'none';
/** Como um nó da árvore de chamadas se liga ao pai. */
export type TreeLink = 'conversation' | 'exact' | 'inherited' | 'time_window';
export type RiskSignal = 'sensitive' | 'destructive' | 'denied' | 'late_mask' | 'loss' | 'injection_signals';
/** Indício de injeção de instrução num evento (contrato C6): observação de heurística, não bloqueio nem prova. */
export type InjectionKind = 'injection_instruction' | 'injection_hidden_text' | 'injection_exfil_request' | 'injection_tool_redirect';
export interface InjectionSignal {
  kind: InjectionKind | string;
  count: number;
}
/** Modos de `governance.conversation_capture` (os do agente). */
export type CaptureMode = 'full' | 'metadata' | 'off';
/** `shown`: o conteúdo veio (permissão e justificativa); `restricted`: há conteúdo, mas não para quem pede;
 * `metadata_only`: a política só guardou metadados; `absent`: o evento não tem texto (por exemplo, sem saída). */
export type ContentState = 'shown' | 'restricted' | 'metadata_only' | 'absent';

export interface Redaction {
  kind: string;
  count: number;
}

export interface SessionSummary {
  key: string;
  session_id: string;
  device_id: string;
  hostname: string | null;
  source: ConvSource;
  client: string;
  client_version: string;
  user: string;
  project: string;
  cwd: string;
  instance: string;
  process_guid: string;
  started_at: string;
  last_at: string;
  turns: number;
  events: number;
  tool_calls: number;
  denied: number;
  destructive: number;
  redactions: Redaction[];
  /** Dados sensíveis que os classificadores da plataforma acharam no conteúdo mascarado (CPF, CNPJ, cartão, e-mail…). */
  detections: Redaction[];
  truncated: number;
  dropped: number;
  late_mask: number;
  models: string[];
  tools: string[];
  capture: 'full' | 'metadata' | 'mixed';
  signals: RiskSignal[];
  /** As fontes que descreveram a sessão (transcript, gancho, gateway…). */
  sources: ConvSource[];
  /** Os eventos crus de todas as fontes; `events` conta os fatos unificados (sem duplicata entre fontes). */
  raw_events: number;
  /** `SessionStart` e `SessionEnd`: marcos, não turnos. */
  milestones: number;
  /** Sessão só do gateway MCP: a conversa do cliente da mesma instância, onde as chamadas aparecem juntadas. */
  part_of: { key: string; session_id: string } | null;
  /** No detalhe: as sessões do gateway MCP cujas chamadas foram juntadas às desta sessão. */
  linked_gateway_sessions?: string[];
}

export interface SessionPage {
  available: boolean;
  items: SessionSummary[];
  next: string | null;
  days: number;
  /** Quantas sessões há com estes filtros, e quantas com cada sinal (sem o filtro de sinal): o universo, não a página. */
  total?: number | null;
  counts?: Partial<Record<RiskSignal, number>> | null;
}

export interface ConvEvent {
  /** Indícios de injeção no texto (observação). */
  injection?: InjectionSignal[];
  event_id: string;
  /** O `event_id` do agente (o do produtor), preservado para a auditoria e a exportação. */
  producer_event_id: string;
  source: ConvSource;
  /** A sessão onde o evento mora (o gateway MCP juntado vem da sessão do próprio gateway). */
  session_key: string;
  ts: string;
  seq: number;
  turn_id: string;
  parent_id: string;
  role: ConvRole;
  tool_name: string;
  tool_call_id: string;
  mcp_server: string;
  tool_identity: string;
  decision: ConvDecision;
  /** O estado do encaminhamento que o agente mandou junto (`allow:audited` → `audited`). */
  decision_state: string;
  governance_call_id: string;
  is_error: boolean;
  /** `thinking`, `summary`, `text`, `tool_use`… (o que a IA pensou separado do que ela disse). */
  content_kind: string;
  native_id: string;
  agent_id: string;
  model: string;
  tokens: { input?: number; output?: number; cache_read?: number; cache_creation?: number; reasoning?: number } | null;
  content_len_original: number;
  content_sha256: string;
  truncated: boolean;
  redactions: Redaction[];
  detections: Redaction[];
  dropped_before: number;
  late_mask: boolean;
  stream: '' | 'complete' | 'partial' | 'unobserved';
  destructive: boolean;
  process_guid: string;
  correlation_confidence: ConvConfidence;
  correlation_reason: string;
  capture_policy_rev: string;
  capture_mode: 'full' | 'metadata' | '';
  content_state: ContentState;
  content: string | null;
}

export interface ContentAccess {
  /** A permissão `ai_content:view` do usuário que pede. */
  granted: boolean;
  /** A justificativa vigente desta sessão (30 min), quando há. */
  access: { id: string; expires_at: string; justification: string } | null;
}

/** Um fato da conversa unificado entre as fontes (backend `openedr/ai_conversations_unify.py`): a mesma pergunta,
 * chamada ou resultado vista pelo transcript, pelo gancho e pelo gateway é um item, com os eventos de origem. */
export interface ConvItem {
  /** Indícios de injeção no texto (observação). */
  injection?: InjectionSignal[];
  /** O id do evento de origem que dá o conteúdo; `event_ids` tem todos. */
  id: string;
  event_ids: string[];
  sources: ConvSource[];
  role: ConvRole;
  content_kind: string;
  ts: string;
  seq: number;
  /** O item da pergunta que abriu o turno (`''` antes da primeira). */
  turn_id: string;
  parent_id: string;
  /** Na chamada: o item do resultado. No resultado: o da chamada. */
  result_id: string;
  call_id: string;
  tool_name: string;
  tool_call_id: string;
  mcp_server: string;
  tool_identity: string;
  /** A decisão efetiva (a mais restritiva entre o gancho e o gateway) e de onde veio. */
  decision: ConvDecision;
  decision_state: string;
  decision_source: ConvSource | '';
  decisions: { source: ConvSource; decision: ConvDecision; state: string; event_id: string }[];
  governance_call_ids: string[];
  is_error: boolean;
  agent_id: string;
  native_id: string;
  model: string;
  tokens: ConvEvent['tokens'];
  content_event_id: string;
  content_source: ConvSource;
  content_len_original: number;
  content_sha256: string;
  truncated: boolean;
  content_state: ContentState;
  content: string | null;
  /** O gancho viu o mesmo `tool_use_id` com outros argumentos (contrato do agente §0.1). */
  args_changed: boolean;
  redactions: Redaction[];
  detections: Redaction[];
  dropped_before: number;
  late_mask: boolean;
  stream: ConvEvent['stream'];
  destructive: boolean;
  process_guid: string;
  correlation_confidence: ConvConfidence;
  correlation_reason: string;
  capture_policy_rev: string;
  capture_mode: ConvEvent['capture_mode'];
}

export interface ConvMilestone {
  kind: 'session_start' | 'session_end';
  ts: string;
  event_id: string;
  source: ConvSource;
  content_state: ContentState;
  /** O motivo (`startup`, `resume`, `clear`, `other`…): é conteúdo, só com a justificativa. */
  content: string | null;
}

export interface SessionDetail {
  available: boolean;
  session: SessionSummary;
  /** Os eventos crus de cada fonte (auditoria e exportação). */
  events: ConvEvent[];
  /** Os fatos unificados: a conversa, a linha do tempo e o risco usam os itens. */
  items: ConvItem[];
  milestones: ConvMilestone[];
  content: ContentAccess;
  /** `event_ids`: ids de itens. */
  risk: { signal: RiskSignal; count: number; event_ids: string[] }[];
}

export type TreeNodeKind = 'agent' | 'turn' | 'tool_call' | 'subagent' | 'process' | 'file' | 'network';

export interface TreeNode {
  id: string;
  kind: TreeNodeKind;
  label: string;
  detail: string;
  ts: string | null;
  /** O evento da conversa que originou o nó (cartão "ir à conversa"). */
  event_id: string | null;
  decision: ConvDecision;
  destructive: boolean;
  process_guid: string;
  children: TreeNode[];
  /** Como este nó se liga ao pai: `conversation` (o próprio evento), `exact`, `inherited`, `time_window`. */
  link: TreeLink;
  /** As fontes do item da conversa (chamadas e turnos); ausente nos nós de processo, arquivo e rede. */
  sources?: ConvSource[];
}

/** Se os processos da sessão estão no data lake e por onde pivotar quando não estão. */
export interface TreeProcesses {
  state: 'found' | 'missing' | 'no_guid' | 'browser';
  device_id: string;
  process_guid: string;
  instance: string;
  at: string;
}

export interface SessionTree {
  available: boolean;
  root: TreeNode;
  /** Vínculos que não deu para provar (o processo não está no data lake, sem guid). */
  gaps: string[];
  processes: TreeProcesses | null;
}

export interface SearchHit {
  session_key: string;
  event_id: string;
  ts: string;
  role: ConvRole;
  hostname: string | null;
  user: string;
  client: string;
  snippet: string;
  /** O mesmo texto visto por mais de uma fonte é um achado só. */
  sources: ConvSource[];
  event_ids: string[];
}

export interface SearchResult {
  available: boolean;
  items: SearchHit[];
  access_id: string;
}

export interface PivotResult {
  available: boolean;
  basis: string;
  items: (SessionSummary & { match: string })[];
}

export interface Grant {
  id: string;
  user: { id: string; name: string | null; username: string };
  reason: string;
  granted_by: { id: string; name: string | null } | null;
  granted_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  state: 'active' | 'expired' | 'revoked';
}

export interface AccessRow {
  id: string;
  user: { id: string; name: string | null } | null;
  scope: 'session' | 'search' | 'export';
  session_key: string | null;
  query: string | null;
  justification: string;
  created_at: string;
  expires_at: string;
}

export interface ConvSettings {
  retention_days: number;
  min_days: number;
  max_days: number;
  updated_at: string | null;
  can_view_content: boolean;
}

export interface Erasure {
  id: string;
  subject: string;
  reason: string;
  state: 'pending' | 'done' | 'failed';
  requested_by: { id: string; name: string | null } | null;
  requested_at: string;
  executed_at: string | null;
}

/** Exclusão da seção do agente: só reduz (`off` ou `metadata`) para usuários, clientes ou diretórios. */
export interface CaptureExclusion {
  id: string;
  mode: 'off' | 'metadata';
  users?: string[];
  clients?: string[];
  cwd_prefixes?: string[];
}

/** `governance.conversation_capture` (contrato do agente `conversas-ia.md` §4) e as reduções por grupo da plataforma. */
export interface CaptureView {
  rev: string | null;
  section: {
    mode: CaptureMode;
    max_content_bytes: number;
    clients?: string[];
    sources?: ('transcript' | 'hook' | 'gateway' | 'extension')[];
    cwd: 'full' | 'home_relative' | 'hash' | 'omit';
    backfill_hours: number;
    exclusions: CaptureExclusion[];
  };
  group_overrides: { id: string; group: string; mode: 'off' | 'metadata' }[];
  is_default: boolean;
  groups: { group: string; mode: CaptureMode }[];
  /** Hosts Windows e quantos anunciam que obedecem a esta política (`aiConversationPolicy`); ausente = não medido. */
  windows_hosts?: { total: number; honoring: number; not_honoring: number } | null;
  /** Hosts cujo agente não lê esta política (até 50, de qualquer sistema). */
  unsupported_hosts?: { device_id: string; hostname: string | null; os: string; agent_version: string | null }[];
}

export interface SessionQuery {
  days?: number;
  user?: string;
  host?: string;
  device_id?: string;
  client?: string;
  project?: string;
  tool?: string;
  source?: ConvSource;
  risk?: RiskSignal;
  limit?: number;
  cursor?: string;
}

const B = '/api/ai/conversations';
const k = (key: string) => encodeURIComponent(key);

export const conversationsApi = {
  sessions: (query: SessionQuery, signal?: AbortSignal) => api.get<SessionPage>(`${B}/sessions`, { ...query }, signal),
  session: (key: string, access?: string | null, signal?: AbortSignal) =>
    api.get<SessionDetail>(`${B}/sessions/${k(key)}`, access ? { access } : undefined, signal),
  tree: (key: string, signal?: AbortSignal) => api.get<SessionTree>(`${B}/sessions/${k(key)}/tree`, undefined, signal),
  openContent: (session_key: string, justification: string) =>
    api.post<{ id: string; expires_at: string; justification: string }>(`${B}/access`, { session_key, justification }),
  search: (body: { q: string; justification: string; days?: number; user?: string; client?: string }) =>
    api.post<SearchResult>(`${B}/search`, body),
  pivot: (query: { alert_id?: string; device_id?: string; instance?: string; process_guid?: string; identity_kind?: string; identity_id?: string }, signal?: AbortSignal) =>
    api.get<PivotResult>(`${B}/pivot`, { ...query }, signal),
  toCase: (key: string, case_id: string, note?: string) =>
    api.post<{ case_id: string; event_id: number }>(`${B}/sessions/${k(key)}/case`, { case_id, note: note || null }),
  exportSession: (key: string, body: { include_content: boolean; justification?: string }) =>
    api.post<Record<string, unknown>>(`${B}/sessions/${k(key)}/export`, body),
  grants: (signal?: AbortSignal) => api.get<{ items: Grant[] }>(`${B}/grants`, undefined, signal),
  grant: (body: { user_id: string; reason: string; days?: number | null }) => api.post<Grant>(`${B}/grants`, body),
  revokeGrant: (id: string) => api.post<Grant>(`${B}/grants/${k(id)}/revoke`),
  accesses: (signal?: AbortSignal) => api.get<{ items: AccessRow[] }>(`${B}/accesses`, undefined, signal),
  settings: (signal?: AbortSignal) => api.get<ConvSettings>(`${B}/settings`, undefined, signal),
  saveSettings: (retention_days: number) => api.patch<ConvSettings>(`${B}/settings`, { retention_days }),
  erasures: (signal?: AbortSignal) => api.get<{ items: Erasure[] }>(`${B}/erasures`, undefined, signal),
  erase: (subject: string, reason: string) => api.post<Erasure>(`${B}/erasures`, { subject, reason }),
  capture: (signal?: AbortSignal) => api.get<CaptureView>(`${B}/capture`, undefined, signal),
};
