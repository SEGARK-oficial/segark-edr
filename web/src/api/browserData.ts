import { api, type Download } from './client';

/**
 * Navegador, rede e dados da governança de IA (fase 4A; contrato do agente `docs/contratos/navegador-rede-dados.md`,
 * segark-edr-agent, branch `feat/governanca-ia-4a`). Backend: `openedr/api/routes_ai_browser.py`,
 * `openedr/browser_data.py` e `openedr/browser_data_policy.py`. Leitura e simulação: analista; salvar a política,
 * emitir token e baixar os artefatos: administrador.
 */

export type BrowserMode = 'off' | 'audit' | 'enforce';
export type BrowserDecision = 'allow' | 'report' | 'warn' | 'mask' | 'block';
export type AccountKind = 'corporate' | 'personal' | 'unknown';
export type Direction = 'input' | 'output';
export type BrowserAction = 'type' | 'paste' | 'submit' | 'attach' | 'response_stream' | 'navigate';
export type BrowserEffective =
  | 'allow'
  | 'report'
  | 'warn'
  | 'warn_confirmed'
  | 'warn_cancelled'
  | 'mask'
  | 'block'
  | 'would_warn'
  | 'would_mask'
  | 'would_block';
export type BrowserReason = 'rule' | 'default_detected' | 'default_clean' | 'unsupported' | 'app_blocked' | 'stream_report_only' | 'mode_off';
export type Unsupported = 'format' | 'size' | 'language' | 'stream';
/** Estado de cobertura de uma instalação (§6). Conta desconhecida e ação que só relata são atributos, não estados. */
export type CoverageState =
  | 'covered'
  | 'audit_only'
  | 'policy_stale'
  | 'unmanaged_profile'
  | 'policy_invalid'
  | 'extension_inactive'
  | 'unsupported_browser'
  | 'mode_off'
  | 'no_extension';
export type ArtifactFormat = 'linux_json' | 'chrome_reg' | 'edge_reg' | 'mobileconfig';

export interface Person {
  id: string;
  name: string | null;
}

export interface BrowserRuleView {
  id: string;
  decision: BrowserDecision;
  specificity: number;
  match: { apps?: string[]; account?: AccountKind[]; direction?: Direction; actions?: string[]; classifiers?: string[] };
  message: string | null;
}

export interface BrowserPolicySummary {
  rev: string;
  mode: BrowserMode;
  corporate_domains: string[];
  /** `reads`: em quantos dos endereços do app a extensão roda; fora deles o app só pode ser bloqueado. */
  custom_apps: { id: string; name: string; hosts: string[]; reads: 'all' | 'some' | 'none'; account: boolean; response: boolean }[];
  blocked_apps: string[];
  classifiers: string[];
  rules: BrowserRuleView[];
  defaults: { detected: BrowserDecision; clean: BrowserDecision };
  unsupported: Record<Unsupported, BrowserDecision>;
  limits: { maxTextBytes: number; maxFileBytes: number };
}

export interface BrowserPolicyView {
  id: string;
  rev: string;
  valid: boolean;
  document: Record<string, unknown>;
  summary: BrowserPolicySummary | null;
  comment: string | null;
  created_at: string;
  created_by: Person | null;
}

export interface BrowserPolicyPage {
  current: BrowserPolicyView | null;
  versions: { id: string; rev: string; comment: string | null; created_at: string; created_by: Person | null }[];
  extension: { id: string; schema: string; event_schema: string };
}

export type BrowserValidation =
  | { valid: true; error: null; summary: BrowserPolicySummary; bytes: number }
  | { valid: false; error: { path: string; message: string } };

export interface SimAction {
  app: string;
  account: AccountKind;
  direction: Direction;
  action: BrowserAction;
  detections: Record<string, number>;
  unsupported?: 'format' | 'size' | 'language' | null;
  file_ext?: string | null;
}

export interface BrowserSimulation {
  decision: BrowserDecision;
  effective: BrowserEffective;
  reason: BrowserReason;
  ruleId: string | null;
  specificity: number;
  unsupported: Unsupported | null;
  matched: string[];
  policy: { rev: string; mode: BrowserMode };
}

export interface Installation {
  install_id: string;
  device_id: string | null;
  hostname: string | null;
  device_ref: string | null;
  browser: string;
  browser_version: string | null;
  managed: boolean | null;
  extension_version: string | null;
  policy_rev: string | null;
  mode: BrowserMode | null;
  state: CoverageState;
  covered: boolean;
  state_reason: string | null;
  /** Só em `policy_stale`: desde quando vale a política em uso. */
  policy_since: string | null;
  heartbeat_s: number;
  accounts: Record<AccountKind, number>;
  unknown_account: boolean;
  dropped: number;
  /** Envios limpos permitidos (contador do batimento; não geram evento). */
  allowed: number;
  last_seen_at: string;
  last_heartbeat_at: string | null;
}

export interface CoverageGap {
  device_id: string;
  hostname: string;
  browser: string;
  state: 'no_extension' | 'unsupported_browser';
  covered: false;
}

export interface BrowserCoverage {
  available: boolean;
  inventory_available: boolean;
  items: Installation[];
  gaps: CoverageGap[];
  totals: Partial<Record<CoverageState, number>>;
  covered: number;
  not_covered: number;
  /** Apps do catálogo da extensão e em quantos ela lê a conta e a resposta. */
  catalog: { apps: number; account: number; response: number };
}

export interface BrowserDecisionItem {
  device_id: string;
  hostname: string | null;
  at: string;
  install_id: string;
  browser: string;
  policy_rev: string;
  mode: string;
  app_id: string;
  app_category: string;
  host: string;
  account_kind: AccountKind;
  account_domain: string;
  direction: Direction;
  action: BrowserAction;
  decision: BrowserDecision;
  effective: BrowserEffective;
  rule_id: string;
  reason: BrowserReason;
  detections: { classifier: string; count: number }[];
  bytes: number;
  file_ext: string;
  file_mime: string;
  file_bytes: number;
  unsupported: Unsupported | '';
  event_uuid: string;
}

export interface BrowserDecisionsPage {
  available: boolean;
  items: BrowserDecisionItem[];
  total: number;
  counts?: { effective: Record<string, number>; account_kind: Record<string, number>; direction: Record<string, number>; action: Record<string, number> };
  truncated?: boolean;
  days?: number;
  limit?: number;
  offset?: number;
}

export interface NetworkItem {
  device_id: string;
  hostname: string | null;
  window_start: string | null;
  window_s: number;
  instance: string;
  instance_app: string;
  instance_category: string;
  instance_source: string;
  process_guid: string;
  pid: number;
  executable: string;
  uid: string;
  direction: string;
  protocol: string;
  remote_address: string;
  remote_port: number;
  remote_scope: string;
  domain: string;
  domain_source: string;
  domain_confidence: string;
  domain_candidates: string[];
  destination_app: string;
  destination_category: string;
  connections: number;
  bytes_sent: number;
  bytes_received: number;
  attribution: string;
  attribution_confidence: string;
  limits: string[];
}

export interface NetworkPage {
  available: boolean;
  items: NetworkItem[];
  total: number;
  counts?: { attribution_confidence: Record<string, number>; domain_source: Record<string, number>; attribution: Record<string, number> };
  instances?: number;
  bytes_sent?: number;
  bytes_received?: number;
  truncated?: boolean;
  days?: number;
  limit?: number;
  offset?: number;
}

export interface IngestToken {
  id: string;
  prefix: string;
  state: 'active' | 'expiring' | 'expired' | 'revoked';
  created_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  last_used_at: string | null;
}

export const browserApi = {
  policy: (signal?: AbortSignal) => api.get<BrowserPolicyPage>('/api/ai/browser/policy', undefined, signal),
  validate: (document: Record<string, unknown>) => api.post<BrowserValidation>('/api/ai/browser/policy/validate', { document }),
  savePolicy: (document: Record<string, unknown>, comment: string) =>
    api.post<BrowserPolicyView>('/api/ai/browser/policy', { document, comment: comment || null }),
  simulate: (body: { document?: Record<string, unknown> | null; action: SimAction }) =>
    api.post<BrowserSimulation>('/api/ai/browser/simulate', body),
  coverage: (signal?: AbortSignal) => api.get<BrowserCoverage>('/api/ai/browser/coverage', undefined, signal),
  decisions: (
    query: { days?: number; account?: string; direction?: string; action?: string; effective?: string; app?: string; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) => api.get<BrowserDecisionsPage>('/api/ai/browser/decisions', { ...query }, signal),
  network: (query: { days?: number; device_id?: string; instance?: string; confidence?: string; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<NetworkPage>('/api/ai/browser/network', { ...query }, signal),
  tokens: (signal?: AbortSignal) => api.get<{ items: IngestToken[] }>('/api/ai/browser/tokens', undefined, signal),
  issueToken: () => api.post<IngestToken & { token: string }>('/api/ai/browser/tokens'),
  revokeToken: (id: string) => api.post<IngestToken>(`/api/ai/browser/tokens/${encodeURIComponent(id)}/revoke`),
  /** O artefato de gestão (POST: o token, quando colado, vai no corpo e não na URL). */
  artifact: async (body: {
    format: ArtifactFormat;
    token?: string | null;
    heartbeat_s?: number;
    existing_settings?: Record<string, unknown> | null;
    close_private?: boolean;
  }): Promise<Download> => {
    const res = await api.raw('POST', '/api/ai/browser/artifact', { body });
    const disposition = res.headers.get('content-disposition') ?? '';
    const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? null;
    return { blob: await res.blob(), filename: name, headers: res.headers };
  },
};
