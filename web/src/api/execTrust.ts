import { api } from './client';
import type { AppControlNative, Person } from './aiGovernance';

/**
 * Confiança no exec (fase 4B; contrato do agente `docs/contratos/confianca-exec.md`). Backend:
 * `openedr/api/routes_exec_trust.py` e `openedr/exec_trust.py`. Leitura, propor o perfil estrito e pedir exceção:
 * analista; aprovar (publica uma nova revisão assinada), recusar e revogar: administrador. Quem pede nunca aprova.
 */

export type Profile = 'standard' | 'learning' | 'strict';
export type Applicability = 'applies' | 'not_applicable' | 'absent';
export type SubjectKind = 'exec' | 'script' | 'inline';
export type Proposed = 'none' | 'sha256' | 'script_sha256' | 'path' | 'inline';
export type ProposalStatus = 'pending' | 'published' | 'rejected' | 'superseded';
export type ExceptionState = 'pending' | 'active' | 'expired' | 'rejected' | 'cancelled' | 'revoked';
export type ExecMatch = Partial<
  Record<'sha256' | 'script_sha256' | 'path' | 'path_prefix' | 'app_id' | 'package' | 'category' | 'provenance', string>
>;

export interface PolicyException {
  id: string;
  match: ExecMatch;
  uids: number[] | null;
  expires_at: string;
  expired: boolean;
  reason: string;
  ticket: string | null;
  requested_by: string;
  approved_by: string[];
}

export interface ExecTrustConfig {
  profile: Profile;
  hash: { max_bytes: number; budget_ms: number; unavailable: 'fallback' | 'deny'; background: boolean };
  interpreters: { subject: 'script' | 'off' };
  trusted_installers: string[];
  late: 'report' | 'contain';
  exceptions: PolicyException[];
}

export interface CoverageHost {
  device_id: string;
  hostname: string | null;
  os: string;
  versions: number[];
  delivers: 1 | 2 | 3 | null;
  exec_trust: Applicability | null;
  dropped_rules: string[];
  /** Regras aplicadas pelo próprio Windows; ausente num backend anterior. */
  app_control_native?: AppControlNative | null;
  state: string;
}

export interface Overview {
  policy: {
    rev: string;
    version: number | null;
    valid: boolean;
    created_at: string;
    created_by: Person | null;
    exec_trust: ExecTrustConfig | null;
  } | null;
  hosts: CoverageHost[];
  coverage: { v3: number; reduced: number; total: number };
  pending: { exceptions: number; proposals: number };
  limits: { default_days: number; max_days: number };
}

export interface ProposalOfSubject {
  proposed: Proposed;
  match: ExecMatch | null;
  rule: { id: string; action: 'allow'; match: ExecMatch; label?: string } | null;
  weak: boolean;
}

export interface LearnedSubject {
  key: string;
  kind: SubjectKind;
  path: string;
  sha256: string;
  size: number;
  interpreter: string;
  app_id: string;
  name: string;
  category: string;
  provenance: string;
  uids: number[];
  first_seen: string | null;
  last_seen: string | null;
  exec_count: number;
  would_block_count: number;
  agent_proposed: Proposed | '';
  profile_rev: string;
  devices: number;
  device_ids: string[];
  proposal: ProposalOfSubject;
  divergent: boolean;
}

export interface LearnedPage {
  available: boolean;
  truncated: boolean;
  items: LearnedSubject[];
  devices: { device_id: string; hostname: string }[];
  divergent: number;
}

export interface AddedRule {
  id: string;
  match: ExecMatch;
  label: string | null;
  weak: boolean;
  kind: SubjectKind;
  devices: number;
  exec_count: number;
}

export interface SkippedSubject {
  key: string;
  path: string;
  kind: SubjectKind;
  devices: number;
  rule_id?: string;
  action?: string;
  provenance?: string;
}

export interface ProposalDiff {
  profile: { from: Profile | null; to: Profile };
  added: AddedRule[];
  skipped: Record<'trusted' | 'inline' | 'covered' | 'conflict' | 'weak_excluded', SkippedSubject[]>;
  rules_before: number;
  rules_after: number;
  weak: number;
}

export interface Proposal {
  id: string;
  sequence: number;
  status: ProposalStatus;
  stale: boolean;
  base_rev: string | null;
  new_rev: string;
  digest: string;
  comment: string | null;
  created_by: Person | null;
  created_at: string;
  decided_by: Person | null;
  decided_at: string | null;
  decision_note: string | null;
  summary: { added: number; weak: number; skipped: Record<string, number>; profile: ProposalDiff['profile'] };
  source: { devices?: string[]; subjects?: number; divergent?: number; include_weak?: boolean };
  diff?: ProposalDiff;
  document?: Record<string, unknown>;
  can_approve?: boolean;
  published_rev?: string;
}

export interface ExceptionView {
  id: string;
  exception_id: string;
  sequence: number;
  state: ExceptionState;
  match: ExecMatch;
  uids: number[] | null;
  reason: string;
  ticket: string | null;
  valid_days: number;
  requested_by: Person | null;
  requested_by_name: string;
  created_at: string;
  decided_by: Person | null;
  decided_at: string | null;
  decision_note: string | null;
  expires_at: string | null;
  days_left: number | null;
  policy_rev: string | null;
  revoked_by: Person | null;
  revoked_at: string | null;
  revoked_rev: string | null;
}

export interface EnforcementHost {
  device_id: string;
  hostname: string | null;
  prevention: number;
  containment: number;
  observation: number;
  containment_refused: number;
  strict_profile: number;
  exception_allowed: number;
  mismatched: number;
  last_event_at: string | null;
}

export interface EnforcementPage {
  available: boolean;
  days: number;
  items: EnforcementHost[];
  totals: Omit<EnforcementHost, 'device_id' | 'hostname' | 'last_event_at'> | null;
}

export interface ExceptionRequest {
  match: ExecMatch;
  uids: number[] | null;
  reason: string;
  ticket: string | null;
  valid_days: number;
}

const BASE = '/api/ai/exec-trust';

export const execTrustApi = {
  overview: (signal?: AbortSignal) => api.get<Overview>(`${BASE}/overview`, undefined, signal),
  learned: (query: { device_id?: string }, signal?: AbortSignal) => api.get<LearnedPage>(`${BASE}/learned`, { ...query }, signal),
  proposals: (signal?: AbortSignal) => api.get<{ items: Proposal[]; current_rev: string | null }>(`${BASE}/proposals`, undefined, signal),
  proposal: (id: string, signal?: AbortSignal) => api.get<Proposal>(`${BASE}/proposals/${encodeURIComponent(id)}`, undefined, signal),
  propose: (body: { include_weak: boolean; comment?: string | null; device_ids?: string[] | null }) =>
    api.post<Proposal>(`${BASE}/proposals`, body),
  approveProposal: (id: string, digest: string, note: string | null) =>
    api.post<Proposal>(`${BASE}/proposals/${encodeURIComponent(id)}/approve`, { digest, note }),
  rejectProposal: (id: string, note: string | null) => api.post<Proposal>(`${BASE}/proposals/${encodeURIComponent(id)}/reject`, { note }),
  exceptions: (query: { state?: ExceptionState }, signal?: AbortSignal) =>
    api.get<{ items: ExceptionView[]; counts: Partial<Record<ExceptionState, number>>; total: number }>(`${BASE}/exceptions`, { ...query }, signal),
  requestException: (body: ExceptionRequest) => api.post<ExceptionView>(`${BASE}/exceptions`, body),
  approveException: (id: string, note: string | null) => api.post<ExceptionView>(`${BASE}/exceptions/${encodeURIComponent(id)}/approve`, { note }),
  rejectException: (id: string, note: string | null) => api.post<ExceptionView>(`${BASE}/exceptions/${encodeURIComponent(id)}/reject`, { note }),
  cancelException: (id: string) => api.post<ExceptionView>(`${BASE}/exceptions/${encodeURIComponent(id)}/cancel`),
  revokeException: (id: string, note: string | null) => api.post<ExceptionView>(`${BASE}/exceptions/${encodeURIComponent(id)}/revoke`, { note }),
  enforcement: (query: { days?: number; device_id?: string }, signal?: AbortSignal) =>
    api.get<EnforcementPage>(`${BASE}/enforcement`, { ...query }, signal),
};
