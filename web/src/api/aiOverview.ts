import { api } from './client';

/**
 * A visão geral da governança de IA (contrato C4 do lote de 22/12): o que espera uma pessoa, os agentes por risco com
 * o motivo, a cobertura e o que mudou. `null` em qualquer número é "não medido", nunca zero.
 */
export type OverviewArea = 'pending' | 'agents' | 'coverage' | 'changes' | 'sessions';
export type AgentRisk = 'high' | 'medium' | 'low' | 'none';
export type RiskReason = 'denied_calls' | 'destructive_calls' | 'sensitive_data' | 'high_risk_assets' | 'detections' | 'injection_signals';
type Count = number | null;

export interface PendingWork {
  approvals: Count;
  containments_to_authorize: Count;
  responses_open: Count;
  exceptions: Count;
  profile_proposals: Count;
  reassessments: Count;
  oldest_at: string | null;
}

export interface OverviewAgent {
  key: string;
  name: string;
  hosts: Count;
  users: Count;
  sessions: Count;
  risk: AgentRisk;
  reasons: { code: RiskReason | string; count: number }[];
  last_seen: string | null;
}

export interface AiOverview {
  available: boolean;
  generated_at: string;
  window_days: number;
  /** As partes que não puderam ser lidas agora (por exemplo `sessions`). */
  unavailable: (OverviewArea | string)[];
  pending: PendingWork | null;
  agents: { total: Count; new: Count; by_risk: Record<AgentRisk, Count> | null; items: OverviewAgent[] } | null;
  coverage: {
    hosts_total: Count;
    hosts_with_ai: Count;
    hosts_reporting: Count;
    hosts_governed: Count;
    hosts_observed_only: Count;
    sources_incomplete: Count;
    browsers_uncovered: Count;
  } | null;
  changes: { added: Count; changed: Count; removed: Count; high_risk: Count; series?: { day: string; added: number; changed: number; removed: number }[] } | null;
  sessions: { total: Count; sensitive: Count; destructive: Count; denied: Count } | null;
}

/** `governed`: aplica a política de ferramentas; `observed_only`: relata e não aplica; `not_reporting`: não relata. */
export type HostCoverageState = 'governed' | 'observed_only' | 'not_reporting';

export interface HostCoverageItem {
  device_id: string;
  hostname: string | null;
  os: string;
  state: HostCoverageState;
  with_ai: boolean;
  sources_incomplete: number;
  last_report_at: string | null;
}

export interface HostCoveragePage {
  available: boolean;
  total: number;
  limit: number;
  offset: number;
  items: HostCoverageItem[];
}

export const aiOverviewApi = {
  get: (days: number, signal?: AbortSignal) => api.get<AiOverview>('/api/ai/overview', { days }, signal),
  hosts: (query: { days?: number; state?: HostCoverageState; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<HostCoveragePage>('/api/ai/overview/hosts', { ...query }, signal),
};
