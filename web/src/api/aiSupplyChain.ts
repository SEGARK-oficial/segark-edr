import { api, saveBlob, seg } from './client';
import type { AiIdentity, Person, Provenance } from './ai';

/**
 * Cadeia de suprimentos de IA (fase 5): a reavaliação de um ativo ou de uma ferramenta MCP que mudou, a AI-BOM
 * (CycloneDX 1.7) e o mapeamento de controles. Contrato: `docs/contratos/cadeia-suprimentos-ia.md` do agente.
 * Leitura: analista; decisão: responder; edição de controle: administrador. Data Lake fora do ar → `available: false`.
 */

export type AssessmentStatus = 'open' | 'accepted' | 'accepted_with_exception' | 'rejected' | 'superseded';
export type AssessmentDecision = 'accept' | 'accept_with_exception' | 'reject';
export type AssessmentTrigger = 'asset_changed' | 'tool_identity_changed';
export type ExceptionWhy = 'pinned_to_old_identity' | 'not_pinned' | 'server_changed';

export interface InvalidatedApproval {
  approval_id: string;
  pending_id: string;
  tool: string;
  server: string;
  verdict: string;
}

export interface IncompatibleException {
  policy_rev: string | number;
  rule_id: string;
  decision: string;
  owner: string;
  ticket: string | null;
  expires_at: string | null;
  why: ExceptionWhy | string;
}

export interface ImpactedSession {
  session: string;
  instance: string;
  client: string;
  calls: number;
  last_at: string;
  identities: string[];
}

export interface Assessment {
  id: string;
  device_id: string;
  hostname: string | null;
  subject_type: 'asset' | 'tool';
  subject_key: string;
  asset_type: 'mcp_server' | 'instruction' | 'model' | null;
  name: string;
  server: string | null;
  tool: string | null;
  trigger: AssessmentTrigger | string;
  changed: string[];
  previous_fingerprint: string | null;
  fingerprint: string | null;
  risk: string;
  identity: AiIdentity | string;
  signals: string[];
  analysis: string;
  observed_at: string;
  opened_at: string;
  status: AssessmentStatus;
  decision: { by: Person | null; at: string; note: string; valid_until: string | null } | null;
  invalidated_approvals: InvalidatedApproval[];
  incompatible_exceptions: IncompatibleException[];
  impacted_sessions: ImpactedSession[];
  sessions_tracked: boolean;
  provenance: Provenance | null;
}

export interface AssessmentDetail extends Assessment {
  /** As outras avaliações do mesmo sujeito, mais novas primeiro. */
  history: Assessment[];
}

export interface AssessmentList {
  available: boolean;
  sync: 'ok' | 'unavailable';
  total: number;
  counts: Record<AssessmentStatus, number>;
  items: Assessment[];
}

export interface AiBomSummary {
  /** `false`: o Data Lake está fora do ar e o resto do resumo não vem. */
  available?: boolean;
  spec_version: string;
  schema_url: string;
  schema_sha256: string;
  components: number;
  services: number;
  dependencies: number;
  extensions: string[];
  generated_at: string;
}

export interface ControlFramework {
  id: string;
  name: string;
  version: string;
  verified: boolean;
  note: string | null;
}

export type ControlStatus = 'valid' | 'expired' | 'undefined';

export interface ControlItem {
  id: string;
  title: string;
  evidence: string;
  mappings: { framework: string; refs: string[] }[];
  scope: string | null;
  exceptions: string | null;
  owner: string | null;
  valid_until: string | null;
  status: ControlStatus;
  updated_at: string | null;
  updated_by: Person | null;
}

export interface ControlCatalog {
  catalog_version: string;
  disclaimer: string;
  frameworks: ControlFramework[];
  items: ControlItem[];
}

export interface ControlEdit {
  scope: string | null;
  exceptions: string | null;
  owner: string | null;
  valid_until: string | null;
}

const BASE = '/api/ai/supply-chain';

export const supplyChainApi = {
  assessments: (
    query: { status?: AssessmentStatus; device_id?: string; subject_key?: string; limit?: number; offset?: number },
    signal?: AbortSignal,
  ) => api.get<AssessmentList>(`${BASE}/assessments`, { ...query }, signal),
  assessment: (id: string, signal?: AbortSignal) => api.get<AssessmentDetail>(`${BASE}/assessments/${seg(id)}`, undefined, signal),
  decide: (id: string, body: { decision: AssessmentDecision; note: string; valid_until?: string }) =>
    api.post<Assessment>(`${BASE}/assessments/${seg(id)}/decision`, body),
  aibomSummary: (query: { device_id?: string; include_hostnames?: boolean }, signal?: AbortSignal) =>
    api.get<AiBomSummary>(`${BASE}/aibom`, { ...query, summary: 1 }, signal),
  /** Baixa o documento CycloneDX (download autenticado) e o salva com o nome dado. */
  exportAibom: async (query: { device_id?: string; include_hostnames?: boolean }, filename: string): Promise<'saved' | 'unavailable'> => {
    const { blob, headers } = await api.download(`${BASE}/aibom`, { ...query });
    // Data Lake fora do ar: a resposta é `{"available": false}` em JSON, não um documento para salvar.
    if ((headers.get('content-type') ?? '').startsWith('application/json') && blob.size < 256) {
      try {
        if ((JSON.parse(await blob.text()) as { available?: boolean }).available === false) return 'unavailable';
      } catch {
        // não é o aviso: é o documento
      }
    }
    saveBlob(blob, filename);
    return 'saved';
  },
  controls: (signal?: AbortSignal) => api.get<ControlCatalog>(`${BASE}/controls`, undefined, signal),
  updateControl: (id: string, body: ControlEdit) => api.request<ControlItem>('PUT', `${BASE}/controls/${seg(id)}`, { body }),
};
