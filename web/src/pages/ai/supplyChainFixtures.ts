import type { AiAsset, AiAssetChange, Provenance } from '../../api/ai';
import type { AiBomSummary, Assessment, AssessmentDetail, AssessmentList, AssessmentStatus, ControlCatalog, ControlItem } from '../../api/aiSupplyChain';
import { FX_DEVICE, FX_HOST, fxAsset, fxAssets } from './aiFixtures';

/**
 * DADOS FICTÍCIOS da cadeia de suprimentos de IA (fase 5) para os testes (vitest e Playwright): hosts, usuários,
 * pacotes, sessões e hashes inventados. Nenhum dado de cliente.
 */

export const FX_IA_DEVICE = 'd0000000-0000-4000-8000-00000000a002';
export const FX_IA_HOST = 'estacao-ia-01';
export const FX_ASSESS_TOOL = 'e5000000-0000-4000-8000-000000000001';
export const FX_ASSESS_MODEL = 'e5000000-0000-4000-8000-000000000002';
export const FX_ASSESS_OLD = 'e5000000-0000-4000-8000-000000000003';
const OTHER = { id: '22222222-2222-4222-8222-222222222222', name: 'Bruno Exemplo (fictício)' };
const SHA_MODEL = '3f'.repeat(32);

export const FX_PROV_MCP: Provenance = {
  origin: 'npm',
  publisher: '@exemplo',
  package: '@exemplo/servidor-repositorio',
  version: '^1.4.0',
  repository: '',
  revision: '',
  integrity: 'none',
  sha256: '',
  declared_sha256: '',
  assurance: 'name_only',
  signature: 'not_checked',
  dependencies: [{ name: 'pacote-extra-ficticio', version: '2.0.1', origin: 'config_args' }],
  permissions: ['env:TOKEN_FICTICIO', 'fs:~/projetos'],
  evidence: ['npx'],
  rules: 'provenance/1',
};

export const FX_PROV_MODEL: Provenance = {
  origin: 'ollama',
  publisher: 'registry.ollama.ai',
  package: 'modelo-ficticio',
  version: '8b',
  integrity: 'verified',
  sha256: SHA_MODEL,
  declared_sha256: SHA_MODEL,
  assurance: 'verified',
  signature: 'not_checked',
  dependencies: [],
  permissions: [],
  evidence: ['ollama blob'],
  rules: 'provenance/1',
};

/** O inventário com os campos da fase 5 (um servidor MCP só pelo nome, um modelo verificado com análise truncada). */
export function fxScAssets() {
  const [mcp, model] = fxAssets().items;
  const instruction: AiAsset = fxAsset({
    asset_id: 'instr:/srv/projeto-ficticio/AGENTS.md',
    asset_type: 'instruction',
    client: 'agents_md',
    name: 'AGENTS.md',
    path: '/srv/projeto-ficticio/AGENTS.md',
    risk: 'high',
    change: 'changed',
    sha256: '7a'.repeat(32),
    identity: 'unknown',
    signals: ['invisible_unicode', 'pipe_to_shell'],
    analysis: 'complete',
    analyzer: 'instruction_signals/2',
    provenance: { origin: 'project', repository: 'https://git.exemplo.invalid/projeto-ficticio.git', revision: 'c0ffee'.repeat(6) + 'c0ff', integrity: 'computed', assurance: 'unknown', signature: 'not_checked', rules: 'provenance/1' },
  });
  return fxAssets([
    { ...mcp, identity: 'name_only', signals: [], analysis: '', analyzer: '', sha256: null, provenance: FX_PROV_MCP, bom_ref: mcp.asset_id },
    {
      ...model,
      risk: 'medium',
      identity: 'verified',
      sha256: SHA_MODEL,
      signals: ['pickle', 'scan_incomplete'],
      analysis: 'truncated',
      analyzer: 'load_risk/2',
      provenance: FX_PROV_MODEL,
      bom_ref: model.asset_id,
    },
    instruction,
  ]);
}

export const FX_SC_CHANGES: AiAssetChange[] = [
  {
    ...fxAsset({ identity: 'name_only', provenance: FX_PROV_MCP }),
    observed_at: '2026-12-20T09:00:00Z',
    event_id: 'ev-sc-1',
    changed_aspects: ['dependency', 'permissions'],
  },
  {
    ...fxAsset({
      asset_id: 'model:/home/outro/.ollama/models/blobs/sha256-ficticio',
      asset_type: 'model',
      client: 'ollama',
      name: 'modelo-ficticio:8b',
      path: '/home/outro/.ollama/models/blobs/sha256-ficticio',
      risk: 'medium',
      sha256: SHA_MODEL,
      identity: 'verified',
      signals: ['pickle', 'scan_incomplete'],
      analysis: 'truncated',
    }),
    observed_at: '2026-12-20T08:30:00Z',
    event_id: 'ev-sc-2',
    changed_aspects: [],
  },
];

function assessment(overrides: Partial<Assessment>): Assessment {
  return {
    id: FX_ASSESS_TOOL,
    device_id: FX_DEVICE,
    hostname: FX_HOST,
    subject_type: 'tool',
    subject_key: 'tool:repositorio-ficticio/criar_branch',
    asset_type: null,
    name: 'criar_branch',
    server: 'repositorio-ficticio',
    tool: 'criar_branch',
    trigger: 'tool_identity_changed',
    changed: ['description', 'inputSchema'],
    previous_fingerprint: '1a'.repeat(32),
    fingerprint: '2b'.repeat(32),
    risk: 'high',
    identity: 'name_only',
    signals: [],
    analysis: '',
    observed_at: '2026-12-20T09:00:00Z',
    opened_at: '2026-12-20T09:00:05Z',
    status: 'open',
    decision: null,
    invalidated_approvals: [
      { approval_id: 'apv-0123456789abcdef01234567', pending_id: 'pnd-ficticio-01', tool: 'criar_branch', server: 'repositorio-ficticio', verdict: 'approve' },
    ],
    incompatible_exceptions: [
      { policy_rev: 7, rule_id: 'excecao-repositorio', decision: 'allow', owner: 'exemplo', ticket: 'CHG-0001', expires_at: '2027-01-31T00:00:00Z', why: 'pinned_to_old_identity' },
      { policy_rev: 7, rule_id: 'excecao-servidor', decision: 'allow', owner: 'exemplo', ticket: null, expires_at: null, why: 'not_pinned' },
    ],
    impacted_sessions: [
      { session: 'ab'.repeat(16), instance: '1a2b3c4d:4242:90012', client: 'claude_code', calls: 3, last_at: '2026-12-20T08:55:00Z', identities: ['1a'.repeat(32)] },
      { session: 'cd'.repeat(16), instance: '1a2b3c4d:4300:91000', client: 'codex', calls: 1, last_at: '2026-12-20T08:40:00Z', identities: ['1a'.repeat(32)] },
    ],
    sessions_tracked: true,
    provenance: FX_PROV_MCP,
    ...overrides,
  };
}

export const FX_ASSESSMENTS: Assessment[] = [
  assessment({}),
  assessment({
    id: FX_ASSESS_MODEL,
    device_id: FX_IA_DEVICE,
    hostname: FX_IA_HOST,
    subject_type: 'asset',
    subject_key: 'model:/home/outro/.ollama/models/blobs/sha256-ficticio',
    asset_type: 'model',
    name: 'modelo-ficticio:8b',
    server: null,
    tool: null,
    trigger: 'asset_changed',
    changed: ['content', 'load_risk'],
    risk: 'medium',
    identity: 'verified',
    signals: ['pickle_dangerous_import', 'scan_incomplete'],
    analysis: 'truncated',
    invalidated_approvals: [],
    incompatible_exceptions: [],
    impacted_sessions: [],
    sessions_tracked: false,
    provenance: FX_PROV_MODEL,
    opened_at: '2026-12-20T08:30:05Z',
  }),
  assessment({
    id: FX_ASSESS_OLD,
    status: 'accepted_with_exception',
    changed: ['annotations'],
    opened_at: '2026-12-10T10:00:00Z',
    observed_at: '2026-12-10T10:00:00Z',
    decision: { by: OTHER, at: '2026-12-10T11:00:00Z', note: 'Mudança revisada com o time do repositório fictício.', valid_until: '2027-01-10T11:00:00Z' },
    invalidated_approvals: [],
    incompatible_exceptions: [],
    impacted_sessions: [],
  }),
];

const STATUSES: AssessmentStatus[] = ['open', 'accepted', 'accepted_with_exception', 'rejected', 'superseded'];

export function fxAssessmentList(status?: string | null, items: Assessment[] = FX_ASSESSMENTS, available = true): AssessmentList {
  const shown = items.filter((a) => !status || a.status === status);
  return {
    available,
    sync: available ? 'ok' : 'unavailable',
    total: shown.length,
    counts: Object.fromEntries(STATUSES.map((s) => [s, items.filter((a) => a.status === s).length])) as AssessmentList['counts'],
    items: shown,
  };
}

export function fxAssessmentDetail(id: string, overrides: Partial<Assessment> = {}): AssessmentDetail {
  const a = { ...(FX_ASSESSMENTS.find((x) => x.id === id) ?? FX_ASSESSMENTS[0]), ...overrides };
  return { ...a, history: FX_ASSESSMENTS.filter((x) => x.id !== a.id && x.subject_key === a.subject_key) };
}

/** A reavaliação da ferramenta já decidida (a resposta do POST e o GET seguinte). */
export function fxDecided(): Assessment {
  return {
    ...FX_ASSESSMENTS[0],
    status: 'rejected',
    decision: { by: { id: '11111111-1111-4111-8111-111111111111', name: 'Ana Exemplo (fictícia)' }, at: '2026-12-20T09:30:00Z', note: 'Descrição nova pede segredo.', valid_until: null },
  };
}

export const FX_AIBOM_SUMMARY: AiBomSummary = {
  spec_version: '1.7',
  schema_url: 'http://cyclonedx.org/schema/bom-1.7.schema.json',
  schema_sha256: '73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce',
  components: 3,
  services: 1,
  dependencies: 1,
  extensions: ['segark:identity', 'segark:signals', 'segark:analysis', 'segark:analyzer'],
  generated_at: '2026-12-20T09:40:00Z',
};

export const FX_AIBOM = {
  bomFormat: 'CycloneDX',
  specVersion: '1.7',
  version: 1,
  metadata: { timestamp: '2026-12-20T09:40:00Z', properties: [{ name: 'segark:extensions', value: 'segark-ai/1' }] },
  components: [{ 'bom-ref': 'model:ficticio', type: 'machine-learning-model', name: 'modelo-ficticio', version: '8b' }],
  services: [],
  dependencies: [],
};

const control = (overrides: Partial<ControlItem>): ControlItem => ({
  id: 'inventario-procedencia',
  title: 'Inventário de ativos de IA com procedência',
  evidence: 'Inventário contínuo de modelos, instruções e servidores MCP com origem e garantia da identidade.',
  mappings: [
    { framework: 'nist_ai_rmf', refs: ['GOVERN 1.6'] },
    { framework: 'iso_42001', refs: ['A.4.2–A.4.6', 'A.7.5'] },
    { framework: 'owasp_llm', refs: ['LLM04 Supply Chain'] },
    { framework: 'mitre_atlas', refs: ['AML.T0010'] },
  ],
  scope: 'Estações de desenvolvimento com agentes de IA',
  exceptions: null,
  owner: 'exemplo',
  valid_until: '2027-06-30T00:00:00Z',
  status: 'valid',
  updated_at: '2026-12-15T10:00:00Z',
  updated_by: OTHER,
  ...overrides,
});

export const FX_CONTROLS: ControlCatalog = {
  catalog_version: 'controles-ia/1',
  disclaimer: 'O mapeamento indica evidência do produto; não certifica conformidade.',
  frameworks: [
    { id: 'nist_ai_rmf', name: 'NIST AI RMF', version: 'AI 100-1 1.0 e AI 600-1', verified: true, note: null },
    { id: 'iso_42001', name: 'ISO/IEC 42001', version: '2023, Anexo A', verified: false, note: 'Norma paga: títulos por fonte secundária.' },
    { id: 'owasp_llm', name: 'OWASP Top 10 for LLM Applications', version: '2026', verified: true, note: null },
    { id: 'mitre_atlas', name: 'MITRE ATLAS', version: 'v2026.11', verified: true, note: null },
  ],
  items: [
    control({}),
    control({
      id: 'risco-carga-modelo',
      title: 'Risco de carga do modelo',
      evidence: 'Análise estática do formato do modelo, sem carregar nem executar.',
      mappings: [
        { framework: 'nist_ai_rmf', refs: ['MEASURE 2.7', 'MANAGE 3.1'] },
        { framework: 'iso_42001', refs: ['A.10.3'] },
      ],
      owner: 'exemplo',
      valid_until: '2026-11-30T00:00:00Z',
      status: 'expired',
    }),
    control({
      id: 'aibom-exportada',
      title: 'AI-BOM exportada',
      evidence: 'Exportação CycloneDX 1.7 do inventário de IA por host ou organização.',
      mappings: [{ framework: 'nist_ai_rmf', refs: ['GOVERN 1.6', 'MAP 4.2'] }],
      scope: null,
      exceptions: null,
      owner: null,
      valid_until: null,
      status: 'undefined',
      updated_at: null,
      updated_by: null,
    }),
  ],
};
