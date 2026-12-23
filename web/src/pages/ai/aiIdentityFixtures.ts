import type {
  Connector,
  ConnectorSpec,
  ConnectorWithHealth,
  IdentityDetail,
  IdentityList,
  IdentityRow,
  PathStep,
  StateCode,
  SubjectKind,
} from '../../api/aiIdentity';

/**
 * DADOS FICTÍCIOS para os testes (vitest e Playwright) da identidade e SaaS dos agentes de IA (fase 3B): conectores,
 * agentes, identidades, pessoas, ids e domínios inventados (`example.net`, `*.example`). Nenhum dado de cliente nem
 * de tenant real.
 */

export const FX_CONN_ENTRA = 'c0000000-0000-4000-8000-0000000000e1';
export const FX_CONN_COPILOT = 'c0000000-0000-4000-8000-0000000000c2';
export const FX_AGENT = 'a0000000-0000-4000-8000-0000000000a1';
export const FX_ORPHAN = 'b0000000-0000-4000-8000-0000000000b1';
export const FX_DORMANT = 'b0000000-0000-4000-8000-0000000000b2';
export const FX_EXCESSIVE = 'b0000000-0000-4000-8000-0000000000b3';
export const FX_RUNAS = 'b0000000-0000-4000-8000-0000000000b4';
export const FX_LINK = 'l0000000-0000-4000-8000-000000000001';
export const FX_ID_DEVICE = 'd0000000-0000-4000-8000-00000000a001';
const GRAPH = 'r0000000-0000-4000-8000-0000000000f1';
const NOW = '2026-12-20T09:00:00Z';

const ENTRA_RESOURCES = [
  { name: 'principals', label: 'Identidades de serviço', core: true },
  { name: 'agent_identities', label: 'Identidades de agente', core: true },
  { name: 'owners', label: 'Responsáveis', core: false },
  { name: 'grants', label: 'Concessões', core: false },
  { name: 'sign_in', label: 'Última entrada (uso)', core: false },
];
const COPILOT_RESOURCES = [
  { name: 'agents', label: 'Agentes', core: true },
  { name: 'owners', label: 'Responsáveis', core: false },
  { name: 'components', label: 'Componentes', core: false },
  { name: 'connections', label: 'Conexões', core: false },
  { name: 'usage', label: 'Transcrições (uso)', core: false },
];

export function fxEntraConnector(overrides: Partial<Connector> = {}): Connector {
  return {
    id: FX_CONN_ENTRA,
    name: 'Entra ID do tenant fictício',
    kind: 'entra_id',
    mode: 'live',
    enabled: true,
    health: {
      status: 'ok',
      reasons: [],
      resources: ENTRA_RESOURCES.map((r, i) => ({ ...r, status: 'complete' as const, at: '2026-12-20T08:30:00Z', count: [14, 3, 17, 42, 9][i], message: null })),
    },
    last_attempt_at: '2026-12-20T08:30:00Z',
    last_success_at: '2026-12-20T08:30:00Z',
    last_error_code: null,
    last_error: null,
    sync_interval_min: 60,
    max_lag_min: 1440,
    dormancy_days: 30,
    counts: { principals: 17, agents: 0, grants: 42 },
    config: { tenant_id: '00000000-0000-4000-8000-0000000000aa', client_id: '00000000-0000-4000-8000-0000000000bb', app_ids: ['00000000-0000-4000-8000-0000000000cc'], tags: ['agente-ia'] },
    credential: { read: { set_at: '2026-12-18T14:00:00Z', hint: 'x9Q2', expires_at: '2027-06-18T00:00:00Z' }, response: null },
    ...overrides,
  };
}

export function fxCopilotConnector(overrides: Partial<Connector> = {}): Connector {
  return {
    id: FX_CONN_COPILOT,
    name: 'Copilot Studio — ambiente fictício',
    kind: 'copilot_studio',
    mode: 'live',
    enabled: true,
    health: {
      status: 'degraded',
      reasons: ['Transcrições (uso): sem permissão (403). O uso dos agentes fica sem fonte e a dormência fica suspensa.'],
      resources: COPILOT_RESOURCES.map((r) =>
        r.name === 'usage'
          ? { ...r, status: 'forbidden' as const, at: null, count: null, message: 'O provedor respondeu 403: falta o papel Bot Transcript Viewer.' }
          : { ...r, status: 'complete' as const, at: '2026-12-20T08:20:00Z', count: r.name === 'agents' ? 2 : 5, message: null },
      ),
    },
    last_attempt_at: '2026-12-20T08:20:00Z',
    last_success_at: '2026-12-20T08:20:00Z',
    last_error_code: null,
    last_error: null,
    sync_interval_min: 60,
    max_lag_min: 1440,
    dormancy_days: 30,
    counts: { principals: 0, agents: 2, grants: 0 },
    config: { tenant_id: '00000000-0000-4000-8000-0000000000aa', client_id: '00000000-0000-4000-8000-0000000000dd', environment_url: 'https://ambiente-ficticio.crm.example' },
    credential: { read: null, response: null },
    ...overrides,
  };
}

export const FX_CONNECTORS: Connector[] = [fxEntraConnector(), fxCopilotConnector()];

/** The connector as the list and the detail carry it (name, kind and health). */
export const withHealth = (c: Connector): ConnectorWithHealth => ({ id: c.id, name: c.name, kind: c.kind, health: c.health });

/** An analyst's view: no configuration, no credential. */
export const forAnalyst = (c: Connector): Connector => {
  const { config: _config, credential: _credential, ...rest } = c;
  return rest;
};

export const FX_SPECS: ConnectorSpec[] = [
  {
    kind: 'entra_id',
    title: 'Entra ID (Microsoft Graph)',
    native_scope: 'Identidades de agente e as identidades de serviço com App ID ou tag configurados.',
    owners: 'Donos pelo /owners; patrocinadores não são lidos (sem permissão só de leitura).',
    execution_identity: 'A própria identidade.',
    linked_connectors: 'Nenhum.',
    usage_events: 'Última entrada da identidade (relatório beta, licença P1 ou P2).',
    usage_semantics: 'summary',
    pagination: 'nextLink do provedor, sem montar URL.',
    cursor: 'deltaLink das identidades de serviço; vence em 7 dias.',
    rate_limits: '429 com Retry-After; relatórios: 5 requisições a cada 10 s.',
    exclusions: ['Aplicativos de primeira parte, salvo quando listados nos App IDs.'],
    read_permissions: [
      { resource: 'principals', permission: 'Application.Read.All', optional: false, note: '' },
      { resource: 'agent_identities', permission: 'AgentIdentity.Read.All', optional: false, note: '' },
      { resource: 'owners', permission: 'User.Read.All', optional: true, note: 'Sem ela, o estado da conta do dono fica desconhecido.' },
      { resource: 'grants', permission: 'Directory.Read.All', optional: false, note: 'Mínimo documentado para as concessões delegadas.' },
      { resource: 'sign_in', permission: 'AuditLog.Read.All', optional: true, note: 'Licença Entra ID P1 ou P2.' },
    ],
    response_permissions: [
      { action: 'Desabilitar a identidade de agente', permission: 'AgentIdentity.EnableDisable.All' },
      { action: 'Revogar uma concessão delegada', permission: 'DelegatedPermissionGrant.ReadWrite.All' },
    ],
    failures: '401 ou 403 num recurso essencial: sem permissão. Num complementar: degradado.',
    max_lag_default_min: 1440,
    config_fields: [
      { key: 'tenant_id', label: 'ID do tenant', type: 'text', required: true, help: 'O diretório que o conector lê.' },
      { key: 'client_id', label: 'ID do aplicativo de leitura', type: 'text', required: true, help: 'O aplicativo registrado só com as permissões de leitura acima.' },
      { key: 'app_ids', label: 'App IDs no escopo', type: 'list', required: false, help: 'Um por linha.' },
      { key: 'tags', label: 'Tags no escopo', type: 'list', required: false, help: 'Um por linha.' },
      { key: 'usage_coverage_from', label: 'Relatório de entradas ativo desde', type: 'date', required: false, help: 'Sem a data, a cobertura começa na primeira leitura completa.' },
    ],
    resources: ENTRA_RESOURCES,
  },
  {
    kind: 'copilot_studio',
    title: 'Copilot Studio (Web API do Dataverse)',
    native_scope: 'Os agentes de um ambiente do Dataverse.',
    owners: 'Dono do registro do agente (pessoa ou equipe).',
    execution_identity: 'Vínculo confirmado por analista ou App ID exato informado por uma fonte; nunca o nome.',
    linked_connectors: 'Referências de conexão do agente; a credencial (autor ou usuário) não tem coluna documentada.',
    usage_events: 'Transcrições de conversa (30 min de atraso, retenção de 30 dias).',
    usage_semantics: 'events',
    pagination: 'nextLink do provedor.',
    cursor: 'Controle de mudanças da tabela de agentes.',
    rate_limits: '6.000 requisições por 5 min por usuário; 429 com Retry-After.',
    exclusions: [],
    read_permissions: [
      { resource: 'agents', permission: 'Papel de leitura das tabelas bot e botcomponent', optional: false, note: 'Papel mínimo exato não verificado.' },
      { resource: 'usage', permission: 'Bot Transcript Viewer', optional: true, note: 'Sem ele, o uso fica sem fonte.' },
    ],
    response_permissions: [],
    failures: '403 nas transcrições: degradado e cobertura insuficiente nos agentes.',
    max_lag_default_min: 1440,
    config_fields: [
      { key: 'tenant_id', label: 'ID do tenant', type: 'text', required: true, help: '' },
      { key: 'client_id', label: 'ID do aplicativo de leitura', type: 'text', required: true, help: '' },
      { key: 'environment_url', label: 'URL do ambiente', type: 'text', required: true, help: 'https://<ambiente>.crm.dynamics.com' },
      { key: 'transcript_retention_days', label: 'Retenção das transcrições (dias)', type: 'number', required: false, help: 'Padrão: 30.' },
    ],
    resources: COPILOT_RESOURCES,
  },
];

// ----------------------------------------------------------------------------- the list

export function fxRow(overrides: Partial<IdentityRow> = {}): IdentityRow {
  return {
    kind: 'principal',
    id: FX_DORMANT,
    name: 'agente-atendimento-ficticio',
    subtitle: 'Identidade de agente',
    external_id: 'e0000000-0000-4000-8000-000000000002',
    connector: { id: FX_CONN_ENTRA, name: 'Entra ID do tenant fictício', kind: 'entra_id' },
    states: [{ code: 'dormant', detail: 'never_used' }],
    risk: { score: 2, confidence: 'high' },
    authority: 'known',
    last_used_at: null,
    usage_source: { status: 'complete', observed_at: '2026-12-20T08:30:00Z' },
    owners: [{ name: 'Diego Exemplo (fictício)', kind: 'user', active: true }],
    removed_at: null,
    ...overrides,
  };
}

export const FX_ROWS: IdentityRow[] = [
  fxRow({
    kind: 'agent',
    id: FX_AGENT,
    name: 'Assistente de compras (fictício)',
    subtitle: 'Agente do Copilot Studio · ambiente fictício',
    external_id: 'e0000000-0000-4000-8000-0000000000a1',
    connector: { id: FX_CONN_COPILOT, name: 'Copilot Studio — ambiente fictício', kind: 'copilot_studio' },
    states: [
      { code: 'unapproved', detail: 'unknown' },
      { code: 'coverage_insufficient', detail: null },
    ],
    risk: { score: 3, confidence: 'reduced' },
    authority: 'unknown',
    usage_source: { status: 'forbidden', observed_at: null },
    owners: [{ name: 'Equipe Compras (fictícia)', kind: 'group', active: true }],
  }),
  fxRow({
    id: FX_ORPHAN,
    name: 'app-relatorios-ficticio',
    subtitle: 'Identidade de serviço',
    external_id: 'e0000000-0000-4000-8000-000000000001',
    states: [
      { code: 'unapproved', detail: 'in_review' },
      { code: 'orphan', detail: 'owners_inactive' },
    ],
    risk: { score: 4, confidence: 'high' },
    last_used_at: '2026-12-19T22:10:00Z',
    owners: [{ name: 'Carla Exemplo (fictícia)', kind: 'user', active: false }],
  }),
  fxRow(),
  fxRow({
    id: FX_EXCESSIVE,
    name: 'integracao-email-ficticia',
    subtitle: 'Identidade de serviço',
    external_id: 'e0000000-0000-4000-8000-000000000003',
    states: [{ code: 'excessive', detail: null }],
    risk: { score: 5, confidence: 'high' },
    last_used_at: '2026-12-20T07:45:00Z',
    owners: [
      { name: 'Equipe Integrações (fictícia)', kind: 'group', active: true },
      { name: 'Bruno Exemplo (fictício)', kind: 'user', active: null },
    ],
  }),
];

const STATES: StateCode[] = ['unapproved', 'orphan', 'dormant', 'coverage_insufficient', 'excessive', 'removed'];

/** The list as the API answers it: `counts.by_state` with the same predicate as the `state` filter. */
export function fxIdentityList(
  query: { kind?: string | null; state?: string | null; q?: string | null } = {},
  rows: IdentityRow[] = FX_ROWS,
  connectors: Connector[] = FX_CONNECTORS,
): IdentityList {
  const q = (query.q ?? '').toLowerCase();
  const base = rows.filter((r) => (!query.kind || r.kind === query.kind) && (!q || r.name.toLowerCase().includes(q)));
  const items = base.filter((r) => !query.state || r.states.some((s) => s.code === query.state));
  const by = (code: StateCode) => base.filter((r) => r.states.some((s) => s.code === code)).length;
  return {
    items,
    total: items.length,
    counts: {
      all: rows.length,
      by_kind: { agent: rows.filter((r) => r.kind === 'agent').length, principal: rows.filter((r) => r.kind === 'principal').length },
      by_state: Object.fromEntries(STATES.map((s) => [s, by(s)])) as Record<StateCode, number>,
    },
    connectors: connectors.map(withHealth),
  };
}

// ----------------------------------------------------------------------------- the detail

type PrincipalStep = Extract<PathStep, { kind: 'principal' }>;
const AGENT_STEP: PathStep = { kind: 'agent', name: 'Assistente de compras (fictício)' };
const RUNAS_STEP: PrincipalStep = { kind: 'principal', name: 'id-assistente-compras-ficticio', id: 'e0000000-0000-4000-8000-0000000000b4', app_id: '00000000-0000-4000-8000-0000000000ee' };
const graph = (permission: string): PathStep => ({ kind: 'resource', name: 'Microsoft Graph', id: GRAPH, permission });
const fresh = { source: 'entra_id:grants', observed_at: '2026-12-20T08:30:00Z', source_status: 'complete', confidence: 'confirmed' as const };

/** The agent: authority unknown (a declared run-as identity no connector read), usage source without permission. */
export function fxAgentDetail(overrides: Partial<IdentityDetail> = {}): IdentityDetail {
  return {
    kind: 'agent',
    id: FX_AGENT,
    name: 'Assistente de compras (fictício)',
    external_id: 'e0000000-0000-4000-8000-0000000000a1',
    subtitle: 'Agente do Copilot Studio · ambiente fictício',
    connector: withHealth(fxCopilotConnector()),
    facts: {
      environment: 'ambiente-ficticio',
      schema_name: 'cr000_assistenteCompras',
      state: 'Publicado',
      auth_mode: 'Microsoft Entra ID',
      created_at: '2026-09-01T12:00:00Z',
      first_seen_at: '2026-12-01T10:00:00Z',
      last_seen_at: '2026-12-20T08:20:00Z',
      app_id: null,
      removed_at: null,
    },
    owners: [{ external_id: 'g0000000-0000-4000-8000-000000000001', kind: 'group', name: 'Equipe Compras (fictícia)', active: true }],
    owners_source: { status: 'complete', observed_at: '2026-12-20T08:20:00Z' },
    approval: null,
    relations: {
      configured: [
        { kind: 'Tópico', name: 'Abrir pedido de compra' },
        { kind: 'Ação', name: 'Enviar e-mail ao fornecedor' },
        { kind: 'Conhecimento', name: 'Catálogo de fornecedores (fictício)' },
      ],
      configured_evidence: { source: 'copilot_studio:components', observed_at: '2026-12-20T08:20:00Z', source_status: 'complete', confidence: 'reported' },
      granted: [
        {
          principal: RUNAS_STEP.id,
          principal_name: RUNAS_STEP.name,
          kind: 'app_role',
          resource_id: GRAPH,
          resource_name: 'Microsoft Graph',
          permission: 'Mail.Send',
          consent_type: null,
          on_behalf_of: null,
          expires_at: null,
          evidence: fresh,
          path: [AGENT_STEP, RUNAS_STEP, { kind: 'grant', grant: 'app_role', consent_type: null, on_behalf_of: null, id: 'g-app-1' }, graph('Mail.Send')],
        },
        {
          principal: RUNAS_STEP.id,
          principal_name: RUNAS_STEP.name,
          kind: 'delegated',
          resource_id: GRAPH,
          resource_name: 'Microsoft Graph',
          permission: 'Files.Read.All',
          consent_type: 'AllPrincipals',
          on_behalf_of: null,
          expires_at: '2027-03-01T00:00:00Z',
          evidence: fresh,
          path: [AGENT_STEP, RUNAS_STEP, { kind: 'grant', grant: 'delegated', consent_type: 'AllPrincipals', on_behalf_of: null, id: 'g-del-1' }, graph('Files.Read.All')],
        },
      ],
      inherited: [
        { connector: 'Office 365 Outlook', name: 'Conexão de e-mail do agente', auth: 'maker', owner: 'Equipe Compras (fictícia)', text: 'Usa a credencial de quem criou a conexão: verifique o acesso dessa conta.' },
      ],
      reachable: [
        {
          key: `${RUNAS_STEP.id}|app|${GRAPH}`,
          principal: RUNAS_STEP.id,
          principal_name: RUNAS_STEP.name,
          token: 'app',
          resource_id: GRAPH,
          resource_name: 'Microsoft Graph',
          on_behalf_of: null,
          status: 'reachable',
          combination: [],
          paths: [
            {
              permission: 'Mail.Send',
              status: 'reachable',
              conditions: [
                { key: 'grants_current', text: 'Concessões lidas numa leitura completa dentro do atraso máximo', status: 'satisfied', source: 'entra_id:grants' },
                { key: 'principal_enabled', text: 'Identidade habilitada (accountEnabled)', status: 'satisfied', source: 'entra_id:principals' },
              ],
              path: [AGENT_STEP, RUNAS_STEP, { kind: 'grant', grant: 'app_role', consent_type: null, on_behalf_of: null, id: 'g-app-1' }, graph('Mail.Send')],
            },
          ],
        },
        {
          key: `${RUNAS_STEP.id}|delegated|${GRAPH}|*`,
          principal: RUNAS_STEP.id,
          principal_name: RUNAS_STEP.name,
          token: 'delegated',
          resource_id: GRAPH,
          resource_name: 'Microsoft Graph',
          on_behalf_of: null,
          status: 'conditional',
          combination: [],
          paths: [
            {
              permission: 'Files.Read.All',
              status: 'conditional',
              conditions: [
                { key: 'grants_current', text: 'Concessões lidas numa leitura completa dentro do atraso máximo', status: 'satisfied', source: 'entra_id:grants' },
                { key: 'grant_valid', text: 'Concessão válida até 01/03/2027', status: 'satisfied', source: 'entra_id:grants' },
                { key: 'delegating_user', text: 'Vale só em nome do usuário que usa o agente e até o que ele pode fazer', status: 'satisfied', source: 'entra_id:grants' },
              ],
              path: [AGENT_STEP, RUNAS_STEP, { kind: 'grant', grant: 'delegated', consent_type: 'AllPrincipals', on_behalf_of: null, id: 'g-del-1' }, graph('Files.Read.All')],
            },
          ],
        },
        {
          key: '00000000-0000-4000-8000-0000000000ff|app|?',
          principal: '00000000-0000-4000-8000-0000000000ff',
          principal_name: '00000000-0000-4000-8000-0000000000ff (declarada, não lida)',
          token: 'app',
          resource_id: '',
          resource_name: 'Recurso não lido',
          on_behalf_of: null,
          status: 'unknown',
          combination: [],
          paths: [
            {
              permission: '(não lida)',
              status: 'unknown',
              conditions: [
                {
                  key: 'run_as_identity',
                  text: 'Identidade de execução 00000000-0000-4000-8000-0000000000ff declarada pelo agente e não lida em nenhum conector de identidade',
                  status: 'unknown',
                  source: 'copilot_studio:agents',
                },
              ],
              path: [AGENT_STEP, { kind: 'principal', name: 'Identidade declarada (não lida)', id: '00000000-0000-4000-8000-0000000000ff', app_id: '00000000-0000-4000-8000-0000000000ff' }],
            },
          ],
        },
      ],
      exercised: [],
      authority: 'unknown',
      pending: [
        {
          permission: null,
          principal: '00000000-0000-4000-8000-0000000000ff',
          key: 'run_as_identity',
          text: 'Identidade de execução 00000000-0000-4000-8000-0000000000ff declarada pelo agente e não lida em nenhum conector de identidade',
          status: 'unknown',
          source: 'copilot_studio:agents',
        },
      ],
    },
    states: [
      { code: 'unapproved', detail: 'unknown', reasons: ['Descoberto sem decisão de governança no escopo (desconhecido).'] },
      {
        code: 'coverage_insufficient',
        detail: null,
        reasons: ['Transcrições (uso): sem permissão', 'Dormência e remoção automática ficam suspensas até a fonte voltar.'],
        sources: [
          { source: 'Transcrições (uso)', reason: 'sem permissão' },
          { source: 'identidade de execução', reason: '00000000-0000-4000-8000-0000000000ff sem conector de identidade que a leia' },
        ],
      },
    ],
    risk: {
      score: 3,
      confidence: 'reduced',
      factors: [
        { key: 'privileged_reachable', points: 2, text: 'Permissão ampla alcançável: Mail.Send' },
        { key: 'unapproved', points: 1, text: 'Sem decisão de governança.' },
        { key: 'maker_credentials', points: 1, text: 'Usa a credencial do autor em conectores (acesso herdado).' },
      ],
    },
    links: [
      {
        id: FX_LINK,
        device_id: FX_ID_DEVICE,
        hostname: 'estacao-ficticia-01',
        asset_id: 'mcp:claude_code:/home/exemplo/.claude.json:compras-ficticio',
        basis: 'analyst_confirmed',
        evidence: 'O client_id do servidor MCP é o App ID da identidade de execução (conferido no portal fictício).',
        created_at: '2026-12-19T15:00:00Z',
        created_by: { id: '22222222-2222-4222-8222-222222222222', name: 'Bruno Responder (fictício)' },
      },
    ],
    run_as: [
      {
        principal_id: FX_RUNAS,
        external_id: RUNAS_STEP.id,
        name: RUNAS_STEP.name,
        app_id: RUNAS_STEP.app_id,
        basis: 'analyst_confirmed',
        evidence: 'App ID mostrado na página do agente no portal (fictício).',
        created_at: '2026-12-19T14:00:00Z',
      },
    ],
    connectors: [withHealth(fxCopilotConnector()), withHealth(fxEntraConnector())],
    permissions: { approve: false, link: false },
    ...overrides,
  };
}

/** An identity approved for less than it can reach: excessive permission, authority known. */
export function fxExcessiveDetail(overrides: Partial<IdentityDetail> = {}): IdentityDetail {
  const principal: PrincipalStep = { kind: 'principal', name: 'integracao-email-ficticia', id: 'e0000000-0000-4000-8000-000000000003', app_id: '00000000-0000-4000-8000-0000000000c3' };
  const grant: PathStep = { kind: 'grant', grant: 'app_role', consent_type: null, on_behalf_of: null, id: 'g-app-9' };
  const path = (p: string) => [principal, grant, graph(p)];
  return {
    kind: 'principal',
    id: FX_EXCESSIVE,
    name: 'integracao-email-ficticia',
    external_id: principal.id,
    subtitle: 'Identidade de serviço',
    connector: withHealth(fxEntraConnector()),
    facts: { principal_type: 'Application', app_id: principal.app_id, enabled: true, created_at: '2025-05-10T12:00:00Z', first_seen_at: '2026-12-01T10:00:00Z', last_seen_at: NOW },
    owners: [
      { external_id: 'g0000000-0000-4000-8000-000000000002', kind: 'group', name: 'Equipe Integrações (fictícia)', active: true },
      { external_id: 'u0000000-0000-4000-8000-000000000003', kind: 'user', name: 'Bruno Exemplo (fictício)', active: null },
    ],
    owners_source: { status: 'complete', observed_at: '2026-12-20T08:30:00Z' },
    approval: { status: 'approved', allowed: ['Mail.Read'], note: 'Leitura da caixa de integrações (fictícia).', decided_at: '2026-12-10T12:00:00Z', decided_by: { id: '33333333-3333-4333-8333-333333333333', name: 'Alice Admin (fictícia)' } },
    relations: {
      configured: [],
      configured_evidence: null,
      granted: ['Mail.Read', 'Mail.Send'].map((p) => ({
        principal: principal.id,
        principal_name: principal.name,
        kind: 'app_role' as const,
        resource_id: GRAPH,
        resource_name: 'Microsoft Graph',
        permission: p,
        consent_type: null,
        on_behalf_of: null,
        expires_at: null,
        evidence: fresh,
        path: path(p),
      })),
      inherited: [],
      reachable: [
        {
          key: `${principal.id}|app|${GRAPH}`,
          principal: principal.id,
          principal_name: principal.name,
          token: 'app',
          resource_id: GRAPH,
          resource_name: 'Microsoft Graph',
          on_behalf_of: null,
          status: 'reachable',
          combination: ['Mail.Read', 'Mail.Send'],
          paths: ['Mail.Read', 'Mail.Send'].map((p) => ({
            permission: p,
            status: 'reachable' as const,
            conditions: [{ key: 'grants_current', text: 'Concessões lidas numa leitura completa dentro do atraso máximo', status: 'satisfied' as const, source: 'entra_id:grants' }],
            path: path(p),
          })),
        },
      ],
      exercised: [{ kind: 'Entrada como aplicativo', at: '2026-12-20T07:45:00Z', evidence: { source: 'entra_id:sign_in', observed_at: '2026-12-20T08:30:00Z', source_status: 'complete', confidence: 'confirmed' } }],
      authority: 'known',
      pending: [],
    },
    states: [
      {
        code: 'excessive',
        detail: null,
        reasons: ['Alcançável além da política aprovada: Mail.Send. Encaminhar para revisão.'],
        excess: [{ context: `${principal.id}|app|${GRAPH}`, permission: 'Mail.Send', path: path('Mail.Send') }],
      },
    ],
    risk: {
      score: 5,
      confidence: 'high',
      factors: [
        { key: 'privileged_reachable', points: 2, text: 'Permissão ampla alcançável: Mail.Send' },
        { key: 'read_and_send', points: 1, text: 'Lê e envia no mesmo contexto: Mail.Read + Mail.Send' },
        { key: 'excessive', points: 1, text: 'Alcançável além da política aprovada: Mail.Send. Encaminhar para revisão.' },
      ],
    },
    links: [],
    run_as: [],
    connectors: [withHealth(fxEntraConnector())],
    permissions: { approve: false, link: false },
    ...overrides,
  };
}

/** The detail of the subject `kind/id` (the two rich fixtures; the others are minimal). */
export function fxDetailOf(kind: SubjectKind | string, id: string): IdentityDetail | null {
  if (kind === 'agent' && id === FX_AGENT) return fxAgentDetail();
  if (kind === 'principal' && id === FX_EXCESSIVE) return fxExcessiveDetail();
  return null;
}
