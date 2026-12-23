import type { ResponseLayer, ResponseMetrics, ResponseOrder, ResponseOrderSummary } from '../../api/aiResponse';

/*
 * Dados FICTÍCIOS da resposta coordenada (fase 3C) para os testes de componente e o e2e com API simulada. Nenhum
 * host, identidade ou pessoa real.
 */

export const FX_ORDER = 'f3c00000-0000-4000-8000-000000000001';
export const FX_RELEASE = 'f3c00000-0000-4000-8000-000000000002';
export const FX_HOST = 'd0000000-0000-4000-8000-00000000a001';
export const FX_PRINCIPAL = 'a1d00000-0000-4000-8000-000000000003';
export const FX_DIGEST = 'c0ffee'.repeat(10) + 'beef';
const ANA = { id: '11111111-1111-4111-8111-111111111111', name: 'Ana (fictícia)' };
const BRUNO = { id: '22222222-2222-4222-8222-222222222222', name: 'Bruno (fictício)' };

function layer(over: Partial<ResponseLayer> & Pick<ResponseLayer, 'layer'>): ResponseLayer {
  const base: ResponseLayer = {
    id: `l-${over.layer}`,
    layer: over.layer,
    label: over.layer,
    required: true,
    state: 'not_started',
    unsupported: null,
    target: {},
    allowed_actions: [],
    preview: {},
    attempts: 0,
    started_at: null,
    confirmed_at: null,
    latency_ms: null,
    error: null,
    detail: {},
    receipt: null,
    links: {},
    device: null,
    delivery: null,
  };
  return { ...base, ...over };
}

const DEVICE = { id: FX_HOST, hostname: 'dev-ficticio-01', online: true };

export function fxLayers(stage: 'awaiting' | 'partial' | 'confirmed'): ResponseLayer[] {
  const executed = stage !== 'awaiting';
  return [
    layer({
      layer: 'gateway',
      state: stage === 'awaiting' ? 'not_started' : 'confirmed',
      target: { device_id: FX_HOST, scope: 'ai_instance', target: '1a2b3c4d:4242:90012' },
      allowed_actions: ['lock'],
      preview: { scope: 'ai_instance', active_locks: 0, pending_approvals: 1, unmediated: [{ name: 'busca-local', client: 'claude_code' }], lake_available: true },
      device: DEVICE,
      attempts: executed ? 1 : 0,
      latency_ms: executed ? 1840 : null,
      links: executed ? { lock_id: 'lock-1' } : {},
      receipt: executed
        ? {
            applied: true,
            probe: { decision: 'deny', reason: 'locked', forwarded: false },
            active_locks: 1,
            invalidated_approvals: 1,
            refused_pending: 0,
            in_flight_unknown: [],
            at: 1766400000,
            lock_id: 'lck-ficticio-01',
            reused: false,
          }
        : null,
    }),
    layer({
      layer: 'endpoint',
      state: stage === 'awaiting' ? 'not_started' : 'confirmed',
      target: { device_id: FX_HOST, instance: '1a2b3c4d:4242:90012' },
      allowed_actions: ['kill_ai_instance'],
      preview: { ready: true, processes: [{ pid: 4242, comm: 'agente-ficticio', root: true }, { pid: 4250, comm: 'curl' }], protected: 0, digest: FX_DIGEST },
      device: DEVICE,
      attempts: executed ? 1 : 0,
      latency_ms: executed ? 2310 : null,
      links: { containment_id: 'c0000000-0000-4000-8000-000000000001' },
      receipt: executed ? { confirmed: 2, survivors: 0, processes: [] } : null,
    }),
    layer({
      layer: 'identity',
      state: stage === 'confirmed' ? 'confirmed' : stage === 'partial' ? 'pending' : 'not_started',
      target: { action: 'disable_identity', principal_external_id: '5e0a0000-0000-4000-8000-00000000a003' },
      allowed_actions: ['disable_identity'],
      preview: {
        principal: { id: FX_PRINCIPAL, display_name: 'Copiloto de Atendimento (fictício)', account_enabled: true, dedicated: true },
        connector: { name: 'Entra ID (simulado)', mode: 'simulated' },
        residual_validity: 'PT90M',
        still_possible: ['Tokens de acesso já emitidos continuam válidos até expirar (até 90 min).'],
        shared_impact: [{ id: 'a9000000-0000-4000-8000-000000000001', name: 'Atendimento ao Cliente (fictício)' }],
      },
      attempts: executed ? 1 : 0,
      latency_ms: stage === 'confirmed' ? 420 : null,
      receipt: executed
        ? {
            state: stage === 'confirmed' ? 'confirmed' : 'accepted',
            provider_request_id: 'sim-0001-01',
            confirmed_by: stage === 'confirmed' ? 'releitura: accountEnabled=false' : null,
            residual_validity: 'PT90M',
            still_possible: ['Tokens de acesso já emitidos continuam válidos até expirar (até 90 min).'],
            accepted_at: '2026-12-20T10:05:01Z',
            checked_at: '2026-12-20T10:05:01Z',
          }
        : null,
    }),
  ];
}

export function fxOrder(over: Partial<ResponseOrder> = {}): ResponseOrder {
  return {
    id: FX_ORDER,
    order_id: 'rco-0123456789abcdef',
    kind: 'contain',
    releases: null,
    release_orders: [],
    sequence: 7,
    revision: 1,
    state: 'awaiting_approval',
    reason: 'IR-2026-077 agente exfiltrando dados (fictício)',
    source: {
      device_id: FX_HOST,
      hostname: 'dev-ficticio-01',
      instance: '1a2b3c4d:4242:90012',
      detection_id: 'bhv-a1b2c3d4e5f60718',
      rule_id: 'OEDR-BHV-0422',
      rule_title: 'Agente de IA transfere dados para fora',
      alert_id: null,
    },
    created_at: '2026-12-20T10:00:00Z',
    expires_at: '2026-12-20T11:00:00Z',
    requested_by: ANA,
    approval: { by: null, at: null, expires_at: null, valid: false, digest: null, signature_valid: null, needs_admin: false },
    digest: FX_DIGEST,
    executed: null,
    cancelled: null,
    layers: fxLayers('awaiting'),
    required_layers: ['gateway', 'endpoint', 'identity'],
    untouched: [
      { layer: 'gateway', text: 'Servidor MCP sem mediação (claude_code: busca-local): a trava não o alcança.' },
      { layer: 'gateway', text: 'Outras instâncias e o terminal humano no mesmo host seguem livres.' },
      { layer: 'endpoint', text: 'Sessões não envolvidas e serviços compartilhados não são encerrados.' },
    ],
    shared_impact: [{ id: 'a9000000-0000-4000-8000-000000000001', name: 'Atendimento ao Cliente (fictício)' }],
    evidence: { captured_at: '2026-12-20T10:00:00Z' },
    latency: { order_to_effect_ms: null, target_ms: 5000 },
    permissions: { approve: true, approve_blocker: null, execute: false, cancel: true, reconcile: false, retry: {}, release: false },
    validity: { order_minutes: 60, approval_minutes: 15 },
    automation: { enabled: false },
    ...over,
  };
}

const APPROVED = {
  by: BRUNO,
  at: '2026-12-20T10:04:00Z',
  expires_at: '2026-12-20T10:19:00Z',
  valid: true,
  digest: FX_DIGEST,
  signature_valid: true,
  needs_admin: false,
};

export function fxPartial(): ResponseOrder {
  return fxOrder({
    state: 'partial',
    approval: APPROVED,
    executed: { by: ANA, at: '2026-12-20T10:05:00Z' },
    layers: fxLayers('partial'),
    permissions: { approve: false, approve_blocker: null, execute: false, cancel: false, reconcile: true, retry: {}, release: true },
  });
}

export function fxConfirmed(): ResponseOrder {
  return fxOrder({
    state: 'confirmed',
    approval: APPROVED,
    executed: { by: ANA, at: '2026-12-20T10:05:00Z' },
    layers: fxLayers('confirmed'),
    latency: { order_to_effect_ms: 2310, target_ms: 5000 },
    permissions: { approve: false, approve_blocker: null, execute: false, cancel: false, reconcile: false, retry: {}, release: true },
  });
}

export function fxSummary(over: Partial<ResponseOrderSummary> = {}): ResponseOrderSummary {
  return {
    id: FX_ORDER,
    order_id: 'rco-0123456789abcdef',
    kind: 'contain',
    sequence: 7,
    state: 'partial',
    reason: 'IR-2026-077 agente exfiltrando dados (fictício)',
    hostname: 'dev-ficticio-01',
    instance: '1a2b3c4d:4242:90012',
    identity: 'Copiloto de Atendimento (fictício)',
    layers: [
      { layer: 'gateway', state: 'confirmed' },
      { layer: 'endpoint', state: 'confirmed' },
      { layer: 'identity', state: 'pending' },
    ],
    requested_by: ANA,
    approved_by: BRUNO,
    created_at: '2026-12-20T10:00:00Z',
    executed_at: '2026-12-20T10:05:00Z',
    ...over,
  };
}

export const FX_METRICS: ResponseMetrics = {
  days: 30,
  target_ms: 5000,
  orders: 3,
  order_to_effect: { n: 2, p50_ms: 2100, p95_ms: 2310, p99_ms: 2310, within_target: true },
  layers: {
    gateway: { label: 'Gateway MCP', n: 3, p50_ms: 1700, p95_ms: 1840, p99_ms: 1840, executed: 3, failure_rate: 0, pending: 0, expired: 0, unsupported: 0 },
    endpoint: { label: 'Endpoint', n: 2, p50_ms: 2000, p95_ms: 2310, p99_ms: 2310, executed: 3, failure_rate: 0, pending: 1, expired: 0, unsupported: 0 },
    identity: { label: 'Identidade e SaaS', n: 2, p50_ms: 400, p95_ms: 420, p99_ms: 420, executed: 3, failure_rate: 0, pending: 1, expired: 0, unsupported: 0 },
  },
  note: 'Medido do clique em executar ao recibo que prova o efeito.',
};

export const FX_AUTOMATION = {
  enabled: false,
  text: 'A resposta automática está desligada: toda ordem central nasce de um operador e passa por quatro olhos.',
  requirements: ['regra e versão promovidas, com evidência forte', 'limite de ações, proteção de processos críticos e disjuntor'],
};

export const FX_TARGETS = {
  items: [
    {
      principal_id: FX_PRINCIPAL,
      display_name: 'Copiloto de Atendimento (fictício)',
      external_id: '5e0a0000-0000-4000-8000-00000000a003',
      account_enabled: true,
      why: 'identidade de execução de Atendimento ao Cliente (fictício)',
      grants: [
        { id: 'g0000000-0000-4000-8000-000000000001', kind: 'delegated' as const, permission: 'Files.Read', resource: 'Microsoft Graph' },
        { id: 'g0000000-0000-4000-8000-000000000002', kind: 'app_role' as const, permission: 'Mail.Send', resource: 'Microsoft Graph' },
      ],
    },
  ],
};
