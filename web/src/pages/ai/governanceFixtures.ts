import type {
  ApprovalView,
  CoveragePage,
  GovHost,
  LockView,
  PendingCall,
  PolicyPage,
  Simulation,
  ToolCall,
} from '../../api/aiGovernance';
import { FX_DEVICE, FX_HOST, FX_INSTANCE } from './aiFixtures';
import { FX_KEY_CODE } from './conversationFixtures';

/**
 * DADOS FICTÍCIOS da governança ativa de IA (fase 3A) para vitest e Playwright: hosts, operadores, servidores e
 * ferramentas inventados. Nenhum dado de cliente; nunca argumentos (só os nomes das chaves).
 */

export const FX_OLD_DEVICE = 'd0000000-0000-4000-8000-00000000a002';
export const FX_PENDING = 'pnd-0123456789abcdef01234567';
export const FX_BINDING_HASH = 'bc'.repeat(32);
export const FX_PARAMS_HASH = 'ef'.repeat(32);
export const FX_LOCK = 'f0000000-0000-4000-8000-0000000000d1';
const ME = '11111111-1111-4111-8111-111111111111';
const OTHER = '22222222-2222-4222-8222-222222222222';
const NOW = '2026-12-20T10:00:00Z';

/** Minutos a partir de agora, em ISO. */
export const fromNow = (min: number) => new Date(Date.now() + min * 60_000).toISOString();

export const FX_SUMMARY = {
  tool: 'delete_branch',
  server: 'repositorio-ficticio',
  server_version: '1.4.2',
  client: 'claude_code',
  channel: 'mcp_gateway',
  action: 'destructive',
  arg_keys: ['branch', 'repo'],
  arg_bytes: 41,
  rule_id: 'g-destrutiva',
  policy_rev: '2026-12-20.1',
  params_hash: FX_PARAMS_HASH,
  instance: FX_INSTANCE,
  session: 'ab'.repeat(16),
  unknown_fields: [],
  at: NOW,
};

export function fxPending(overrides: Partial<PendingCall> = {}): PendingCall {
  return {
    device_id: FX_DEVICE,
    hostname: FX_HOST,
    pending_id: FX_PENDING,
    call_id: 'cal-ficticia-01',
    summary: FX_SUMMARY,
    binding: { org: 'org-ficticia', device: FX_DEVICE, tool: 'delete_branch', paramsHash: FX_PARAMS_HASH },
    binding_hash: FX_BINDING_HASH,
    broker_binding_hash: FX_BINDING_HASH,
    binding_matches: true,
    params_hash: FX_PARAMS_HASH,
    requirements: { ttl_s: 600, four_eyes: true, rule_known: true, note: null },
    // relativo a agora: a tela conta o prazo
    pending_at: fromNow(-3.5),
    expires_at: fromNow(6.5),
    last_state: 'pending',
    last_reason: 'rule',
    awaiting_second: null,
    conversation: { session_key: FX_KEY_CODE, event_id: '0a'.repeat(32), has_content: true },
    ...overrides,
  };
}

export function fxApproval(overrides: Partial<ApprovalView> = {}): ApprovalView {
  return {
    id: 'a0000000-0000-4000-8000-0000000000e1',
    approval_id: 'apv-0123456789abcdef01234567',
    pending_id: FX_PENDING,
    device_id: FX_DEVICE,
    hostname: FX_HOST,
    verdict: 'approve',
    state: 'consumed',
    four_eyes: true,
    ttl_s: 600,
    binding: {},
    binding_hash: FX_BINDING_HASH,
    summary: FX_SUMMARY,
    note: null,
    first: { by: { id: ME, name: 'Ana (fictícia)' }, at: NOW },
    second: { by: { id: OTHER, name: 'Bruno (fictício)' }, at: NOW },
    expires_at: '2026-12-20T10:10:00Z',
    pending_expires_at: '2026-12-20T10:10:00Z',
    action: null,
    consumed_call: null,
    can_confirm: false,
    is_first: true,
    ...overrides,
  };
}

export function call(overrides: Partial<ToolCall>): ToolCall {
  return {
    device_id: FX_DEVICE,
    hostname: FX_HOST,
    consumer: 'pack',
    seq: 1,
    call_id: 'cal-1',
    at: NOW,
    channel: 'mcp_gateway',
    client: 'claude_code',
    client_version: '',
    session: 'ab'.repeat(16),
    instance: FX_INSTANCE,
    uid: '1000',
    server: 'repositorio-ficticio',
    server_version: '1.4.2',
    tool: 'list_issues',
    tool_identity: 'cd'.repeat(32),
    action: 'read',
    params_hash: FX_PARAMS_HASH,
    resource_hash: '',
    decision: 'allow',
    effective: 'allow',
    reason: 'rule',
    rule_id: 'g-leitura',
    policy_rev: '2026-12-20.1',
    pending_id: '',
    approval_id: '',
    binding_hash: '',
    forward_state: 'completed',
    result: 'ok',
    contingency: false,
    unknown_fields: [],
    arg_keys: ['repo'],
    arg_bytes: 18,
    latency_ms: 4,
    states: ['forwarded', 'completed'],
    ...overrides,
  };
}

export const FX_CALLS: ToolCall[] = [
  call({}),
  call({ call_id: 'cal-2', tool: 'push_files', action: 'write', forward_state: 'unknown', result: 'unknown', states: ['forwarded', 'unknown'] }),
  call({ call_id: 'cal-3', tool: 'delete_repo', action: 'destructive', decision: 'deny', effective: 'deny', reason: 'unknown_default', rule_id: '', forward_state: 'refused', states: ['refused'] }),
  call({ call_id: 'cal-4', channel: 'hook', server: 'builtin', tool: 'Bash', action: 'execute', decision: 'deny', effective: 'would_deny', forward_state: 'audited', unknown_fields: ['resource'], states: ['audited'] }),
  call({ call_id: 'cal-5', tool: 'publish', decision: 'deny', effective: 'invalidated', reason: 'tool_identity_changed', forward_state: 'invalidated', arg_keys: [], arg_bytes: 0, states: ['invalidated'] }),
];

export function fxCalls(items: ToolCall[] = FX_CALLS) {
  return {
    available: true,
    items,
    total: items.length,
    counts: {
      effective: {},
      forward_state: { unknown: items.filter((c) => c.forward_state === 'unknown').length },
      reason: {},
    },
    days: 7,
    limit: 50,
    offset: 0,
  };
}

export const FX_COVERAGE: CoveragePage = {
  available: true,
  total: 4,
  totals: { mediated: 1, unmediated: 1, observed: 1, hook_managed: 1, hook_absent: 1 },
  hosts: [{ device_id: FX_DEVICE, hostname: FX_HOST, mediated: 1, unmediated: 1, observed: 1, hook_managed: 1, hook_absent: 1 }],
  items: [
    { device_id: FX_DEVICE, hostname: FX_HOST, kind: 'mcp_server', client: 'claude_code', name: 'repositorio-ficticio', transport: 'stdio', scope: 'user', config_path: '/home/exemplo/.claude.json', uid: '1000', user: 'exemplo', route: 'mediated', server_id: 'repositorio-ficticio', observed: true, seen_at: NOW },
    { device_id: FX_DEVICE, hostname: FX_HOST, kind: 'mcp_server', client: 'codex', name: 'repositorio-ficticio', transport: 'stdio', scope: 'user', config_path: '/home/exemplo/.codex/config.toml', uid: '1000', user: 'exemplo', route: 'unmediated', server_id: null, observed: false, seen_at: NOW },
    { device_id: FX_DEVICE, hostname: FX_HOST, kind: 'client_hook', client: 'claude_code', name: null, transport: null, scope: 'system', config_path: null, uid: null, user: null, route: 'hook_managed', server_id: null, observed: false, seen_at: NOW },
    { device_id: FX_DEVICE, hostname: FX_HOST, kind: 'client_hook', client: 'codex', name: null, transport: null, scope: 'system', config_path: null, uid: null, user: null, route: 'hook_absent', server_id: null, observed: false, seen_at: NOW },
  ],
};

const ANN = { app_control_versions: [1, 2], ai_governance: 1, channels: ['hook_claude_code', 'mcp_stdio'], gateway_lock: 1 };
const OLD_ANN = { app_control_versions: [1], ai_governance: 0, channels: [], gateway_lock: 0 };
const NO = { supported: false, code: 'agent_too_old', text: 'O agente deste host não anuncia a trava.' };
const YES = { supported: true, code: null, text: null };

export const FX_HOSTS: GovHost[] = [
  { device_id: FX_DEVICE, hostname: FX_HOST, os: 'linux', announcement: ANN, approval: YES, lock: YES },
  { device_id: FX_OLD_DEVICE, hostname: 'estacao-antiga-02', os: 'linux', announcement: OLD_ANN, approval: NO, lock: NO },
];

export function fxLock(overrides: Partial<LockView> = {}): LockView {
  return {
    id: FX_LOCK,
    lock_id: 'lck-0123456789abcdef01234567',
    device_id: FX_DEVICE,
    hostname: FX_HOST,
    scope: 'ai_instance',
    target: FX_INSTANCE,
    order_id: 'ord-ficticia-42',
    reason: 'exfiltração suspeita (fictícia)',
    state: 'active',
    requested_by: { id: ME, name: 'Ana (fictícia)' },
    created_at: NOW,
    lock_action: {
      id: 'b0000000-0000-4000-8000-0000000000f1',
      state: 'succeeded',
      created_at: NOW,
      delivered_at: NOW,
      completed_at: NOW,
      error: null,
      receipt: {
        lock_id: 'lck-0123456789abcdef01234567',
        op: 'lock',
        applied: true,
        active_locks: 1,
        invalidated_approvals: 2,
        refused_pending: 1,
        in_flight_unknown: ['cal-91c2'],
        in_flight_unknown_total: 1,
        probe: { decision: 'deny', reason: 'locked', forwarded: false },
      },
    },
    unlock: null,
    can_request_unlock: true,
    can_approve_unlock: false,
    ...overrides,
  };
}

const DOC = {
  v: 2,
  rev: '2026-12-20.1',
  mode: 'enforce',
  defaults: { ai_agent: 'monitor' },
  rules: [],
  governance: {
    mode: 'enforce',
    unknown: { hook: 'audit', mcp_gateway: 'deny' },
    contingency: { hook: { low: 'allow', high: 'deny' }, mcp_gateway: { low: 'deny', high: 'deny' } },
    hold_s: 110,
    approval: { ttl_s: 900, four_eyes: false },
    servers: [{ id: 'repositorio-ficticio', versions: ['1.4.2'] }],
    tools: [],
    rules: [{ id: 'g-destrutiva', decision: 'ask', match: { server: 'repositorio-ficticio', action: 'destructive' }, approval: { ttl_s: 600, four_eyes: true } }],
  },
};

export const FX_POLICY: PolicyPage = {
  current: {
    id: 'c0000000-0000-4000-8000-000000000001',
    rev: '2026-12-20.1',
    version: 2,
    valid: true,
    document: DOC,
    comment: 'primeira revisão (fictícia)',
    created_at: NOW,
    created_by: { id: OTHER, name: 'Bruno (fictício)' },
    governance: {
      mode: 'enforce',
      unknown: { hook: 'audit', mcp_gateway: 'deny' },
      contingency: { hook: { low: 'allow', high: 'deny' }, mcp_gateway: { low: 'deny', high: 'deny' } },
      hold_s: 110,
      approval: { ttl_s: 900, four_eyes: false },
      servers: 1,
      tools: 0,
      rules: [
        { id: 'g-destrutiva', decision: 'ask', label: null, exception: false, specificity: 6, expires_at: null, expired: false, approval: { ttl_s: 600, four_eyes: true }, match: { server: 'repositorio-ficticio', action: 'destructive' } },
      ],
    },
  },
  versions: [{ id: 'c0000000-0000-4000-8000-000000000001', rev: '2026-12-20.1', comment: null, created_at: NOW, created_by: null }],
  delivery: [
    {
      device_id: FX_DEVICE,
      hostname: FX_HOST,
      os: 'linux',
      announcement: ANN,
      chunk_announced: true,
      delivers: 2,
      governance: 'applies',
      state: 'applied',
      sent: { version: 2, rev: '2026-12-20.1', sha256: 'a1'.repeat(32) },
      manifest: { status: 'signed', rev: 7, signed_at: NOW, error: null },
      applied_rev: '7',
    },
    {
      device_id: FX_OLD_DEVICE,
      hostname: 'estacao-antiga-02',
      os: 'linux',
      announcement: OLD_ANN,
      chunk_announced: true,
      delivers: 1,
      governance: 'not_applicable',
      state: 'waiting_agent',
      sent: { version: 1, rev: '2026-12-20.1', sha256: 'b2'.repeat(32) },
      manifest: { status: 'signed', rev: 4, signed_at: NOW, error: null },
      applied_rev: '3',
    },
  ],
};

export const FX_SIMULATION: Simulation = {
  decision: 'ask',
  effective: 'ask',
  reason: 'rule',
  rule_id: 'g-destrutiva',
  rule: FX_POLICY.current!.governance!.rules[0],
  lock_id: null,
  unknown_fields: [],
  approval: { ttl_s: 600, four_eyes: true },
  policy_rev: '2026-12-20.1',
  forwards: false,
  normalized: { action: 'destructive', params_hash: FX_PARAMS_HASH, resource_hash: null, arg_keys: ['branch', 'repo'], arg_bytes: 41 },
  at: 1766224800,
  policy: { rev: '2026-12-20.1', version: 2 },
};
