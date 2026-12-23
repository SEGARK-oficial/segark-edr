import type { AiAsset, AiAssets, AiAssetChange, AiInstance, AiSourceHealth, ContainmentOrder } from '../../api/ai';

/**
 * DADOS FICTÍCIOS para os testes (vitest e Playwright) da governança de IA: hosts, usuários, caminhos e nomes
 * inventados. Nenhum dado de cliente.
 */

export const FX_DEVICE = 'd0000000-0000-4000-8000-00000000a001';
export const FX_HOST = 'estacao-ficticia-01';
export const FX_INSTANCE = '1a2b3c4d:4242:90012';
export const FX_ORDER = 'f0000000-0000-4000-8000-0000000000c1';
export const FX_DIGEST = 'ab'.repeat(32);
const ME = '11111111-1111-4111-8111-111111111111';
const OTHER = '22222222-2222-4222-8222-222222222222';

export function fxAsset(overrides: Partial<AiAsset> = {}): AiAsset {
  return {
    device_id: FX_DEVICE,
    hostname: FX_HOST,
    asset_id: 'mcp:claude_code:/home/exemplo/.claude.json:repositorio-ficticio',
    change: 'changed',
    asset_type: 'mcp_server',
    client: 'claude_code',
    name: 'repositorio-ficticio',
    path: '/home/exemplo/.claude.json',
    scope: 'global',
    uid: 1001,
    user: 'exemplo',
    risk: 'high',
    fingerprint: 'e'.repeat(16),
    previous_fingerprint: 'f'.repeat(16),
    first_seen: '2026-12-19T12:00:00Z',
    last_seen: '2026-12-20T09:00:00Z',
    source: 'mcp:user:1001',
    source_status: 'complete',
    scan_id: 's-ficticio',
    last_change_at: '2026-12-20T09:00:00Z',
    first_reported: '2026-12-19T12:00:00Z',
    changes: 2,
    source_incomplete: null,
    ...overrides,
  };
}

export function fxAssets(items: AiAsset[] = [
  fxAsset(),
  fxAsset({
    asset_id: 'model:/home/outro/.ollama/models/blobs/sha256-ficticio',
    asset_type: 'model',
    client: 'ollama',
    name: 'modelo-ficticio:8b',
    path: '/home/outro/.ollama/models/blobs/sha256-ficticio',
    user: 'outro',
    uid: 1002,
    risk: 'none',
    change: 'added',
    source: 'model:user:1002',
    source_incomplete: { status: 'unreadable', since: '2026-12-20T08:00:00Z' },
  }),
]): AiAssets {
  return {
    available: true,
    window_days: 90,
    truncated: false,
    total: items.length,
    counts: {
      all: items.length,
      by_type: {
        mcp_server: items.filter((i) => i.asset_type === 'mcp_server').length,
        instruction: items.filter((i) => i.asset_type === 'instruction').length,
        model: items.filter((i) => i.asset_type === 'model').length,
      },
      high_risk: items.filter((i) => i.risk === 'high').length,
      source_incomplete: items.filter((i) => i.source_incomplete).length,
      hosts: 1,
    },
    items,
    incomplete_sources: 1,
  };
}

export const FX_CHANGES: AiAssetChange[] = [
  { ...fxAsset(), observed_at: '2026-12-20T09:00:00Z', event_id: 'ev-1' },
  { ...fxAsset({ change: 'added', fingerprint: 'f'.repeat(16), previous_fingerprint: '' }), observed_at: '2026-12-19T12:00:00Z', event_id: 'ev-2' },
  {
    ...fxAsset({ change: 'removed', asset_type: 'instruction', client: 'agents_md', name: 'AGENTS.md', path: '/srv/projeto-ficticio/AGENTS.md', risk: 'medium' }),
    observed_at: '2026-12-18T10:00:00Z',
    event_id: 'ev-3',
  },
];

export const FX_HEALTH: AiSourceHealth[] = [
  {
    device_id: FX_DEVICE,
    hostname: FX_HOST,
    source: 'model:user:1002',
    status: 'unreadable',
    parent: 'users',
    since: '2026-12-20T08:00:00Z',
    last_reported: '2026-12-20T08:00:00Z',
  },
  { device_id: FX_DEVICE, hostname: FX_HOST, source: 'projects', status: 'truncated', parent: '', since: '2026-12-20T07:00:00Z', last_reported: '2026-12-20T07:00:00Z' },
  { device_id: FX_DEVICE, hostname: FX_HOST, source: 'privileged', status: 'unreadable', parent: '', since: '2026-12-20T06:00:00Z', last_reported: '2026-12-20T06:00:00Z' },
];

export const FX_INSTANCES: AiInstance[] = [
  {
    device_id: FX_DEVICE,
    hostname: FX_HOST,
    instance: FX_INSTANCE,
    pid: 4242,
    detections: 3,
    rules: ['OEDR-BHV-0422'],
    last_detection_id: 'bhv-a1b2c3d4e5f60718',
    last_rule_id: 'OEDR-BHV-0422',
    last_rule_title: 'Agente de IA transfere dados para fora (fictício)',
    severity: 'high',
    path: '/usr/bin/curl',
    first_seen: '2026-12-20T08:00:00Z',
    last_seen: '2026-12-20T09:00:00Z',
    order: null,
  },
];

const PROCS = [
  { pid: 4242, ppid: 4100, comm: 'agente-ficticio', startTime: 90012, exe: '/home/exemplo/.local/bin/agente-ficticio', killed: false, root: true },
  { pid: 4250, ppid: 4242, comm: 'node', startTime: 90100, exe: '/usr/bin/node', killed: false, root: false },
  { pid: 4260, ppid: 4250, comm: 'curl', startTime: 90200, exe: '/usr/bin/curl', killed: false, root: false },
];

export function fxOrder(overrides: Partial<ContainmentOrder> = {}): ContainmentOrder {
  return {
    id: FX_ORDER,
    state: 'awaiting_approval',
    device: { id: FX_DEVICE, hostname: FX_HOST, os: 'linux', online: true },
    detection: { id: 'bhv-a1b2c3d4e5f60718', source: 'observation', alert_id: null, rule_id: 'OEDR-BHV-0422', rule_title: 'Agente de IA transfere dados para fora (fictício)' },
    instance: FX_INSTANCE,
    pid: 4242,
    start_time: 90012,
    reason: 'IR-ficticio-001: exfiltração pelo agente',
    requested_by: { id: OTHER, name: 'Bruno Responder (fictício)' },
    created_at: '2026-12-20T09:01:00Z',
    plan: {
      action: { id: 'a0000000-0000-4000-8000-0000000000b1', state: 'succeeded', created_at: '2026-12-20T09:01:00Z', delivered_at: '2026-12-20T09:01:02Z', completed_at: '2026-12-20T09:01:03Z', expires_at: '2026-12-20T09:16:00Z' },
      ready: true,
      app: { name: 'Agente fictício', category: 'ai_agent', appId: 'agente-ficticio' },
      processes: PROCS,
      processes_total: 3,
      protected: 0,
      digest: FX_DIGEST,
      expires_at: '2099-12-20T09:16:03Z',
    },
    approval: { by: null, at: null, expires_at: null, valid: false, expect_exe: null },
    execution: { action: null, attempts: 0 },
    receipt: null,
    cancelled: null,
    permissions: { approve: true, approve_blocker: null, execute: false, cancel: true },
    validity: { plan_minutes: 15, approval_minutes: 15 },
    history: [{ id: 'a0000000-0000-4000-8000-0000000000b1', state: 'succeeded', created_at: '2026-12-20T09:01:00Z', delivered_at: null, completed_at: null, expires_at: null, dry_run: true }],
    ...overrides,
  };
}

export function fxPartial(): ContainmentOrder {
  return fxOrder({
    state: 'partial',
    approval: { by: { id: ME, name: 'Ana Analista' }, at: '2026-12-20T09:03:00Z', expires_at: '2099-12-20T09:18:00Z', valid: true, expect_exe: '/home/exemplo/.local/bin/agente-ficticio' },
    execution: {
      action: { id: 'a0000000-0000-4000-8000-0000000000e1', state: 'failed', created_at: '2026-12-20T09:04:00Z', delivered_at: '2026-12-20T09:04:01Z', completed_at: '2026-12-20T09:04:02Z', expires_at: '2026-12-20T09:19:00Z', result_message: '3 sinalizados, 2 confirmados' },
      attempts: 1,
    },
    receipt: {
      processes: PROCS.map((p, i) => ({ ...p, killed: true, via: 'pidfd', confirmed: i !== 2, error: i === 2 ? 'ainda vivo após 1 s' : undefined })),
      processes_total: 3,
      confirmed: 2,
      survivors: 1,
      executed: true,
    },
    permissions: { approve: false, approve_blocker: null, execute: true, cancel: false },
  });
}

export const FX_ME = ME;
