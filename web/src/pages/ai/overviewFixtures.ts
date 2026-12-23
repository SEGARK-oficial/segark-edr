import type { AiOverview, HostCoverageItem, HostCoveragePage } from '../../api/aiOverview';
import { FX_DEVICE, FX_HOST } from './aiFixtures';

/** Dados fictícios da visão geral (contrato C4): nenhum host, pessoa ou agente real. */
const NOW = '2026-12-22T12:00:00Z';

export function fxOverview(overrides: Partial<AiOverview> = {}): AiOverview {
  return {
    available: true,
    generated_at: new Date().toISOString(),
    window_days: 7,
    unavailable: [],
    pending: { approvals: 3, containments_to_authorize: 1, responses_open: 2, exceptions: 0, profile_proposals: 1, reassessments: 4, oldest_at: '2026-12-22T09:12:00Z' },
    agents: {
      total: 6,
      new: 1,
      by_risk: { high: 1, medium: 2, low: 1, none: 2 },
      items: [
        { key: 'claude_code', name: 'Claude Code', hosts: 18, users: 14, sessions: 212, risk: 'high', reasons: [{ code: 'denied_calls', count: 7 }, { code: 'destructive_calls', count: 3 }, { code: 'injection_signals', count: 1 }], last_seen: NOW },
        { key: 'cursor', name: 'Cursor', hosts: 9, users: 9, sessions: 61, risk: 'medium', reasons: [{ code: 'sensitive_data', count: 5 }], last_seen: NOW },
        { key: 'copilot_cli', name: 'Copilot CLI', hosts: 4, users: 4, sessions: null, risk: 'medium', reasons: [{ code: 'high_risk_assets', count: 2 }], last_seen: '2026-12-21T18:00:00Z' },
        { key: 'gemini_cli', name: 'Gemini CLI', hosts: 2, users: 1, sessions: 3, risk: 'none', reasons: [], last_seen: '2026-12-20T11:00:00Z' },
      ],
    },
    coverage: { hosts_total: 42, hosts_with_ai: 25, hosts_reporting: 31, hosts_governed: 12, hosts_observed_only: 19, sources_incomplete: 3, browsers_uncovered: 8 },
    changes: { added: 14, changed: 6, removed: 2, high_risk: 2, series: [{ day: '2026-12-22', added: 4, changed: 1, removed: 0 }] },
    sessions: { total: 276, sensitive: 9, destructive: 3, denied: 7 },
    ...overrides,
  };
}

/** Uma organização onde nada de IA chegou ainda. */
export const FX_OVERVIEW_EMPTY = fxOverview({
  pending: { approvals: 0, containments_to_authorize: 0, responses_open: 0, exceptions: 0, profile_proposals: 0, reassessments: 0, oldest_at: null },
  agents: { total: 0, new: 0, by_risk: { high: 0, medium: 0, low: 0, none: 0 }, items: [] },
  coverage: { hosts_total: 5, hosts_with_ai: 0, hosts_reporting: 0, hosts_governed: 0, hosts_observed_only: 0, sources_incomplete: 0, browsers_uncovered: 0 },
  changes: { added: 0, changed: 0, removed: 0, high_risk: 0, series: [] },
  sessions: { total: 0, sensitive: 0, destructive: 0, denied: 0 },
});

/** As sessões não puderam ser lidas: os números delas vêm `null`, o resto está completo. */
export const FX_OVERVIEW_PARTIAL = fxOverview({
  unavailable: ['sessions'],
  pending: { approvals: 0, containments_to_authorize: 0, responses_open: 0, exceptions: 0, profile_proposals: 0, reassessments: null, oldest_at: null },
  sessions: { total: null, sensitive: null, destructive: null, denied: null },
});

const host = (o: Partial<HostCoverageItem>): HostCoverageItem => ({
  device_id: FX_DEVICE,
  hostname: FX_HOST,
  os: 'linux',
  state: 'governed',
  with_ai: true,
  sources_incomplete: 0,
  last_report_at: NOW,
  ...o,
});

export function fxHostCoverage(state?: string | null): HostCoveragePage {
  const items = [
    host({}),
    host({ device_id: 'd0000000-0000-4000-8000-00000000c002', hostname: 'estacao-ficticia-02', os: 'windows', state: 'observed_only', sources_incomplete: 2 }),
    host({ device_id: 'd0000000-0000-4000-8000-00000000c003', hostname: 'servidor-ficticio-03', state: 'not_reporting', with_ai: false, last_report_at: null }),
  ].filter((i) => !state || i.state === state);
  return { available: true, total: items.length, limit: 50, offset: 0, items };
}
