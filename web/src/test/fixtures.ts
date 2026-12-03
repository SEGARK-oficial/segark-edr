import type { HashEntry, VerdictResponse } from '../api/reputation';
import type { Alert, Device } from '../api/types';

export function deviceFixture(overrides: Partial<Device> = {}): Device {
  return {
    id: 'd1',
    hostname: 'web-01',
    state: 'active',
    online: true,
    group: 'web',
    tags: { env: 'prod' },
    agent_version: '1.4.0',
    arch: 'x86_64',
    os_name: 'Ubuntu 24.04',
    kernel_version: '6.8.0',
    isolation_state: 'not_isolated',
    isolation_changed_at: null,
    enrolled_at: '2026-10-01T10:00:00Z',
    last_seen_at: '2026-10-21T20:30:00Z',
    last_status_at: '2026-10-21T20:30:00Z',
    possible_clone_of: null,
    superseded_by: null,
    status: { agentVersion: '1.4.0' },
    cloud_provider: null,
    instance_id: null,
    ...overrides,
  };
}

export function alertFixture(n: number, overrides: Partial<Alert> = {}): Alert {
  return {
    id: `a${n}`,
    device_id: 'd1',
    hostname: 'web-01',
    source: 'detection',
    external_id: `ext-${n}`,
    group_key: null,
    severity: n % 2 ? 'critical' : 'high',
    title: `Alerta ${n}`,
    policy_id: 'rule-1',
    mitre: ['T1059'],
    status: 'new',
    assignee_id: null,
    resolution: null,
    first_seen: '2026-10-21T19:00:00Z',
    last_seen: '2026-10-21T20:00:00Z',
    observed_at: '2026-10-21T19:00:00Z',
    summary: { pid: 4242, exe: '/usr/bin/curl', cmdline: 'curl http://x' },
    event_id: `ev-${n}`,
    ...overrides,
  };
}

export const SHA_A = 'a'.repeat(64);
export const SHA_B = 'b'.repeat(64);

export function hashEntryFixture(overrides: Partial<HashEntry> = {}): HashEntry {
  return {
    id: 'h1',
    sha256: SHA_A,
    list: 'block',
    score: 0,
    name: null,
    comment: 'INC-1234',
    state: 'active',
    effective: true,
    expired: false,
    expires_at: null,
    created_by: { id: '22222222-2222-4222-8222-222222222222', username: 'bruno' },
    created_at: '2026-10-21T18:00:00Z',
    updated_at: '2026-10-21T18:00:00Z',
    approved_by: null,
    approved_at: null,
    rejected_by: null,
    rejected_at: null,
    reject_reason: null,
    removed_by: null,
    removed_at: null,
    ...overrides,
  };
}

export function verdictFixture(overrides: Partial<VerdictResponse> = {}): VerdictResponse {
  return {
    sha256: SHA_B,
    enabled: true,
    verdict: {
      status: 'known',
      score: 5,
      name: 'Linux/Mirai-R',
      category: 'malware',
      suppression: 'none',
      ttl: 300,
      source: 'fleet',
      first_seen: 1792300000,
      last_seen: 1792384000,
      prevalence: 3,
    },
    band: 'malware',
    entry: null,
    entries: [],
    policy_allow: [],
    alerts: [
      {
        id: 'a9',
        title: 'Malware: Linux/Mirai-R',
        severity: 'high',
        status: 'new',
        source: 'detection',
        device_id: 'd1',
        hostname: 'web-01',
        last_seen: '2026-10-21T20:00:00Z',
        threat_source: 'rules',
        threat_name: 'Linux/Mirai-R',
      },
    ],
    alert_total: 1,
    ...overrides,
  };
}
