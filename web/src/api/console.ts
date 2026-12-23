// Console shell API: device health and facets, detection facets, bulk actions and the dashboard
// (docs/features/console.md). Kept apart from endpoints.ts/types.ts, which other features share.
import { api, seg, type Query } from './client';
import type { Action, ActionCreate, Alert, AlertStatus, Device, IsolationState, OffsetList, Severity } from './types';
import type { DeviceUpdate } from './updates';

// ------------------------------------------------------------------ health

export type HealthState = 'good' | 'warning' | 'bad' | 'unknown';
export type CheckState = 'ok' | 'warning' | 'bad' | 'unknown' | 'off';
export type CheckKey =
  | 'presence'
  | 'status'
  | 'sensor'
  | 'log_sources'
  | 'datafeed'
  | 'policy'
  | 'update'
  | 'responder'
  | 'clock'
  | 'windows_runtime'
  | 'isolation'
  | 'fim';

export interface HealthCheck {
  key: CheckKey | string;
  state: CheckState;
  codes: string[];
  metrics: Record<string, unknown>;
}

export interface HealthSummary {
  state: HealthState;
  /** Codes of the checks that degrade the device, worst first. */
  reasons: string[];
  /** Detail only. */
  checks?: HealthCheck[];
  evaluated_at?: string | null;
}

export interface OpenAlertsSummary {
  count: number;
  max_severity: Severity | null;
  /** Detail only. */
  by_severity?: Partial<Record<Severity, number>>;
  top?: { id: string; title: string; severity: Severity; last_seen: string | null } | null;
}

/** The account most recently seen logged in on a device (backend `openedr/device_users.py`). */
export interface DeviceLastUser {
  /** `name`, or `domain\\name` on Windows. */
  display: string;
  seen_at: string | null;
  kind: 'console' | 'ssh' | 'rdp' | 'remote' | 'unknown' | string;
}

/** An account seen logged in on a device. `session` never means "logged in now": `open` = no logoff seen. */
export interface DeviceUser {
  name: string;
  domain: string;
  display: string;
  /** uid (Linux) or SID (Windows) when the agent knows it; '' otherwise. */
  account_id: string;
  kind: DeviceLastUser['kind'];
  origin: string;
  terminal: string;
  session: 'open' | 'closed' | 'unknown';
  /** Windows: the WTS state when last seen ('' when no session is known). */
  session_state: string;
  source: 'utmp' | 'auth_log' | 'wts' | string;
  first_seen_at: string | null;
  last_seen_at: string | null;
  /** Null: the session was already there when the agent looked (no logon event seen). */
  last_logon_at: string | null;
  last_logoff_at: string | null;
}

export interface DeviceUsers {
  last_user: DeviceLastUser | null;
  os: string;
  items: DeviceUser[];
  total: number;
  kept: number;
  retention_days: number;
}

export interface ConsoleDevice extends Device {
  health?: HealthSummary;
  /** Null: no logon seen from this device yet. Absent from platforms before the feature. */
  last_user?: DeviceLastUser | null;
  open_alerts?: OpenAlertsSummary;
  /** The agent's `<update>` report against the release selection (docs/features/updates.md). */
  update?: DeviceUpdate;
}

export interface FacetValue {
  value: string;
  count: number;
  label?: string | null;
}

export interface DeviceListQuery extends Query {
  state?: string;
  health?: string;
  online?: string;
  isolation?: string;
  /** linux | windows (`device.os`). */
  platform?: string;
  os?: string;
  group?: string;
  agent_version?: string;
  tag?: string;
  /** outdated | current | ahead | unknown, comma separated. */
  update?: string;
  /** The release ring the device is assigned to (its own, its group's or the default). */
  ring?: string;
  /** The release target (`x86_64` | `aarch64` | `windows-x86_64`), as the fleet view groups its rows. */
  target?: string;
  /** The update check of the last status: `bad` (never checked, no catalog for 72 h, failing) or `ok`. */
  update_check?: string;
  q?: string;
  /** An account seen logged in on the device: `name` or `domain\\name`. */
  user?: string;
  include_superseded?: boolean;
  sort?: string;
  limit?: number;
  offset?: number;
}

export type DeviceFacetKey =
  | 'health'
  | 'online'
  | 'state'
  | 'isolation'
  | 'os'
  | 'platform'
  | 'group'
  | 'agent_version'
  | 'update'
  | 'tag';

export interface DeviceFacets {
  total: number;
  /** `platform` is absent from older APIs. */
  facets: Record<Exclude<DeviceFacetKey, 'platform'>, FacetValue[]> & { platform?: FacetValue[] };
}

export interface BulkActionResult {
  created: Action[];
  skipped: { device_id: string; reason: string }[];
}

// ------------------------------------------------------------------ detections

export interface AlertListQuery extends Query {
  sort?: string;
  unassigned?: boolean;
  status?: string;
  severity?: string;
  source?: string;
  device_id?: string;
  mitre?: string;
  policy_id?: string;
  threat_source?: string;
  /** `agent_tamper` ("Adulteração do agente"). */
  category?: string;
  q?: string;
  assignee_id?: string;
  case_id?: string;
  from?: string;
  to?: string;
  limit?: number;
  cursor?: string;
}

export interface HistogramBucket {
  ts: string;
  counts: Partial<Record<Severity, number>>;
}

export interface SeverityHistogram {
  bucket: 'hour' | 'day';
  from: string;
  to: string;
  items: HistogramBucket[];
}

export type AlertFacetKey = 'severity' | 'status' | 'source' | 'mitre' | 'device' | 'policy';

export interface AlertFacets {
  total: number;
  /** Distinct devices with a detection in the queue's filters (the device facet lists only the top ones). */
  devices_total?: number;
  critical_unassigned?: number;
  /** `threat_source` (detection origin, W3.7) lists only the values present. */
  facets: Record<AlertFacetKey, FacetValue[]> & { threat_source?: FacetValue[]; category?: FacetValue[] };
  histogram: SeverityHistogram;
}

// ------------------------------------------------------------------ dashboard

export interface DashboardData {
  devices: {
    total: number;
    online: number;
    isolated: number;
    by_state: Record<string, number>;
    health?: Partial<Record<HealthState, number>>;
  };
  alerts: {
    open_by_severity: Partial<Record<Severity, number>>;
    open_total?: number;
    critical_unassigned?: number;
    trend?: SeverityHistogram;
    top_mitre?: { technique: string; count: number }[];
    top_devices?: { device_id: string; hostname: string | null; count: number; max_severity: Severity }[];
    recent?: Alert[];
  };
  operations?: { open_cases?: number; pending_actions: number };
  /** Pendências de IA (governança de IA, papel analista); ausente ou `null` quando não medidas. */
  ai?: { approvals: number | null; containments_to_authorize: number | null; agents_high_risk: number | null } | null;
  days?: number;
  ingest_24h: { feed: string; rows: number }[];
  ingest_error?: string | null;
  generated_at?: string | null;
}

export const consoleApi = {
  devices: (query: DeviceListQuery, signal?: AbortSignal) =>
    api.get<OffsetList<ConsoleDevice>>('/api/devices', query, signal),
  device: (id: string, signal?: AbortSignal) => api.get<ConsoleDevice>(`/api/devices/${seg(id)}`, undefined, signal),
  deviceUsers: (id: string, signal?: AbortSignal) =>
    api.get<DeviceUsers>(`/api/devices/${seg(id)}/users`, { limit: 100 }, signal),
  deviceFacets: (query: DeviceListQuery, signal?: AbortSignal) =>
    api.get<DeviceFacets>('/api/devices/facets', query, signal),
  bulkUpdate: (body: {
    device_ids: string[];
    group?: string;
    add_tags?: Record<string, string>;
    remove_tags?: string[];
  }) => api.post<{ updated: number; matched: number }>('/api/devices/bulk-update', body),
  bulkAction: (deviceIds: string[], action: ActionCreate) =>
    api.post<BulkActionResult>('/api/devices/bulk-actions', { device_ids: deviceIds, ...action }),
  alerts: (query: AlertListQuery, signal?: AbortSignal) =>
    api.get<{ items: Alert[]; next_cursor: string | null }>('/api/alerts', query, signal),
  alertFacets: (query: AlertListQuery, signal?: AbortSignal) =>
    api.get<AlertFacets>('/api/alerts/facets', query, signal),
  bulkTriage: (ids: string[], status: AlertStatus, resolution?: string) =>
    api.post<{ updated: number }>('/api/alerts/bulk', resolution ? { ids, status, resolution } : { ids, status }),
  /** Assigns (or, with `unassign`, removes the assignee of) several detections in one request. */
  bulkAssign: (ids: string[], change: { assignee_id: string } | { unassign: true }) =>
    api.post<{ updated: number }>('/api/alerts/bulk', { ids, ...change }),
  dashboard: (days: number, signal?: AbortSignal) => api.get<DashboardData>('/api/dashboard', { days }, signal),
};

export const ISOLATION_STATES: IsolationState[] = [
  'not_isolated',
  'isolation_pending',
  'isolated',
  'release_pending',
  'unknown',
];
