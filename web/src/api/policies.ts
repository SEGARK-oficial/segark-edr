/**
 * Policies: typed client for `backend/openedr/api/routes_policies.py` and
 * `routes_groups.py`.
 *
 * A policy has a user-facing **type** (area) and a **device type** (servers or workstations, each
 * with its own policies); each type produces one or more agent chunk kinds. Per type and device type
 * the tenant has an ordered list (priority 1 = top, first match wins) and a fixed **base policy** that
 * always applies last. Targets are device groups (static or dynamic), devices, tags or every device of the
 * type. Content is edited through forms driven by `GET /api/policy-types`.
 */
import { api, seg } from './client';
import type { ItemsList } from './types';

export type PolicyType =
  | 'threat_protection'
  | 'data_collection'
  | 'exclusions'
  | 'isolation'
  | 'file_integrity'
  /** Host controls (docs/features/politicas-de-controle.md): chunks `device_control`, `firewall_rules`,
   * `disk_encryption`. */
  | 'device_control'
  | 'firewall'
  | 'disk_encryption'
  /** Network block (chunk `network_block`): IPs, networks and domains the host must not talk to. */
  | 'network_block';
export const POLICY_TYPES: readonly PolicyType[] = [
  'threat_protection',
  'data_collection',
  'exclusions',
  'isolation',
  'file_integrity',
  'device_control',
  'firewall',
  'disk_encryption',
  'network_block',
];

/** Servers or workstations: which devices a policy is for (the agent's `isServer`). */
export type DeviceType = 'server' | 'workstation';
export const DEVICE_TYPES: readonly DeviceType[] = ['server', 'workstation'];

/** Systems that apply a setting. */
export type Platform = 'linux' | 'windows';

/** Agent component a setting depends on (labels in `PolicyTypesResponse.requires`). */
export type Requirement = 'sensor' | 'onaccess' | 'av';

export type FieldType =
  | 'bool'
  | 'enum'
  | 'int'
  | 'time'
  | 'weekdays'
  | 'path_list'
  | 'windows_path_list'
  | 'sha256_list'
  | 'string_list'
  /** IPs or CIDRs (v4/v6), e.g. RansomGuard `remote.never_block`. */
  | 'ip_list'
  | 'isolation_rules'
  | 'fim_rules'
  | 'telemetry_tables'
  | 'scheduled_queries'
  /** device_control `exceptions[]` (contract politicas-de-controle §2). */
  | 'device_exceptions'
  /** device_control `defaults`: category → access. */
  | 'device_category_defaults'
  /** firewall_rules `rules[]`. */
  | 'firewall_rules_list'
  /** network_block `entries[]` (addresses, networks and domains). */
  | 'network_block_entries'
  /** language → text (`pt-BR`, `en`, `es`). */
  | 'localized_messages';

export interface FieldOption {
  value: string;
  label: string;
}

/** One row of the `telemetry_tables` field (path `["collection", "tables"]`). */
export interface TelemetryTableMeta {
  name: string;
  label: string;
  help: string;
  /** `window_secs` is accepted (aggregated table). */
  aggregated: boolean;
  default_rate: number;
  default_window_secs: number | null;
  /** `file_events` only: watched paths are edited by the separate `path_list` field. */
  has_paths: boolean;
  /** Flag that lets the table leave the sensor: in this policy's `flags` (toggle) or forced by the package. */
  flag: string;
  flag_default: 'always' | 'true';
}

export interface FieldMeta {
  /** Path into the policy content. Flag keys contain dots, so each key is one element. */
  path: string[];
  label: string;
  help: string;
  type: FieldType;
  /** Value of this field in the recommended content. */
  recommended: unknown;
  /** Deviating from `recommended` is flagged "Não recomendado" (with "Restaurar recomendado"). */
  advisory: boolean;
  /** Changing it weakens protection or opens a blind spot: audited with the diff, and it needs a second,
   * independent administrator only when the tenant requires one (`PolicySettings`). */
  risky: boolean;
  risky_note?: string | null;
  requires: Requirement[];
  /** enum, weekdays */
  options?: FieldOption[];
  /** int */
  min?: number;
  max?: number;
  unit?: string | null;
  /** int: null (absent) = the agent's own setting */
  nullable?: boolean;
  /** bool: what the agent applies when the key is absent (a flag added after the version was stored). */
  absent?: boolean | null;
  /** lists */
  max_items?: number;
  placeholder?: string | null;
  /** The field is only meaningful when the field at `path` has `value` (UI disables it otherwise). */
  depends_on?: { path: string[]; value: unknown } | null;
  /** The agent package forces the value (shown read-only). */
  locked?: boolean;
  /** pt-BR: why the setting has no effect with the agent version the platform targets. */
  no_effect?: string | null;
  /** telemetry_tables */
  tables?: TelemetryTableMeta[];
  /** fim_rules: the rules of this list may alert (inclusions only). */
  allow_alert?: boolean;
  /** Systems that apply this setting (absent: both). */
  platforms?: Platform[];
  /** device_category_defaults / device_exceptions: the categories offered (absent: the console's list of the
   * agent contract). `v2`: only agents that announce the v2 schema apply it; `read_only`: the level exists. */
  categories?: { value: string; label: string; v2?: boolean; read_only?: boolean }[];
  /** localized_messages: the languages offered (absent: pt-BR, en, es). */
  languages?: FieldOption[];
  /** network_block_entries: limits and the optional ready-made lists. */
  max_address_entries?: number;
  max_domain_entries?: number;
  max_reason?: number;
  directions?: FieldOption[];
  presets?: NetworkBlockPreset[];
}

/** A ready-made list of network_block entries; adding it asks for confirmation (`warning`). */
export interface NetworkBlockPreset {
  id: string;
  label: string;
  help?: string;
  warning?: string;
  entries: Record<string, unknown>[];
}

/** One rule of the `fim_rules` field (chunk `fim`, agent `sensor_wire::fim`); the server stores every field. */
export interface FimRule {
  kind: 'file' | 'registry';
  path: string;
  recursive: boolean;
  extensions: string[];
  value: string | null;
  values: boolean;
  alert: boolean;
}

export interface SectionMeta {
  id: string;
  label: string;
  help: string;
  fields: FieldMeta[];
  /** Union of the fields' platforms. */
  platforms?: Platform[];
}

export type PolicyContent = Record<string, unknown>;

export interface PolicyTypeMeta {
  type: PolicyType;
  label: string;
  description: string;
  /** Agent chunk kinds this type produces. */
  chunks: string[];
  /** Device types this policy type exists for (file integrity: servers only). */
  device_types?: DeviceType[];
  recommended: PolicyContent;
  sections: SectionMeta[];
}

export interface PolicyTypesResponse {
  types: PolicyTypeMeta[];
  requires: Record<Requirement, string>;
  device_types?: { value: DeviceType; label: string }[];
  platforms?: { value: Platform; label: string }[];
}

/** One query of the agent's default pack (`telemetry_pack`), for the scheduled-queries editor. */
export interface PackQuery {
  name: string;
  description: string | null;
  category: string;
  interval: number;
  snapshot: boolean;
  cost: 'low' | 'medium' | 'high' | null;
  privilege: 'none' | 'root_optional' | 'root_required' | null;
  mitre: string[];
  sql: string;
}

export interface ScheduledQueryCatalog {
  pack: string;
  /** Agent limit: scheduled queries per pack (enabled pack queries + custom). */
  max_queries: number;
  min_interval: number;
  max_interval: number;
  max_sql_bytes: number;
  categories: FieldOption[];
  queries: PackQuery[];
}

export interface CustomQuery {
  name: string;
  sql: string;
  interval: number;
  snapshot: boolean;
  description: string;
  category: string;
}

/** `data_collection` content key `scheduled_queries`. */
export interface ScheduledQueries {
  /** `agent_default`: the agent keeps its embedded pack, no `telemetry_pack` chunk is sent. */
  mode: 'agent_default' | 'custom';
  overrides: Record<string, { enabled?: boolean; interval?: number }>;
  custom: CustomQuery[];
}

export type TargetType = 'all' | 'device' | 'group' | 'tag';

export interface PolicyTarget {
  type: TargetType;
  /** device id, group name, `key` or `key:value`; empty for `all`. */
  value: string;
  /** Server-provided display text (the hostname for device targets). */
  label?: string;
  /** device targets: the device's OS and type (a device of the other type never gets the policy). */
  os?: string;
  device_type?: DeviceType;
  /** group targets */
  group_id?: string | null;
  group_kind?: GroupKind | null;
}

export interface DeviceCounts {
  total: number;
  linux: number;
  windows: number;
}

export type PolicyVersionState = 'draft' | 'pending_approval' | 'published' | 'superseded' | 'rejected';

export interface UserRef {
  id: string;
  username: string | null;
}

export interface RiskyChange {
  path: string[];
  label: string;
  before: unknown;
  after: unknown;
}

export interface PolicyVersion {
  version: number;
  state: PolicyVersionState;
  note: string;
  content: PolicyContent;
  created_by: UserRef | null;
  created_at: string | null;
  /** Who asked for the publication (the publisher); the approver must differ from them and from the author. */
  publish_requested_by: UserRef | null;
  publish_requested_at: string | null;
  approved_by: UserRef | null;
  published_at: string | null;
  rejected_by: UserRef | null;
  rejected_at: string | null;
  reject_reason: string | null;
  /** Risky differences from the policy's published content (or from the base policy for a new policy). */
  risky_changes: RiskyChange[];
}

export interface PolicySummary {
  id: string;
  name: string;
  type: PolicyType;
  /** Absent in answers from before migration 0042: servers. */
  device_type?: DeviceType;
  device_type_label?: string;
  description: string | null;
  is_base: boolean;
  /** 1 = top; null for the base policy (always last). */
  priority: number | null;
  enabled: boolean;
  archived: boolean;
  published_version: number | null;
  latest_version: number;
  /** Version number waiting for approval, if any. */
  pending_approval: number | null;
  targets: PolicyTarget[];
  /** Active devices for which this policy is the effective one of its type. */
  device_count: number;
  /** The same, per OS. */
  devices?: DeviceCounts;
  /** Of those, Linux hosts that receive RansomGuard in audit instead of this policy's block: their agent does not
   * announce the safe engine (`ransomguardSafe="2"`, contract ransomguard.md §1.1). */
  ransomguard_downgraded?: number;
  /** device_control / disk_encryption: devices that lose something with the reduced v1 (their agent does not
   * announce the v2 and the content uses a v2 item; contract politicas-de-controle §1 and §7.4). */
  reduced_version_devices?: number;
  target_counts?: { all: boolean; groups: number; devices: number; tags: number };
  /** Advisory fields of the published content that differ from the recommended values. */
  deviations: number;
  created_by?: UserRef | null;
  created_at: string | null;
  /** Who made the last change (null: the platform). */
  updated_by?: UserRef | null;
  updated_at: string | null;
}

export interface PolicyDetail extends PolicySummary {
  /** Ascending by version number. */
  versions: PolicyVersion[];
}

export interface PublishResult extends PolicyVersion {
  approval_required: boolean;
  devices_changed: number;
}

export interface TargetOptions {
  groups: {
    name: string;
    devices: number;
    id?: string;
    kind?: GroupKind;
    servers?: number;
    workstations?: number;
  }[];
  tags: { key: string; value: string; devices: number }[];
}

export interface PolicySettings {
  /** On: publishing a risky version waits for a second, independent administrator. Off (default): one
   * administrator creates, edits and publishes. */
  require_second_approval: boolean;
  /** API v1: every write of the service accounts is refused while on (Integrações). */
  automation_paused?: boolean;
  updated_by: UserRef | null;
  updated_at: string | null;
}

export type GroupKind = 'static' | 'dynamic';

export interface GroupRule {
  os?: Platform;
  device_type?: DeviceType;
  /** glob, case-insensitive (`web-*`) */
  hostname?: string;
  /** `key` or `key:value` */
  tag?: string;
}

export interface GroupPolicyRef {
  id: string;
  name: string;
  type: PolicyType;
  device_type: DeviceType;
  priority: number;
  enabled: boolean;
}

export interface DeviceGroup {
  id: string;
  name: string;
  description: string | null;
  kind: GroupKind;
  rule: GroupRule | null;
  is_default: boolean;
  devices: DeviceCounts & { servers: number; workstations: number };
  /** Non-archived policies that target this group. */
  policies: GroupPolicyRef[];
  created_at: string | null;
  updated_at: string | null;
  updated_by: UserRef | null;
}

export interface GroupMember {
  id: string;
  hostname: string;
  os: string;
  os_name: string | null;
  device_type: DeviceType;
  online: boolean;
  last_seen_at: string | null;
}

export interface DeviceGroupDetail extends DeviceGroup {
  members: GroupMember[];
  members_truncated: boolean;
}

export interface EffectiveType {
  type: PolicyType;
  label: string;
  policy: { id: string; name: string; is_base: boolean } | null;
  version: number | null;
  /** pt-BR explanation, e.g. 'Via grupo "web"', 'Atribuída diretamente a este dispositivo' or the base policy. */
  why: string;
  why_code?: 'base' | 'group' | 'device' | 'all' | 'tag' | 'none';
  matched_target: PolicyTarget | null;
  /** Chunk kinds of this type in the device's desired manifest. */
  chunks: string[];
  /** Policies above the winner that did not apply, and why. */
  skipped: { id: string; name: string; reason: 'disabled' | 'not_published' | 'no_match' }[];
  desired_rev: string | null;
  applied_rev: string | null;
  in_sync: boolean;
  /** `received_not_enforced`: verified and persisted by the agent, not imposed on this system (Windows). */
  sync_state?: PolicySyncState;
  /** Chunk kinds of this type the agent does not impose. */
  not_enforced?: string[];
}

export type PolicySyncState = 'in_sync' | 'pending' | 'received_not_enforced';

/** What the agent says it imposes (`<policy enforcedKinds storedKinds>`); null when it imposes what it applies (Linux). */
export interface PolicyEnforcement {
  enforced_kinds: string[];
  stored_kinds: string[];
  not_enforced: string[];
}

export interface EffectivePolicies {
  device_id: string;
  hostname: string;
  /** Which policies count for this device (servers or workstations). */
  device_type?: DeviceType;
  device_type_label?: string;
  os?: string;
  group?: string;
  types: EffectiveType[];
  manifest: {
    status: string;
    rev: string | null;
    seq: number | null;
    signed_at: string | null;
    error: string | null;
    chunks: { kind: string; name: string; sha256: string; size: number }[];
  } | null;
  applied: { rev: string | null; has_error: boolean | null; rollbacks: number | null; last_check: string | null };
  in_sync: boolean;
  sync_state?: PolicySyncState;
  enforcement?: PolicyEnforcement | null;
  announced_kinds: string[];
  /** Chunk kinds the effective policies produce but the agent does not announce (never sent). */
  not_announced: string[];
  /** Kept back on purpose, e.g. feature_flags on a host with no eBPF sensor configured. */
  withheld?: { kind: string; reason: string }[];
  /** RansomGuard engine the agent announces (`ransomguardSafe`, 0 = old) and whether the policy's block was
   * turned into audit without rollback for this host (Linux agent without the safe engine). */
  ransomguard?: { safe_engine: number; downgraded: boolean };
  /** The av_blocklist chunk compiled for this device (W3.7): active block entries, minus the hashes its
   * exclusions policy allows, capped at the agent's limit (newest kept). `from_intel_feed`: of those, the ones from
   * the SEGARK global feed (the threat protection policy applies `intel_prevention`); `intel_feed_excepted`: feed
   * entries left out by the tenant's allow entries. Absent from older APIs. */
  blocklist?: {
    entries: number;
    excluded_by_allowlist: number;
    capped: number;
    from_intel_feed?: number;
    intel_feed_excepted?: number;
    intel_prevention?: boolean;
  };
  /** Linux ELF ML: the policy's mode, what the agent receives (`block` without the prevention acceptance goes as
   * `alert`; null when the agent does not announce the ML) and whether the agent announces it. */
  ml_elf?: { policy_mode: string; sent_mode: string | null; announced: boolean; downgraded: boolean } | null;
  /** Exec gate of a new ELF (agent PR D, exec-elf-novo.md): `effective_mode` is null when the agent does not announce it. */
  exec_gate?: {
    policy_mode: string;
    effective_mode: string | null;
    announced: boolean;
    sent: boolean;
    on_timeout: string;
  } | null;
}

export interface PolicyImpact {
  devices: {
    total: number;
    linux: number;
    windows: number;
    offline: number;
    no_policy_chunks: number;
    ransomguard_audit: number;
    /** device_control / disk_encryption: devices whose agent does not announce the v2 schema and receive the
     * reduced v1 (contract politicas-de-controle §1). Absent from APIs without the downgrade. */
    device_control_v1?: number;
    disk_encryption_v1?: number;
  };
}

export const policiesApi = {
  impact: (id: string, content: PolicyContent, signal?: AbortSignal) =>
    api.post<PolicyImpact>(`/api/policies/${seg(id)}/impact`, { content }, signal),
  types: (signal?: AbortSignal) => api.get<PolicyTypesResponse>('/api/policy-types', undefined, signal),
  scheduledQueries: (signal?: AbortSignal) =>
    api.get<ScheduledQueryCatalog>('/api/policy-types/scheduled-queries', undefined, signal),
  targetOptions: (signal?: AbortSignal) => api.get<TargetOptions>('/api/policy-targets', undefined, signal),
  list: (
    query: { type?: PolicyType; device_type?: DeviceType; include_archived?: boolean },
    signal?: AbortSignal,
  ) => api.get<ItemsList<PolicySummary>>('/api/policies', query, signal),
  get: (id: string, signal?: AbortSignal) => api.get<PolicyDetail>(`/api/policies/${seg(id)}`, undefined, signal),
  create: (body: {
    name: string;
    type: PolicyType;
    device_type?: DeviceType;
    description?: string;
    clone_from?: string;
  }) => api.post<PolicyDetail>('/api/policies', body),
  update: (id: string, body: { name?: string; description?: string | null; enabled?: boolean }) =>
    api.patch<PolicyDetail>(`/api/policies/${seg(id)}`, body),
  createVersion: (id: string, content: PolicyContent, note: string) =>
    api.post<PolicyVersion>(`/api/policies/${seg(id)}/versions`, { content, note }),
  publish: (id: string, version: number) =>
    api.post<PublishResult>(`/api/policies/${seg(id)}/versions/${seg(version)}/publish`),
  approve: (id: string, version: number) =>
    api.post<PublishResult>(`/api/policies/${seg(id)}/versions/${seg(version)}/approve`),
  reject: (id: string, version: number, reason?: string) =>
    api.post<PolicyVersion>(`/api/policies/${seg(id)}/versions/${seg(version)}/reject`, reason ? { reason } : {}),
  /** Exact agent chunks a version produces (the "Avançado" view). */
  chunks: (id: string, version: number, signal?: AbortSignal) =>
    api.get<{ chunks: Record<string, unknown> }>(
      `/api/policies/${seg(id)}/versions/${seg(version)}/chunks`,
      undefined,
      signal,
    ),
  setTargets: (id: string, targets: { type: TargetType; value: string }[]) =>
    api.request<PolicyDetail & { devices_changed: number }>('PUT', `/api/policies/${seg(id)}/targets`, {
      body: { targets },
    }),
  order: (type: PolicyType, policyIds: string[], deviceType?: DeviceType) =>
    api.post<ItemsList<PolicySummary> & { devices_changed: number }>('/api/policies/order', {
      type,
      ...(deviceType && deviceType !== 'server' ? { device_type: deviceType } : {}),
      policy_ids: policyIds,
    }),
  archive: (id: string) => api.post<PolicyDetail & { devices_changed: number }>(`/api/policies/${seg(id)}/archive`),
  effective: (deviceId: string, signal?: AbortSignal) =>
    api.get<EffectivePolicies>(`/api/devices/${seg(deviceId)}/effective-policies`, undefined, signal),
  settings: (signal?: AbortSignal) => api.get<PolicySettings>('/api/policy-settings', undefined, signal),
  saveSettings: (body: { require_second_approval?: boolean; automation_paused?: boolean }) =>
    api.request<PolicySettings>('PUT', '/api/policy-settings', { body }),
};

export const groupsApi = {
  list: (signal?: AbortSignal) => api.get<ItemsList<DeviceGroup>>('/api/device-groups', undefined, signal),
  get: (id: string, signal?: AbortSignal) =>
    api.get<DeviceGroupDetail>(`/api/device-groups/${seg(id)}`, undefined, signal),
  create: (body: { name: string; description?: string; kind: GroupKind; rule?: GroupRule }) =>
    api.post<DeviceGroupDetail>('/api/device-groups', body),
  update: (id: string, body: { name?: string; description?: string | null; rule?: GroupRule }) =>
    api.patch<DeviceGroupDetail>(`/api/device-groups/${seg(id)}`, body),
  members: (id: string, body: { add?: string[]; remove?: string[] }) =>
    api.post<DeviceGroupDetail & { devices_changed: number }>(`/api/device-groups/${seg(id)}/members`, body),
  remove: (id: string) =>
    api.request<{ deleted: boolean; moved_to_default: number }>('DELETE', `/api/device-groups/${seg(id)}`),
};
