// Shapes of the console API (docs/API_CONSOLE.md). Fields documented as optional or not
// described by the contract are typed loosely and rendered defensively.

import type { BehaviorChain } from "./behavior";
import type { AlertReputation } from "./reputation";
import type { AppControlNative } from "./aiGovernance";

export type Role = "viewer" | "analyst" | "responder" | "admin";

export interface TenantRef {
  id: string;
  slug: string;
  name: string;
}

export interface User {
  id: string;
  tenant_id: string;
  username: string;
  full_name: string | null;
  email: string | null;
  role: Role;
  is_platform_admin: boolean;
  disabled: boolean;
  must_change_password: boolean;
  last_login_at: string | null;
  created_at: string | null;
  /** A TOTP second factor is active. */
  mfa_enabled?: boolean;
  /** The tenant requires MFA for this role and the user has not enrolled yet (login and /me only). */
  mfa_enrollment_required?: boolean;
  /** Only in GET /api/auth/me. */
  tenant?: TenantRef;
}

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
  must_change_password: boolean;
  user: User;
}

/** POST /api/auth/login when the account has MFA: no session yet, only a 5-minute token. */
export interface MfaChallenge {
  mfa_required: true;
  mfa_token: string;
}

export type MfaFactor = { code: string } | { recovery_code: string };

export interface MfaSetup {
  /** Base32, shown only before activation. */
  secret: string;
  otpauth_uri: string;
  digits: number;
  period: number;
}

export interface MfaActivation {
  enabled: boolean;
  /** Shown once. */
  recovery_codes: string[];
  note?: string;
}

export interface OffsetList<T> {
  items: T[];
  total: number;
  limit?: number;
  offset?: number;
}

export interface CursorList<T> {
  items: T[];
  next_cursor: string | null;
}

export interface ItemsList<T> {
  items: T[];
}

// ------------------------------------------------------------------ devices and actions

export type DeviceState =
  "active" | "blocked" | "deregistered" | "revoked" | "superseded";

/** Why a device cannot take a Live Response session now (contract §10.3). */
export type PresenceReason =
  "superseded" | "removed" | "revoked" | "blocked" | "never_polled" | "offline";
export type IsolationState =
  | "not_isolated"
  | "isolation_pending"
  | "isolated"
  | "release_pending"
  | "unknown";

export interface Device {
  id: string;
  hostname: string;
  state: DeviceState;
  online: boolean;
  /** Contract §10.3: active and its agent fetched commands (poll or push) in the last 300 s. */
  present?: boolean;
  presence_reason?: PresenceReason | null;
  last_command_poll_at?: string | null;
  group: string | null;
  tags: Record<string, string> | null;
  agent_version: string | null;
  arch: string | null;
  /** Contract C4: the agent's platform (absent from older platforms = linux). */
  os?: "linux" | "windows" | string;
  os_version?: string | null;
  os_name: string | null;
  kernel_version: string | null;
  isolation_state: IsolationState;
  isolation_changed_at: string | null;
  enrolled_at: string | null;
  last_seen_at: string | null;
  last_status_at: string | null;
  possible_clone_of: string | null;
  superseded_by: string | null;
  /** Detail only: last computerStatus reported by the agent. */
  status?: Record<string, unknown> | null;
  cloud_provider?: string | null;
  instance_id?: string | null;
  /** Detail only (contract §12.1): addresses and server flag from the last computerStatus. */
  ip_addresses?: string[];
  mac_addresses?: string[];
  is_server?: boolean | null;
  /** Detail only: Windows application control enforced by the system itself; null when the agent has no such mechanism. */
  app_control_native?: AppControlNative | null;
  /** Detail only (agent package D): proof of possession on session refresh and the clone verdict. */
  identity?: DeviceIdentity;
  /** Detail only (agent docs/contratos/prevencao-opt-in.md §3.4): null on Windows. */
  prevention?: DevicePrevention | null;
  /** Detail only (agent crash reporting): hosts of the tenant whose newest panic is the same; null without one. */
  crash_peers?: number | null;
  /** Sensor silenced (openedr/silence.py): quiet past its threshold, the SENSOR-SILENCED alert open. */
  silenced?: boolean;
  silenced_since?: string | null;
  silenced_kind?: "server" | "workstation" | string | null;
  silence_alert_id?: string | null;
  /** Network isolation of single containers (Linux agents that announce `containerIsolation`). */
  container_isolation?: ContainerIsolationSummary;
}

/** `device_view.container_isolation` (backend openedr/container_isolation.py `summary`). */
export interface ContainerIsolationSummary {
  /** The agent announces `<capabilities containerIsolation="true">`. */
  capability: boolean;
  /** …and the host supports it (cgroup v2): the console offers the action. */
  supported: boolean;
  /** Why the host does not support it (`<containerIsolation supported="false" reason>`). */
  reason?: string | null;
  /** `<containerIsolation locked="true">`: the sensor's state file is unreadable (`reason`); it refuses isolate and
   *  release until it is fixed. */
  locked?: boolean;
  /** Containers the agent keeps isolated (its last status). */
  isolated_count: number;
  /** The host ran containers in the last 30 days (container telemetry) or keeps one isolated. `false` hides the
   *  Containers tab (a host without a container runtime); absent (older backend) keeps it. */
  container_host?: boolean;
  /** Last container telemetry seen for this host. */
  containers_seen_at?: string | null;
}

export type ContainerPersistence = "pinned" | "legacy" | "memory";
export type ContainerEndedReason = "expired" | "container_gone" | "released";

/** One row of `container_isolation` (`row_view`). */
export interface ContainerIsolationRow {
  container_id: string;
  name?: string | null;
  image?: string | null;
  runtime?: string | null;
  cgroup?: string | null;
  state: IsolationState;
  source: "console" | "policy" | string;
  rule?: string | null;
  since?: string | null;
  expires_at?: string | null;
  exclusions: string[];
  persistence?: ContainerPersistence | string | null;
  dropped_egress?: number | null;
  dropped_ingress?: number | null;
  /** false: the registry says isolate, but the attachment is not in the kernel now (the sensor is reapplying). */
  enforced?: boolean;
  /** The container stopped then; the isolation comes back if the same id restarts (the sensor waits 10 min). */
  waiting_since?: string | null;
  last_action_id?: string | null;
  changed_at?: string | null;
  ended_reason?: ContainerEndedReason | string | null;
  reported_at?: string | null;
}

/** One container of `GET /api/devices/{id}/containers`. */
export interface DeviceContainer {
  container_id: string;
  short_id: string;
  name?: string | null;
  image?: string | null;
  runtime?: string | null;
  pod?: string | null;
  namespace?: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
  /** By the last lifecycle event; null when the window has none. */
  running?: boolean | null;
  /** Detections of the container in the window. */
  detections?: number;
  state: IsolationState;
  isolation?: ContainerIsolationRow | null;
}

export interface DeviceContainers {
  items: DeviceContainer[];
  window_days: number;
  truncated: boolean;
  datalake_available: boolean;
  isolated_count: number;
  container_isolation: ContainerIsolationSummary;
}

export type PreventionState =
  "active" | "detect_only" | "requested_without_opt_in";

export interface DevicePrevention {
  state: PreventionState;
  /** agent: the agent's verdict (<policy prevention*>, contract §4); policy: inferred from the compiled
   *  feature_flags; none: no policy, no report. */
  source: "agent" | "policy" | "none";
  opt_in: boolean | null;
  /** Prevention flags the policy asks for. */
  requested: string[];
  /** Flags the agent suppressed for lack of the acceptance (null: an agent that does not say). */
  suppressed: string[] | null;
  /** Flags the local agent package forces with "always", outside the gate (null: an agent that does not say). */
  forced_by_package: string[] | null;
  policy_rev: string | null;
  /** The agent reported the signed revision (null: nothing signed yet). */
  applied: boolean | null;
}

export type IdentityState = "ok" | "fingerprint_changed" | "cloned";

/** The device key and fingerprint baseline (docs/features/device-identity.md). Never the full key. */
export interface DeviceIdentity {
  /** A key is registered: every session refresh must prove it. False = legacy agent (refresh as before). */
  proof_of_possession: boolean;
  state: IdentityState;
  key_source: "enroll" | "late" | null;
  key_registered_at: string | null;
  public_key_prefix: string | null;
  last_pop_at: string | null;
  baseline_set_at: string | null;
  baseline_seen_at: string | null;
  changed_seen_at: string | null;
  state_changed_at: string | null;
  last_pop_failure: string | null;
  last_pop_failure_at: string | null;
  /** Which components the baseline has (an unreadable one is absent and never counts). */
  components: {
    machine_id: boolean;
    product_uuid: boolean;
    macs: number;
  } | null;
}

export type ActionState =
  | "requested"
  | "queued"
  | "delivered"
  | "accepted"
  | "succeeded"
  | "failed"
  | "rejected"
  | "expired"
  | "cancelled";

export interface ActionEvent {
  at: string | null;
  from: string | null;
  to: string;
  actor: string | null;
  detail: Record<string, unknown> | null;
}

export interface Action {
  case_id?: string | null;
  hostname?: string | null;
  id: string;
  device_id: string;
  app_id: string;
  kind: string;
  payload: Record<string, unknown>;
  state: ActionState;
  reason: string;
  requested_by: string | null;
  /** The person's name, when the API knows it (lists and detail; null for someone outside the tenant). */
  requested_by_name?: string | null;
  approved_by: string | null;
  approved_by_name?: string | null;
  created_at: string | null;
  expires_at: string | null;
  delivered_at: string | null;
  accepted_at: string | null;
  completed_at: string | null;
  delivery_count: number;
  result: Record<string, unknown>;
  signed: boolean;
  events?: ActionEvent[];
}

/** A file an agent sent for a response action (GET /api/collected-files; backend file_transfers.view). */
export interface CollectedFile {
  id: string;
  device_id: string;
  action_id: string;
  kind: string;
  label: string;
  state: "pending" | "stored" | "failed" | "expired";
  created_at: string | null;
  expires_at: string | null;
  stored_at: string | null;
  size_bytes: number | null;
  max_bytes: number;
  sha256: string | null;
  agent_sha256: string | null;
  verified: boolean;
  failure: string | null;
  filename: string;
}

export interface ActionCreate {
  case_id?: string;
  app_id: string;
  kind: string;
  payload: Record<string, unknown>;
  reason: string;
}

export interface LiveQueryColumn {
  name: string;
  type?: string;
}

export interface ActionResult {
  /** false when the agent has not sent an action_result row yet. */
  available?: boolean;
  state?: string;
  status?: string | null;
  reason?: string | null;
  message?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  data_truncated?: boolean;
  live_query?: {
    columns: (LiveQueryColumn | string)[];
    rows: (unknown[] | Record<string, unknown>)[];
    row_count?: number | null;
  } | null;
  data?: unknown;
}

export interface DevicePolicy {
  effective: Record<
    string,
    { policy_id: string; policy: string; version: number; scope: string }
  >;
  announced_kinds: string | string[] | null;
  desired: {
    status: string;
    rev: number | string | null;
    seq: number | null;
    signed_at: string | null;
    error: string | null;
    chunks: unknown;
  } | null;
  applied: {
    rev: number | string | null;
    has_error: boolean | null;
    rollbacks: number | null;
    last_check: string | number | null;
  };
  in_sync: boolean;
  /** `received_not_enforced`: verified and persisted by the agent, not imposed on this system (Windows). */
  sync_state?: "in_sync" | "pending" | "received_not_enforced";
  enforcement?: {
    enforced_kinds: string[];
    stored_kinds: string[];
    not_enforced: string[];
  } | null;
}

export interface TimelineBucket {
  ts: string;
  feed: string;
  count: number;
}

/** An agent lifecycle notice on the device (`device_activity`): the authorized install window or a stop the
 *  platform confirmed. The device's activity, not an alert (lab 19/12/2026). */
export interface DeviceActivityItem {
  id: string;
  device_id: string;
  kind: 'install_window' | 'authorized_stop';
  policy_id: string;
  title: string;
  observed_at: string;
  created_at: string;
  source: string;
  external_id: string;
  event_id: string;
  /** The alert it came from (stored before the change, or a stop confirmed only after it was stored). */
  alert_id: string | null;
  details: string;
  window?: {
    state?: string;
    reason?: string;
    installer_pid?: string;
    operation?: string;
    version?: string;
    unit?: string;
    until?: string;
  };
  /** Install window: the platform's record of an agent update in progress then ('' = none). */
  update_in_progress?: string;
  stop?: Record<string, string>;
}

export type ProcessInfo = Record<string, unknown>;

export interface ProcessTree {
  process: ProcessInfo | null;
  /** Nearest first (the parent, then its parent…). */
  ancestors: ProcessInfo[];
  children: ProcessInfo[];
  /** How the tree was keyed: `guid` (exact, contract deteccao-contexto) or `pid` + time (older agents). */
  key?: "guid" | "pid";
  /** With `alert_id`: the alert's own ancestry ([0] = the process), snapshotted by the agent. Without it, when the
   * telemetry stops short: the ancestry of another detection of this device that has a process of this chain. */
  lineage?: LineageNode[];
  /** The detection `lineage` came from when no alert was named (null: none, or the alert asked for). */
  lineage_alert_id?: string | null;
  /** The parent the telemetry walk could not find, named by its child's row; null at the root (init, System). */
  gap?: ProcessGap | null;
}

export interface ProcessGap {
  pid: number | null;
  /** Empty when the child named its parent by pid only (an agent without process guids). */
  guid: string;
  /** When it started (Windows guids carry it); null when unknown. */
  start: string | null;
  /** `not_recorded`: no row of that process in the data lake; `no_identity`: linked by pid only. */
  reason: "not_recorded" | "no_identity";
}

// ------------------------------------------------------------------ alerts

export type Severity =
  "critical" | "high" | "medium" | "low" | "informational" | "unknown";
export type AlertStatus = "new" | "in_progress" | "resolved" | "false_positive";
export type AlertSource = "detection" | "av" | "platform" | "policy";
export type AlertCategory = "agent_tamper" | "device_control" | "disk_encryption" | "firewall";

/** `details` of a host-control alert (docs/features/politicas-de-controle.md §4): the event's columns as they came
 * and the module that produced it. */
export interface AlertPolicyDetails {
  module?: string | null;
  event?: Record<string, unknown> | null;
  [key: string]: unknown;
}

export interface AlertSummary {
  source_ip?: string;
  failures?: number;
  window_seconds?: number;
  pid?: number | string | null;
  ppid?: number | string | null;
  exe?: string | null;
  parent_exe?: string | null;
  cmdline?: string | null;
  user?: string | null;
  sha256?: string | null;
  subject?: string | null;
  details?: string | null;
  container_id?: string | null;
  threat_name?: string | null;
  threat_type?: string | null;
  path?: string | null;
  /** Detection context (contract deteccao-contexto), '' when the agent did not send it. */
  process_guid?: string | null;
  parent_guid?: string | null;
  login_user?: string | null;
  tty?: string | null;
  target_kind?: string | null;
  target_path?: string | null;
  context_source?: string | null;
  /** Varredura do Windows com memória/boot (PR #137 do agente): endereço da região, ou `mbr`/`vbr<N>@<lba>`. */
  region?: string | null;
  /** Detection origin (contract §7.6), '' when the agent did not send it. */
  threat_source?: string | null;
  rule_id?: string | null;
  reputation_score?: string | number | null;
  reputation_origin?: string | null;
  engine_generation?: string | null;
  scan_type?: string | null;
  /** Antimalware (`av_events`, contract §7.1): `kind=clean` with `succeeded=true` and the vault id moved the file. */
  quarantine_id?: string | null;
  succeeded?: string | null;
  /** RansomGuard (agent contract ransomguard.md): flat columns of a ransomware alert; the detail is `ransomware`. */
  kind?: string | null;
  result?: string | null;
  rg_detection_id?: string | null;
  rg_mode?: string | null;
  rg_algorithms?: string | null;
  rg_files_total?: string | null;
  rg_state?: string | null;
  rg_rollback?: string | null;
  rg_response?: string | null;
  /** `true` only when the kill was confirmed (`rg_containment === 'contained'`), never for the request alone. */
  contained?: string | null;
  rg_requested?: string | null;
  rg_containment?: string | null;
  rg_recovery?: string | null;
  /** The sensor went down while this incident was open (backend alerts.sensor_out_from_status). */
  sensor_out_at?: string | null;
  sensor_out_alert_id?: string | null;
  sensor_out_title?: string | null;
  /** This alert (sensor down, restart failed, unauthorized stop) happened during the open incident named here. */
  incident_alert_id?: string | null;
  incident_title?: string | null;
  incident_kind?: string | null;
  /** `RESPONSE:<rule>` alerts: what the active response did, and the ransomware alert it belongs to. */
  response_outcome?: string | null;
  /** `RESPONSE:<rule>` alerts of the network actions: `action` (`block-remote-ip`, `isolate-host`,
   * `isolate-process-network`), `remote_ip` and `cgroup`. Unknown values are shown as they came. */
  response?: { action?: string | null; remote_ip?: string | null; cgroup?: string | null; containment?: ContainmentReceipt | null; [key: string]: unknown } | null;
  ransomware_alert_id?: string | null;
  /** SENSOR-ALERTS-DROPPED (contract §12.4). */
  dropped?: string | null;
  dropped_high?: string | null;
  dropped_rules?: string | null;
  /** SENSOR-STOPPING (contract §14.4): who sent the stop signal. */
  sender_pid?: string | null;
  sender_uid?: string | null;
  sender_comm?: string | null;
  sender_exe?: string | null;
  via_systemd?: string | null;
  /** SENSOR-DOWN (contract §14.4): why the sensor went down, as systemd says. */
  down_reason?: string | null;
  unit?: string | null;
  silent_s?: string | null;
  systemd_result?: string | null;
  systemd_state?: string | null;
  /** SENSOR-TAMPER-INTEGRITY (contract §14.4). */
  manifest_version?: string | null;
  deviations?: string | null;
  deviated_paths?: string | null;
  integrity_error?: string | null;
  /** SENSOR-SELF-HEALED / SENSOR-SELF-HEAL-FAILED (agent K5 §1.5). */
  self_heal_result?: string | null;
  self_heal_reason?: string | null;
  self_heal_attempt?: string | null;
  repaired?: string | null;
  count_24h?: string | null;
  max_24h?: string | null;
  /** SENSOR-TAMPER-BLOCKED (agent K5 §2.2). */
  tamper_action?: string | null;
  tamper_operation?: string | null;
  tamper_target?: string | null;
  tamper_signal?: string | null;
  actor_comm?: string | null;
  actor_pid?: string | null;
  actor_uid?: string | null;
  suppressed?: string | null;
  /** Anti-tamper agent (SENSOR-STOPPING / SENSOR-DOWN / SENSOR-TAMPER-*): '' when the agent did not send it. */
  authorized?: "true" | "false" | "" | string | null;
  component?: string | null;
  requested_by_uid?: string | null;
  requested_by_user?: string | null;
  requested_by_tty?: string | null;
  requested_by_pid?: string | null;
  requested_by_comm?: string | null;
  requested_by_cmdline?: string | null;
  requested_by_loginuid?: string | null;
  requested_by_session?: string | null;
  requested_by_exe?: string | null;
  requested_by_source?: string | null;
  requested_by_age_ms?: string | null;
  /** Agent contract §18.6: how the host authorized it (token | installer | none), for what, and the platform's check. */
  authorized_by?: "token" | "installer" | "none" | "" | string | null;
  authorization?: string | null;
  authorization_note?: string | null;
  /** platform_token | platform_update | unverified (only on authorized stops). */
  authorization_check?: string | null;
  /** The detection exception that closed this alert as it arrived (docs/features/detection-exceptions.md). */
  suppressed_by?: string | null;
  suppressed_name?: string | null;
  /** 'true' when the agent stopped because the host was shutting down or rebooting (estado_sistema=desligando). */
  host_shutdown?: string | null;
  /** The platform's boot_id check of a host shutdown (openedr/silence.py verify_shutdowns). */
  shutdown_state?: "pending" | "rebooted" | "forged" | "unverified" | "device_removed" | string | null;
  /** Host shutdown stops folded into one alert: the components (comma-separated) and how many stops. */
  components?: string | null;
  stops?: string | null;
  /** How many times the same tamper action was seen in its window (anti-tamper alerts), or the same rule on the
   *  processes of one chain (bash → sudo → sh), each named in `chain_repeats` (one per line). */
  occurrences?: string | null;
  chain_repeats?: string | null;
  /** A burst of the same rule from the same parent grouped into this alert (openedr/alerts.py `_fold_repeats`): what
   *  each occurrence acted on (distinct, at most 16) and how many more were not listed. */
  repeat_targets?: string[] | null;
  repeat_targets_omitted?: string | null;
  repeat_window_s?: string | null;
  /** The agent's installer during an update the platform recorded (update_now | pending_version | version_confirmed)
   *  and the installer's path: the alert arrived closed, informational. */
  update_authorized?: string | null;
  update_installer?: string | null;
  /** verified | invalid | key_mismatch | no_registered_key | absent (the device's Ed25519 signature, §18.6). */
  device_signature?: string | null;
  tamper_category?: string | null;
  tamper_via?: string | null;
  /** SENSOR-SILENCED (platform dead-man's switch, openedr/silence.py). */
  hostname?: string | null;
  device_kind?: "server" | "workstation" | string | null;
  silence_state?: "silenced" | "returned" | "closed" | string | null;
  silenced_since?: string | null;
  threshold_s?: string | null;
  last_command_poll_at?: string | null;
  push_stream_closed_at?: string | null;
  returned_at?: string | null;
  silence_duration_s?: string | null;
  device_state?: string | null;
  outcome?:
    "returned_clean" | "tamper_reported" | "device_removed" | string | null;
  tamper_reported?: string | null;
  /** SENSOR-SILENCED after an announced host shutdown: "host_shutdown"; and the boot_id check of that shutdown. */
  silence_reason?: string | null;
  shutdown_check?: "rebooted" | "forged" | "unverified" | "device_removed" | string | null;
  reported?: SilenceReport[] | null;
  /** L2/W2 alert (agent contract comportamental.md §3.4): the behavioral rule promoted to alert and its chain. */
  behavior?: AlertBehavior | null;
  /** The ATT&CK ids as the agent sent them, when the platform turned any into its v20.1 successor (`mitre`). */
  mitre_received?: string[] | null;
}

/** `summary.behavior` of an L2/W2 alert: the rule, its confidence and the chain the platform re-validated. */
export interface AlertBehavior {
  mode?: "alert" | string;
  rule_version?: string;
  rule_title?: string;
  confidence?: string;
  mitre_tactics?: string;
  detection_id?: string;
  behavior_scope?: string;
  behavior_first_ts?: string;
  behavior_last_ts?: string;
  behavior_pack?: string;
  behavior_suppressed_count?: string;
  /** Rules `by: mark_origin` (governança de IA, fase 2B): the AI agent instance root (`kboot8:pid:ticks`). */
  behavior_ai_instance?: string;
  /** Absent when the agent sent none or the platform refused it (the alert stays). */
  chain?: BehaviorChain | null;
}

/** What the agent reported when a silenced device came back (SENSOR-SILENCED `summary.reported`). */
export interface SilenceReport {
  id: string;
  policy_id: string;
  title: string;
  severity: Severity | string;
  observed_at: string;
  authorized: string;
  component: string;
  requested_by_user: string;
  requested_by_uid: string;
  authorization_check?: string;
  device_signature?: string;
  /** A host shutdown stop (one alert per shutdown) and its boot_id check. */
  host_shutdown?: string;
  shutdown_state?: string;
  evidence: "true" | "false" | string;
}

/** One process of the agent's ancestry (contract deteccao-contexto §4); unknown keys are omitted. */
export interface LineageNode {
  guid?: string;
  pid?: number;
  ppid?: number;
  exe?: string;
  cmdline?: string;
  uid?: number;
  user?: string;
  euid?: number;
  start?: number;
  /** Windows agent only. */
  user_sid?: string;
  integrity?: string;
}

/** The parsed detection context served by the alert detail (`openedr.alerts.context`). */
export interface AlertContext {
  /** `engine` (snapshot when it fired), `proc`, `partial`, or `legacy` (an agent without the context). */
  source: string;
  process: {
    guid: string;
    pid: number | null;
    ppid: number | null;
    exe: string;
    cmdline: string;
    start: number | null;
    sha256: string;
  };
  parent: {
    guid: string;
    pid: number | null;
    exe: string;
    cmdline: string;
    user: string;
  };
  lineage: LineageNode[];
  user: {
    uid: string;
    user: string;
    euid: string;
    euser: string;
    gid: string;
    loginuid: string;
    login_user: string;
    session_id: string;
    tty: string;
    /** Windows agent only (contract §8); absent from older platforms. */
    user_sid?: string;
    integrity?: string;
    elevated?: string;
    elevation_type?: string;
  };
  target: {
    kind: string;
    path: string;
    address: string;
    port: string;
    /** Varredura do Windows com memória/boot (PR #137 do agente): a região e, na memória, o processo varrido. */
    region?: string;
    pid?: number;
  } | null;
  container: {
    id: string;
    image: string;
    name: string;
    pod: string;
    namespace: string;
  } | null;
}

export interface Alert {
  case_id?: string | null;
  /** The detection's case was deleted (logical delete): `case_id` is then null until a restore. */
  case_deleted?: boolean;
  assignee_name?: string | null;
  id: string;
  device_id: string;
  hostname: string | null;
  /** The device was deleted (logical delete): its detections stay in the queue, the device page no longer exists. */
  device_deleted?: boolean;
  /** The device's platform (`linux` | `windows`); absent from older APIs (lib/deviceOs.ts `alertOs` infers it). */
  device_os?: "linux" | "windows" | string | null;
  source: AlertSource | string;
  external_id: string | null;
  group_key: string | null;
  severity: Severity;
  title: string;
  policy_id: string | null;
  /** `agent_tamper` = "Adulteração do agente"; null for the others (absent from older APIs). */
  category?: AlertCategory | string | null;
  mitre: string[] | null;
  status: AlertStatus;
  assignee_id: string | null;
  resolution: string | null;
  first_seen: string | null;
  last_seen: string | null;
  observed_at: string | null;
  closed_at?: string | null;
  summary: AlertSummary | null;
  event_id: string | null;
  /** Host-control alerts (source `policy`); absent from the others and from older APIs. */
  details?: AlertPolicyDetails | null;
}

/** The contract does not describe notes and history entries: rendered field by field. */
export type AlertNote = Record<string, unknown> & { body?: string };
export type AlertHistoryEntry = Record<string, unknown>;

/** One process of a RansomGuard attack group (`rg_processes`: `pid:start:image`). */
export interface RansomwareProcess {
  pid: number | null;
  start: number | null;
  image: string;
}

/** One rollback step (`rg_rollback_steps`: `step<TAB>path<TAB>result`). */
export interface RansomwareStep {
  step: string;
  path: string;
  result: string;
}

/** A `ransomware_response` (containment observed + rollback, agent contract ransomguard.md §4). */
export interface RansomwareResponse {
  event_id: string;
  at: string | null;
  result: string;
  succeeded: boolean;
  rollback: boolean;
  killed: number | null;
  restored: number | null;
  removed: number | null;
  conflicts: number | null;
  unrecoverable: number | null;
  restore_failed: number | null;
  sessions_dropped: number | null;
  kill_failed: string[];
  steps: RansomwareStep[];
  warnings: string[];
  blocked_ips: string[];
  block_failed: string[];
  /** Processes of the detection that had already exited when the response began (not kills); absent on older APIs. */
  gone?: number | null;
}

/** One kill report of the sensor (`RESPONSE:openedr.ransomguard`: `mortos=[…] recusados=[pid:motivo…]`). */
export interface RansomwareKill {
  event_id: string;
  at: string | null;
  action: string;
  mode: string;
  killed: number[];
  would_kill: number[];
  refused: { pid: number; reason: string }[];
  gone: number;
  truncated: boolean | null;
  /** Denied by the kernel before the kill (`contidos_no_kernel=[…]`, agent PR B); empty for older agents. */
  kernel_contained?: number[];
}

/** The receipt of `contain-ai-instance` (backend openedr/alerts.py `_containment`): `ordered` is the order, `done` the result. */
export interface ContainmentReceipt {
  stage: 'audit' | 'ordered' | 'done' | 'refused' | null;
  instance: string | null;
  detection_id: string | null;
  total: number | null;
  confirmed: number | null;
  spared: number | null;
  alive: number | null;
  complete: boolean | null;
}

/** The RansomGuard detection of an alert (`summary.ransomware`), updated by the later `ransomware_*` events. */
export interface RansomwareDetail {
  detection_id: string;
  group: string;
  mode: string;
  algorithms: string[];
  processes: RansomwareProcess[];
  files: string[];
  files_total: number;
  remote_clients: string[];
  reason: string;
  /** The honest state (backend alerts.ransom_assess). Alerts stored before it have no `containment` and their
   * `contained`/`rolled_back`/`responded` meant only that the agent asked for containment. */
  state:
    | "detected"
    | "containment_failed"
    | "containment_partial"
    | "contained"
    | "rolled_back"
    | "partially_rolled_back"
    | "irreversible"
    | "audit"
    | "suppressed"
    | "cleared"
    | "responded"
    | string;
  containment?: "audit" | "requested" | "failed" | "partial" | "contained" | string;
  recovery?: "none" | "rolled_back" | "partial" | "irreversible" | string;
  /** Short reasons of the state, in pt-BR. */
  why?: string[];
  lifecycle?: string;
  kills?: RansomwareKill[];
  killed_pids?: number[];
  gone?: number;
  kill_at?: string | null;
  last_activity_at?: string | null;
  activity_count?: number;
  system_destroyed?: number;
  /** Batches of the containment list received (agent PR B), never counted as activity. */
  containment_batches?: number;
  kernel_contained?: number[];
  /** The process that closed the trigger (the detection's `pid`). */
  actor?: { pid: number; start: number | null; image: string } | null;
  detected_at?: string | null;
  updates?: { kind: string; at: string | null; event_id: string }[];
  response?: RansomwareResponse | null;
  responses?: RansomwareResponse[];
}

export interface AlertDetail extends Alert {
  notes: AlertNote[];
  history: AlertHistoryEntry[];
  raw: unknown;
  /** Process, ancestry, user and target of a detection (contract deteccao-contexto); absent on older APIs. */
  context?: AlertContext | null;
  /** RansomGuard detection and its rollback result (agent contract ransomguard.md); only on ransomware alerts. */
  ransomware?: RansomwareDetail | null;
  /** Detection origin and the platform's current verdict for the file hash (W3.7). */
  reputation?: AlertReputation | null;
}

export interface AlertStats {
  by_severity: Partial<Record<Severity, number>>;
  by_status: Partial<Record<AlertStatus, number>>;
  open_total: number;
}

export interface AlertPatch {
  status?: AlertStatus;
  assignee_id?: string | null;
  /** Explicit unassignment (sent together with assignee_id: null). */
  unassign?: boolean;
  resolution?: string;
}

// ------------------------------------------------------------------ search

export type FilterOp =
  "eq" | "neq" | "contains" | "prefix" | "in" | "gt" | "lt" | "exists" | "cidr";

export interface SearchSchema {
  feeds: Record<
    string,
    { typed: boolean; fields: { name: string; type: string }[] }
  >;
}

export interface SearchFilter {
  field: string;
  op: FilterOp;
  value?: string | string[];
}

export interface SearchRequest {
  feed?: string;
  device_id?: string;
  from?: string;
  to?: string;
  filters?: SearchFilter[];
  text?: string;
  limit?: number;
  cursor?: string;
}

export interface EventRow {
  related_by?: "guid" | "pid" | "device";
  event_id: string;
  feed: string;
  device_id: string;
  hostname: string | null;
  observed_at: string | null;
  received_at: string | null;
  time_flag: string | null;
  columns: Record<string, string | null>;
}

export interface SearchResponse {
  items: EventRow[];
  next_cursor: string | null;
  took_ms: number;
}

export type IocType = "ip" | "domain" | "sha256" | "path" | "user";

export interface IocHit {
  device_id: string;
  hostname: string | null;
  feed: string;
  count: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface RelatedEvents {
  scopes?: ("guid" | "pid" | "device")[];
  truncated?: boolean;
  event: EventRow;
  related: EventRow[];
}

export interface Dashboard {
  devices: {
    total: number;
    online: number;
    isolated: number;
    by_state: Record<string, number>;
  };
  alerts: { open_by_severity: Partial<Record<Severity, number>> };
  ingest_24h: { feed: string; rows: number }[];
  /** Set when the data lake could not be queried (the rest of the dashboard still loads). */
  ingest_error?: string | null;
  generated_at?: string | null;
}

// ------------------------------------------------------------------ policies

export type PolicyVersionState =
  "draft" | "pending_approval" | "published" | "superseded" | "rejected";

// ------------------------------------------------------------------ administration

export interface Tenant {
  id: string;
  slug: string;
  name: string;
  created_at: string | null;
  disabled: boolean;
  disabled_at: string | null;
  disabled_reason: string | null;
  purged: boolean;
  /** Lowest role that must use MFA; null = optional for everyone. */
  mfa_min_role?: Role | null;
}

export interface EnrollmentToken {
  id: string;
  name: string;
  prefix: string;
  group: string | null;
  tags: Record<string, string> | null;
  max_uses: number | null;
  uses: number;
  allow_session_reauth: boolean;
  expires_at: string | null;
  revoked: boolean;
  created_at: string | null;
}

export interface EnrollmentTokenCreated extends EnrollmentToken {
  token: string;
}

export interface AuditEvent {
  id: number;
  at: string | null;
  actor_type: string | null;
  actor_id: string | null;
  /** The user's name when the actor is a user of the tenant. */
  actor_name?: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  outcome: string | null;
  ip: string | null;
  detail: Record<string, unknown> | null;
  hash: string | null;
}

export interface AuditVerify {
  ok: boolean;
  checked: number;
  first_bad_id: number | null;
}

export interface UpdatePackage {
  id: string;
  name: string;
  version: string;
  sequence: number;
  kind: "product" | "supplement" | string;
  path: string;
  sha256: string;
  size: number;
  uploaded_at: string | null;
}

export interface UpdateCatalog {
  id: string;
  status: string;
  sha256: string;
  iat: number | null;
  exp: number | null;
  kid: string | null;
  error: string | null;
  signed_at: string | null;
}
