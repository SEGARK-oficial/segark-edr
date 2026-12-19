/**
 * Host controls of one device (docs/features/politicas-de-controle.md §3 and §5): the `deviceControl`,
 * `firewallPolicy`, `networkBlock` and `diskEncryption` keys of the device's status snapshot, and the BitLocker recovery
 * passwords the platform keeps.
 *
 * The gateway converts `"true"`/`"false"` to booleans and integers to numbers (§3); an older gateway keeps the
 * text, so every reader here accepts both.
 */
import { api, seg } from './client';

type Attr = string | number | boolean | null | undefined;

export interface DeviceControlStatus {
  platform?: string;
  rev?: string;
  mode?: string;
  running?: Attr;
  stale?: Attr;
  tamper?: string;
  state?: string;
  enforceable?: string;
  auditOnly?: string;
  conflicts?: Attr;
  blocked?: Attr;
  readOnly?: Attr;
  errors?: Attr;
  layer?: string;
  policyVersion?: Attr;
  policyError?: string;
  lastError?: string;
  /** Linux: devices seen and devices with a restriction imposed. */
  devices?: Attr;
  enforced?: Attr;
  updatedAt?: Attr;
  [key: string]: unknown;
}

export interface FirewallHit {
  rule: string;
  packets: Attr;
}

export interface FirewallPolicyStatus {
  state?: string;
  mode?: string;
  rev?: string;
  applied?: Attr;
  unsupported?: Attr;
  unsupportedRules?: string;
  overridden?: Attr;
  /** Linux: a count; Windows: the conflicting tokens ("gpo,…"). */
  conflicts?: Attr;
  reimposed?: Attr;
  pending?: Attr;
  hasError?: Attr;
  lastError?: string;
  wouldBlock?: Attr;
  blocked?: Attr;
  countersSince?: Attr;
  updatedAt?: Attr;
  stale?: Attr;
  tamper?: string;
  hits?: FirewallHit[];
  /** The gateway keeps at most 64 children. */
  hitsTruncated?: Attr;
  [key: string]: unknown;
}

/** One of the newest blocks the agent keeps (`recent`, at most 16). */
export interface NetworkBlockRecent {
  ip?: string;
  /** `dynamic` (detection), `domain`, `console` or `other`. */
  origin?: string;
  source?: string;
  expiresAt?: Attr;
  detection?: string;
  [key: string]: unknown;
}

/** The `networkBlock` key of the status: the "Bloqueio de rede" policy and what the agent did with it. */
export interface NetworkBlockStatus {
  state?: string;
  mode?: string;
  dynamicMode?: string;
  rev?: string;
  addresses?: Attr;
  domains?: Attr;
  expired?: Attr;
  overridden?: Attr;
  dynamic?: Attr;
  resolved?: Attr;
  reimposed?: Attr;
  /** Windows only (WFP filters; ranges are only reported in audit). */
  filters?: Attr;
  audited?: Attr;
  /** Ids of the policy entries the agent ignored because they touch protected networks (list or comma text). */
  overriddenEntries?: string[] | string;
  blockedPolicy?: Attr;
  blockedDynamic?: Attr;
  blockedDomain?: Attr;
  wouldBlockPolicy?: Attr;
  wouldBlockDynamic?: Attr;
  wouldBlockDomain?: Attr;
  /** Dynamic requests refused, by reason. */
  refused?: Record<string, Attr>;
  countersSince?: Attr;
  updatedAt?: Attr;
  lastError?: string;
  /** What the agent runs from the console (`block`, `unblock`); a list or comma text. */
  consoleActions?: string[] | string;
  recent?: NetworkBlockRecent[];
  recentTruncated?: Attr;
  [key: string]: unknown;
}

export interface DiskVolume {
  id?: string;
  mount?: string;
  kind?: string;
  protection?: string;
  conversion?: string;
  percent?: Attr;
  method?: string;
  protectors?: string;
  state?: string;
  reason?: string;
  blocked?: string;
  pending?: string;
  error?: string;
  /** The agent's attribute (what the gateway keeps); `escrowConfirmed` was the first draft of the contract. */
  escrowed?: Attr;
  escrowConfirmed?: Attr;
  /** Comma-separated ids of the numerical-password protectors. */
  recoveryKeyIds?: string;
  /** With a `boot_config_*` reason: what the agent's BCD read found, or its error. */
  bootDetail?: string;
  [key: string]: unknown;
}

export interface DiskEncryptionStatus {
  platform?: string;
  rev?: string;
  mode?: string;
  effectiveMode?: string;
  state?: string;
  expected?: string;
  compliant?: Attr;
  capability?: string;
  tpm?: string;
  managedBy?: string;
  gpoConflict?: string;
  thirdPartyFde?: string;
  escrowVerify?: string;
  escrowVerifiedAt?: Attr;
  rebootPending?: Attr;
  error?: string;
  reason?: string;
  policyError?: string;
  stale?: Attr;
  tamper?: string;
  /** Linux posture. */
  osEncrypted?: Attr;
  osProtector?: string;
  dataVolumes?: Attr;
  dataEncrypted?: Attr;
  luksVolumes?: Attr;
  luksClosed?: Attr;
  volumes?: DiskVolume[];
  volumesTruncated?: Attr;
  [key: string]: unknown;
}

export type RecoveryKeyState = 'active' | 'superseded' | 'revealed';

/** One recovery password the platform keeps (never the secret itself). */
export interface RecoveryKey {
  id: string;
  volume_id: string;
  mount: string | null;
  protector_id: string;
  /** The 8 characters the Windows recovery screen shows ("ID da chave"); absent from older APIs. */
  key_id?: string | null;
  created_at: string | null;
  escrowed_at?: string | null;
  state: RecoveryKeyState | string;
  superseded_at?: string | null;
  revealed_at: string | null;
  revealed_by: { id: string; username: string | null } | string | null;
  /** Tenant-wide search only. */
  device_id?: string;
  device_hostname?: string | null;
}

export interface RevealResult {
  recovery_password: string;
  /** The `RotateRecoveryKey` action queued after the reveal (policy `recovery.rotate_after_use`), or null. */
  rotation_action_id?: string | null;
}

export const RECOVERY_KEY_STATE_LABEL: Record<string, string> = {
  active: 'Ativa',
  superseded: 'Substituída',
  revealed: 'Revelada',
};

function items<T>(body: T[] | { items: T[] }): T[] {
  return Array.isArray(body) ? body : body.items;
}

export const hostControlsApi = {
  recoveryKeys: async (deviceId: string, signal?: AbortSignal) =>
    items(
      await api.get<RecoveryKey[] | { items: RecoveryKey[] }>(
        `/api/devices/${seg(deviceId)}/recovery-keys`,
        undefined,
        signal,
      ),
    ),
  /** Tenant-wide search by the 8-character key ID of the recovery screen (responder+). */
  searchRecoveryKeys: async (keyId: string, signal?: AbortSignal) =>
    items(await api.get<RecoveryKey[] | { items: RecoveryKey[] }>('/api/recovery-keys', { key_id: keyId }, signal)),
  /** Admin, account with MFA, a fresh TOTP code and the reason; audited, marks the key `revealed`. */
  revealRecoveryKey: (deviceId: string, keyId: string, body: { reason: string; code: string }) =>
    api.post<RevealResult>(
      `/api/devices/${seg(deviceId)}/recovery-keys/${seg(keyId)}/reveal`,
      body,
    ),
};

// ------------------------------------------------------------------ attribute readers

/** `true`/`"true"` → true, `false`/`"false"` → false, anything else → null. */
export function flag(value: unknown): boolean | null {
  if (value === true || value === 'true' || value === '1' || value === 1) return true;
  if (value === false || value === 'false' || value === '0' || value === 0) return false;
  return null;
}

/** A number or a numeric text → number; otherwise null. */
export function num(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '' && Number.isFinite(Number(value))) return Number(value);
  return null;
}

/**
 * `updatedAt`/`countersSince`: Unix seconds (number or text) or an ISO time, as `<Time>` takes them (a number is
 * seconds there too). Before, the seconds went multiplied by 1000 and a numeric time showed a year near 58000.
 */
export function when(value: unknown): string | number | null {
  const n = num(value);
  if (n !== null) return n > 0 ? n : null;
  return typeof value === 'string' && value ? value : null;
}

/** The snapshot key as an object, or null when the agent did not report it. */
export function section<T>(status: Record<string, unknown> | null | undefined, key: string): T | null {
  const value = status?.[key];
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as T) : null;
}
