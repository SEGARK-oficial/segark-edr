/**
 * Fleet views of the host controls (backend `routes_device_control.py` and `routes_disk_encryption.py`):
 * the USB and peripherals seen on the hosts, their events, and the disk encryption state of every active device.
 */
import { api } from './client';
import type { DeviceType, Platform } from './policies';

// ------------------------------------------------------------------ device control

/** The result of a peripheral event, in the console's words (the agent's events folded). */
export type PeripheralResult = 'blocked' | 'read_only' | 'audit' | 'not_enforced' | 'allowed' | 'requested';

export interface Peripheral {
  /** `usb:<vid>:<pid>:<serial>` or `inst:<instance id>`: the identity the events filter by. */
  key: string;
  vid: string | null;
  pid: string | null;
  serial: string | null;
  instance_id: string | null;
  name: string | null;
  category: string | null;
  platforms: Platform[];
  /** Distinct hosts that saw it in the window. */
  hosts: number;
  events: number;
  blocked: number;
  read_only: number;
  audit: number;
  /** Would block or set read-only in enforce mode, but the agent could not (a layer that failed, a system disk). */
  not_enforced: number;
  allowed: number;
  requested: number;
  /** The latest decisive result; empty when the device only arrived (a Windows `connected` is not a decision). */
  last_result: PeripheralResult | '' | null;
  last_seen: string | null;
  last_device_id: string | null;
  last_hostname: string | null;
  last_user: string | null;
}

export interface PeripheralInventory {
  items: Peripheral[];
  from: string;
  to: string;
  /** More peripherals than the page holds. */
  truncated: boolean;
}

export interface PeripheralEvent {
  observed_at: string;
  device_id: string;
  hostname: string | null;
  platform: Platform;
  event: string;
  /** Empty for a Windows arrival (`connected`), which is not a decision. */
  result: PeripheralResult | '';
  category: string | null;
  vid: string | null;
  pid: string | null;
  serial: string | null;
  instance_id: string | null;
  name: string | null;
  user: string | null;
  exception_id: string | null;
  access: string | null;
  mode: string | null;
  policy_rev: string | null;
  /** Where the agent enforced (Windows `device_layer`, Linux `layer`) and, on Linux, why it could not. */
  layer: string | null;
  reason: string | null;
  key: string;
}

/** The longest window the event store answers for (the search's limit). */
export const PERIPHERAL_MAX_DAYS = 31;

export const deviceControlApi = {
  devices: (
    query: { days?: number; q?: string; category?: string; device_id?: string; limit?: number },
    signal?: AbortSignal,
  ) => api.get<PeripheralInventory>('/api/device-control/devices', query, signal),
  events: (
    query: { days?: number; device_id?: string; key?: string; result?: PeripheralResult; limit?: number; cursor?: string },
    signal?: AbortSignal,
  ) => api.get<{ items: PeripheralEvent[]; next_cursor: string | null }>('/api/device-control/events', query, signal),
};

// ------------------------------------------------------------------ disk encryption

export type EncryptionState = 'protected' | 'pending' | 'unprotected' | 'not_supported' | 'not_reported';
/** A state, or `attention` (an error, a key not kept, a stale agent…, whatever the state). */
export type EncryptionFilter = EncryptionState | 'attention';

export interface EncryptionVolume {
  mount: string | null;
  kind: string | null;
  protection: string | null;
  conversion: string | null;
  percent: number | null;
  escrowed: boolean | null;
  /** Why the agent does not act on the volume (e.g. `boot_config_unknown`); `blocked` is the last stop. */
  reason?: string | null;
  blocked?: string | null;
  /** With `boot_config_*`: what the agent's BCD read found, or its error (`bootDetail`). */
  boot_detail?: string | null;
}

export interface EncryptionDevice {
  device_id: string;
  hostname: string;
  os: string | null;
  os_name: string | null;
  device_type: DeviceType;
  online: boolean;
  last_status_at: string | null;
  state: EncryptionState;
  attention: boolean;
  /**
   * `error`, `policy_error`, `escrow_error`, `escrow_missing`, `boot_config_locate`, `boot_config_unknown`, `stale`,
   * `tamper`, `reboot_pending`.
   */
  reasons: string[];
  mode: string | null;
  compliant: boolean | null;
  tpm: string | null;
  managed_by: string | null;
  escrow_verify: string | null;
  reboot_pending: boolean | null;
  error: string | null;
  policy_error: string | null;
  volumes: EncryptionVolume[];
  /** Active recovery passwords the platform keeps for the device (never the secret). */
  recovery_keys: number;
}

export interface EncryptionSummary {
  total: number;
  protected: number;
  pending: number;
  unprotected: number;
  not_supported: number;
  not_reported: number;
  attention: number;
  escrow_missing: number;
}

export interface EncryptionFleet {
  /** Counted with the same predicates as the `state` filter, over the other filters (not the state). */
  summary: EncryptionSummary;
  items: EncryptionDevice[];
  next_cursor: string | null;
}

export const diskEncryptionApi = {
  devices: (
    query: {
      state?: EncryptionFilter;
      device_type?: DeviceType;
      os?: Platform;
      q?: string;
      limit?: number;
      cursor?: string;
    },
    signal?: AbortSignal,
  ) => api.get<EncryptionFleet>('/api/disk-encryption/devices', query, signal),
};
