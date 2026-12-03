import { api } from './client';
import type { Role } from './types';

/**
 * The tenant security settings (Configurações › Segurança; backend openedr/tenant_settings.py). Each one has a
 * secure default; `explicit` says an administrator chose the value (a stricter default never overrides it).
 */
export type TenantSettingKey = 'mfa_min_role' | 'session_idle_minutes' | 'session_max_hours' | 'enrollment_token_max_days';

export type SettingValue = Role | number | null;

export interface TenantSetting {
  key: TenantSettingKey;
  value: SettingValue;
  default: SettingValue;
  recommended: SettingValue;
  /** Allowed values, from the most to the least protective. */
  choices: SettingValue[];
  explicit: boolean;
  weaker_than_recommended: boolean;
  updated_at: string | null;
  updated_by: string | null;
}

/** What the installation enforces for every tenant (deploy/.env, data lake): read-only in the console. */
export interface ServerSettings {
  password_min_length: number;
  password_min_classes: number;
  login_max_failures: number;
  login_lockout_minutes: number;
  access_token_minutes: number;
  session_ceiling_hours: number;
  reputation_enabled: boolean;
  reputation_fleet_verdicts: boolean;
  reputation_fleet_min_devices: number;
  intel_enabled: boolean;
  push_enabled: boolean;
  tls_pins: number;
  agent_release_auto_promote: boolean;
  content_rings_auto: boolean;
  content_rollback_enabled: boolean;
  retention_days: { telemetry: number; detections: number; fim: number; audit_anchor: number };
}

export interface SettingsResponse {
  settings: TenantSetting[];
  server: ServerSettings;
}

export interface SettingsPatch {
  changes?: Partial<Record<TenantSettingKey, SettingValue>>;
  /** Back to the default (it then follows future defaults). */
  reset?: TenantSettingKey[];
  /** Required (10+ characters) when a change weakens a setting below the recommended value. */
  reason?: string;
}

export const settingsApi = {
  get: (signal?: AbortSignal) => api.get<SettingsResponse>('/api/settings', undefined, signal),
  patch: (body: SettingsPatch) => api.patch<SettingsResponse>('/api/settings', body),
};
