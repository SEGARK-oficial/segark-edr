import { api } from './client';

/**
 * The installation's SEGARK license (Administração › Licença; backend openedr/licensing.py). The token is
 * write-only: no answer carries it, only kid, jti and a fingerprint.
 */

export type LicenseState = 'none' | 'valid' | 'grace' | 'expired' | 'invalid';
export type LicenseUsage = 'ok' | 'warning' | 'critical';
/** What the console banner says (backend licensing.status): null when all is well. */
export type LicenseBanner =
  | 'absent'
  | 'invalid'
  | 'expired'
  | 'clock'
  | 'bound_elsewhere'
  | 'other_product'
  | 'over_limit'
  | 'grace'
  | null;

/** The visible admission states (backend openedr/seats.py STATES): what a NEW endpoint meets. Enrolled agents are
 *  protected in every one of them. */
export type AdmissionState = 'open' | 'full' | 'grace' | 'paused' | 'unavailable';
/** Why the capacity is what it is (seats.Capacity.cause). */
export type SeatCause =
  | 'ok'
  | 'absent'
  | 'invalid'
  | 'expired'
  | 'other_product'
  | 'ambiguous'
  | 'seats_missing'
  | 'clock'
  | 'bound_elsewhere';
export type SeatMode = 'observe' | 'enforce';

export interface SeatEnforcement {
  /** The stored switch. */
  mode: SeatMode;
  /** What applies now (observe turns into enforce at ``enforce_from``). */
  effective: SeatMode;
  enforce_from: string | null;
  days_until_enforce: number | null;
  cohort: 'legacy' | 'new';
  baseline_devices: number | null;
  baseline_at: string | null;
  would_refuse_total: number;
  would_refuse_last_at: string | null;
  refused_total: number;
  refused_last_at: string | null;
}

export interface SeatView {
  /** Seats in use: active (online or offline, deregister-pending included) and blocked devices, all tenants. */
  used: number;
  /** The count before seat admission existed (active only), shown next to the new one in observe mode. */
  used_before_0046: number;
  blocked: number;
  deregister_pending: number;
  seats: number;
  remaining: number;
  over_by: number;
  license_kind: string | null;
  cause: SeatCause;
  reissue_recommended: boolean;
  admission: {
    state: AdmissionState;
    verdict: 'admit' | 'seat_limit' | 'license_required' | 'unavailable';
    new_enrollment: string;
    /** True when a new enrollment is refused right now (enforce mode and the verdict is not admit). */
    refuses_now: boolean;
    /** True when it WOULD be refused (observe mode shows this and refuses nothing). */
    would_refuse: boolean;
  };
  states: { id: AdmissionState; new_enrollment: string; fleet: string; current: boolean }[];
  enforcement: SeatEnforcement;
}

export interface LicenseSync {
  allowed: boolean;
  enabled: boolean;
  default_enabled: boolean;
  running: boolean;
  next_at: string | null;
  validated_at: string | null;
  sent_at: string | null;
  pending_seq: number | null;
  error: string | null;
  overdue: boolean;
}

export interface LicenseStatus {
  sync?: LicenseSync;
  state: LicenseState;
  /** Why the stored license does not verify (state invalid): absent, unknown_kid, invalid… */
  error: string | null;
  /** "free" without a license. */
  plan: string;
  subject: string | null;
  features: string[];
  /** Agents covered now: the license's seats (never below the free tier) or the free tier. */
  seats: number;
  license_seats: number | null;
  free_seats: number;
  used: number;
  usage: LicenseUsage;
  over_limit: boolean;
  over_limit_since: string | null;
  max_organizations: number | null;
  kid: string | null;
  jti: string | null;
  fingerprint: string | null;
  issued_at: string | null;
  expires_at: string | null;
  grace_days: number | null;
  grace_until: string | null;
  /** Until expiry (valid) or until the end of the grace period (grace). */
  days_left: number | null;
  installed_at: string | null;
  installed_by: string | null;
  /** deploy/.env tokens take precedence over the stored license. */
  env_tokens: { release_index: boolean; intel: boolean };
  /** Something for an administrator to act on: no license, over the limit, grace, expired or invalid. */
  attention: boolean;
  banner: LicenseBanner;
  /** A valid (or in-grace) license is installed. Without one there is no agent allowance and no new agent
   *  downloads; enrolled agents keep protecting. */
  licensed: boolean;
  /** Where to create the SEGARK account and get the free license (up to 50 agents). */
  signup_url: string;
  /** Seat admission: occupancy, capacity, the admission state and the observe/enforce switch. */
  seat: SeatView;
  /** Phase 2 (docs/licensing-contract-v2.md). Optional: an older API does not send them. */
  installation?: InstallationView;
  maintenance?: MaintenanceView;
  content?: ContentView;
  license_version?: number | null;
  rev?: number | null;
  usage_reports?: number;
}

/** The installation identity (contract §3): public data only; the private key never leaves the platform. */
export type InstallationView =
  | { ready: false }
  | { ready: true; install_id: string; install_pubkey: string; fingerprint: string; created_at: string };

/** The maintenance credential (contract §4): the support window, never the token. */
export interface MaintenanceView {
  present: boolean;
  state: 'none' | 'valid' | 'expired';
  valid: boolean;
  kid?: string;
  jti?: string;
  subject?: string;
  scope?: string[];
  issued_at?: string;
  window_ends_at?: string;
  days_left?: number;
  published_until?: string;
  fingerprint?: string;
  installed_at?: string | null;
}

/** How fresh the content is and how the release sync is doing. */
export interface ContentView {
  updated_at: string | null;
  age_days: number | null;
  last_outcome: string | null;
  last_error: string | null;
  last_finished_at?: string | null;
  failures: number;
}

/** A signed document (request or usage report): ``payload`` is what the operator reads, ``sig`` its Ed25519 signature. */
export interface SignedDocument<P> {
  payload: P;
  sig: string;
}

export interface OfflineRequest {
  v: number;
  kind: 'segark-edr-request';
  install_id: string;
  install_pubkey: string;
  created_at: string;
  nonce: string;
  platform_version: string;
  current_license_jti: string | null;
  seats_in_use: number;
}

export interface UsageGap {
  from: string;
  to: string;
  reason: 'restore' | 'clock' | 'missing';
}

export interface UsageReportPayload {
  v: number;
  kind: 'segark-edr-usage';
  install_id: string;
  license_jti: string;
  seq: number;
  period_start: string;
  period_end: string;
  seats_start: number;
  seats_end: number;
  peak_concurrent: number;
  admissions: number;
  retirements: number;
  refusals: number;
  gaps: UsageGap[];
}

export interface UsageReportRow {
  seq: number;
  period_start: string;
  period_end: string;
  created_at: string;
}

/** One side of the bundle diff. */
export interface BundleLicenseSide {
  present: boolean;
  jti?: string | null;
  plan?: string;
  seats?: number;
  rev?: number | null;
  state?: string;
  expires_at?: string;
  grace_until?: string | null;
  version?: number;
}

export interface BundleMaintenanceSide {
  present: boolean;
  jti?: string;
  state?: string;
  window_ends_at?: string;
  published_until?: string;
  scope?: string[];
}

/** What importing a bundle would change (backend openedr/license_bundle.py plan). */
export interface BundleDiff {
  license: { before: BundleLicenseSide; after: BundleLicenseSide };
  maintenance: { before: BundleMaintenanceSide; after: BundleMaintenanceSide };
  seats_in_use: number;
  keys_added: string[];
  keys_ignored: { kid: string; reason: string }[];
  warnings: ('seats_below_use' | 'license_in_grace' | 'no_maintenance_credential')[];
  changed: { seats: boolean; validity: boolean; maintenance_window: boolean; rev: boolean };
}

export interface ReleaseBundleResult {
  outcome: 'ok' | 'partial' | 'error' | 'busy';
  error: string | null;
  counts: Record<string, number>;
  imported: Record<string, string>[];
  rejections: { release: string; asset: string; reason: string }[];
}

export interface LicensePreview {
  state: 'valid' | 'grace';
  plan: string;
  subject: string;
  features: string[];
  license_seats: number | null;
  seats: number;
  license_kind: string;
  reissue_recommended: boolean;
  max_organizations: number | null;
  kid: string;
  jti: string | null;
  fingerprint: string;
  issued_at: string | null;
  expires_at: string;
  grace_days: number;
  grace_until: string | null;
}

export const licenseApi = {
  status: (signal?: AbortSignal) => api.get<LicenseStatus>('/api/license', {}, signal),
  preview: (token: string) =>
    api.request<{ preview: LicensePreview }>('PUT', '/api/license', { body: { token }, query: { dry_run: true } }),
  install: (token: string, syncEnabled?: boolean) =>
    api.request<LicenseStatus>('PUT', '/api/license', { body: { token, sync_enabled: syncEnabled } }),
  setSync: (enabled: boolean) => api.request<LicenseStatus>('PUT', '/api/license/sync', { body: { enabled } }),
  remove: () => api.delete<LicenseStatus>('/api/license'),
  /** The seat-admission switch. ``observe`` with a date schedules the switch; ``observe`` alone is the rollback. */
  /** Postpone the end of the observation window by ``days`` (audited). */
  postpone: (days: number) => api.post<LicenseStatus>('/api/license/enforcement/postpone', { days }),
  /** The signed offline request: shown in full, then downloaded by the operator. Nothing is sent. */
  request: () => api.post<SignedDocument<OfflineRequest>>('/api/license/request'),
  /** ``segark-edr-bundle.json``: ``dryRun`` verifies it and answers the diff; without it the bundle is imported. */
  previewBundle: (bundle: string) =>
    api.request<{ preview: BundleDiff }>('POST', '/api/license/bundle', { body: { bundle }, query: { dry_run: true } }),
  importBundle: (bundle: string) =>
    api.request<{ imported: BundleDiff; license: LicenseStatus }>('POST', '/api/license/bundle', { body: { bundle } }),
  previewMaintenance: (token: string) =>
    api.request<{ preview: { kid: string; jti: string; scope: string[]; window_ends_at: string; published_until: string } }>(
      'PUT',
      '/api/license/maintenance',
      { body: { token }, query: { dry_run: true } },
    ),
  installMaintenance: (token: string) => api.request<LicenseStatus>('PUT', '/api/license/maintenance', { body: { token } }),
  removeMaintenance: () => api.delete<LicenseStatus>('/api/license/maintenance'),
  usagePreview: (gaps: UsageGap[]) =>
    api.post<{ payload: UsageReportPayload }>('/api/license/usage-report/preview', { gaps }),
  usageGenerate: (gaps: UsageGap[]) => api.post<SignedDocument<UsageReportPayload>>('/api/license/usage-report', { gaps }),
  usageList: () => api.get<{ reports: UsageReportRow[] }>('/api/license/usage-reports'),
  usageFetch: (seq: number) => api.get<SignedDocument<UsageReportPayload>>(`/api/license/usage-reports/${seq}`),
  /** Air-gap: a ``/v1/bundle/<track>/<release-id>.tar`` file, verified like a connected run. */
  importReleaseBundle: (file: File) => {
    const form = new FormData();
    form.append('file', file);
    return api.request<ReleaseBundleResult>('POST', '/api/agent-releases/bundle', { form });
  },
  setEnforcement: (mode: SeatMode, enforceFrom?: string | null) =>
    api.request<LicenseStatus>('PUT', '/api/license/enforcement', {
      body: enforceFrom ? { mode, enforce_from: enforceFrom } : { mode },
    }),
};
