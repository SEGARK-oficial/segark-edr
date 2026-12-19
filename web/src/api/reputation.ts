import { api, seg, type Query } from './client';
import type { AlertStatus, Severity } from './types';

/** File reputation (W3.7): administrator hash lists and the verdict the cloud lookup answers
 * (docs/features/reputation.md; agent contract CONTRATO_BACKEND_v1.md §7.3–§7.6). */

export type HashList = 'block' | 'allow';
export type HashEntryState = 'active' | 'pending_approval' | 'rejected' | 'removed';
export type VerdictStatus = 'known' | 'clean' | 'unknown';
export type VerdictCategory = 'malware' | 'pua' | 'clean' | 'unknown';
export type VerdictSource = 'hash_list' | 'intel_feed' | 'fleet' | 'intel' | 'none';
export type ScoreBand = 'malware' | 'pua' | 'unclassified' | 'silent' | 'trusted' | 'allowed' | 'unknown';

export interface UserRef {
  id: string;
  username: string | null;
}

export interface HashEntry {
  id: string;
  sha256: string;
  list: HashList;
  score: number;
  name: string | null;
  comment: string;
  state: HashEntryState;
  /** Active and not expired: what the platform answers and compiles right now. */
  effective: boolean;
  expired: boolean;
  expires_at: string | null;
  created_by: UserRef | null;
  created_at: string | null;
  updated_at: string | null;
  approved_by: UserRef | null;
  approved_at: string | null;
  rejected_by: UserRef | null;
  rejected_at: string | null;
  reject_reason: string | null;
  removed_by: UserRef | null;
  removed_at: string | null;
  /** Where an allow entry applies ("Restaurar e permitir" chooses it; the page adds `tenant` entries). */
  scope?: 'tenant' | 'group' | 'device';
  /** The group's name or the device's id (null for `tenant`). */
  scope_target?: string | null;
  scope_hostname?: string | null;
  /** Also in the signed exclusions (allowlists.sha256_allow) of the devices of the scope, not only the cloud lookup. */
  policy_allow?: boolean;
  /** The quarantined file it came from. */
  quarantine_id?: string | null;
  source_device_id?: string | null;
}

export interface HashEntryChange extends HashEntry {
  devices_changed?: number;
  approval_required?: boolean;
}

export interface HashListCounts {
  block: number;
  allow: number;
  pending: number;
}

export interface HashListPage {
  items: HashEntry[];
  next_cursor: string | null;
  counts?: HashListCounts;
}

export interface HashListQuery extends Query {
  list?: HashList | '';
  /** Comma-separated states; empty string = every state. */
  state?: string;
  q?: string;
  limit?: number;
  cursor?: string;
}

export interface HashEntryCreate {
  sha256: string;
  list: HashList;
  score?: number;
  name?: string;
  comment: string;
  expires_at?: string | null;
}

export interface HashEntryPatch {
  name?: string | null;
  comment?: string;
  score?: number;
  expires_at?: string | null;
}

export interface Verdict {
  status: VerdictStatus;
  score: number;
  name: string | null;
  category: VerdictCategory;
  suppression: 'none' | 'manual' | 'auto';
  ttl: number;
  source: VerdictSource;
  /** Epoch seconds (contract §7.3). */
  first_seen?: number | null;
  last_seen?: number | null;
  prevalence?: number | null;
  /** `source: 'intel_feed'`: whether the answer is the prevention one (10/25) or only the alert (40). */
  feed_prevention?: boolean;
}

export interface VerdictAlert {
  id: string;
  title: string;
  severity: Severity;
  status: AlertStatus;
  source: string;
  device_id: string;
  hostname: string | null;
  last_seen: string | null;
  threat_source?: string | null;
  threat_name?: string | null;
}

/** An engine detection of the file that the cloud blinded on an agent (`av_events` `silent_detection`). */
export interface BlindedDetection {
  observed_at: string | null;
  device_id: string;
  hostname: string | null;
  /** `silent`: a score >= 70 or a suppression silenced it; `voided`: a score >= 90 annulled it. */
  result: string;
  reputation_score: number | null;
  threat_name: string;
  threat_source: string;
  rule_id: string;
  trigger: string;
  scan_type: string;
}

/** Counts per result and the newest items; `available: false` while the data lake is down. */
export interface BlindedDetections {
  available: boolean;
  silent: number | null;
  voided: number | null;
  items: BlindedDetection[];
}

export interface BlindedSummary {
  available: boolean;
  days: number;
  silent: number | null;
  voided: number | null;
  files: number | null;
  devices: number | null;
}

export interface VerdictResponse {
  sha256: string;
  enabled: boolean;
  verdict: Verdict;
  band: ScoreBand;
  entry: HashEntry | null;
  entries: HashEntry[];
  policy_allow: { id: string; name: string }[];
  alerts: VerdictAlert[];
  alert_total: number;
  silenced?: BlindedDetections;
  /** The hash's entry in the SEGARK global feed (SEGARK Labs phase 2, C10), null when it has none. */
  intel_feed?: IntelFeedEntryView | null;
}

export interface IntelFeedEntryView {
  verdict: 'malware' | 'pua';
  name: string | null;
  labs_score: number;
  score_version: string;
  version: number;
  published_at: string | null;
  expires_at: string | null;
  active: boolean;
  /** The feed is applied, not suspended and its last package still valid. */
  prevention_available: boolean;
  prevention_score: number;
  alert_score: number;
  /** The tenant's threat protection policies that apply the feed in prevention. */
  prevention_policies: { id: string; name: string }[];
}

/** `GET /api/reputation/intel-feed`: the package the installation applied and its last check. */
export interface IntelFeedStatus {
  enabled: boolean;
  /** `dist`: downloaded from the distribution server every `interval_s`; `import`: `openedr intel import` only. */
  mode: 'dist' | 'import';
  server: string | null;
  configured_ring: string;
  trusted_keys: number;
  interval_s: number;
  applied: boolean;
  ring: string | null;
  seq: number | null;
  snapshot_seq: number | null;
  kind: 'snapshot' | 'delta' | null;
  key_id: string | null;
  suspended: boolean;
  issued_at: string | null;
  expires_at: string | null;
  expired: boolean;
  age_s: number | null;
  applied_at: string | null;
  source: 'dist' | 'import' | null;
  entries: number;
  prevention_available: boolean;
  last_checked_at: string | null;
  last_outcome: string | null;
  last_error: string | null;
  last_error_at: string | null;
  failures: number;
}

/** §7.6 columns of the detections feed, as stored in the alert summary ('' when absent). */
export interface ReputationOrigin {
  threat_source?: string | null;
  threat_type?: string | null;
  rule_id?: string | null;
  reputation_score?: string | number | null;
  reputation_origin?: string | null;
  engine_generation?: string | null;
  scan_type?: string | null;
}

export interface AlertReputation {
  origin: ReputationOrigin;
  silent?: boolean;
  sha256: string | null;
  current: (Verdict & { band?: ScoreBand }) | null;
  entry: HashEntry | null;
  /** Detect-only detection (nothing killed, blocked or quarantined) and why; null otherwise. */
  detect_only?: 'system_path' | 'circuit_open' | null;
  /** The agent's reputation breaker opened (`av_events` `reputation_circuit_open`). */
  circuit_open?: boolean;
}

export const SHA256_RE = /^[0-9a-f]{64}$/;

/** "Anulada pela nuvem (escore 95)", "Silenciada (escore 75)". */
export function blindedText(result: string, score: number | null | undefined): string {
  const name = result === 'voided' ? 'Anulada pela nuvem' : result === 'silent' ? 'Silenciada' : result || 'Cegada';
  return score === null || score === undefined ? name : `${name} (escore ${score})`;
}

/** Lower-cased and trimmed, as the platform stores it. */
export function normaliseSha256(value: string): string {
  return value.trim().toLowerCase();
}

/** Score scale of the contract (§7.3), the same as the reference's REP_* constants. */
export function scoreBand(score: number | null | undefined): ScoreBand {
  if (score === null || score === undefined || Number.isNaN(score) || score < 0) return 'unknown';
  if (score >= 100) return 'allowed';
  if (score >= 90) return 'trusted';
  if (score >= 70) return 'silent';
  if (score >= 30) return 'unclassified';
  if (score >= 20) return 'pua';
  return 'malware';
}

export const reputationApi = {
  list: (query: HashListQuery, signal?: AbortSignal) => api.get<HashListPage>('/api/reputation/hashes', query, signal),
  create: (body: HashEntryCreate) => api.post<HashEntryChange>('/api/reputation/hashes', body),
  patch: (id: string, body: HashEntryPatch) => api.patch<HashEntryChange>(`/api/reputation/hashes/${seg(id)}`, body),
  remove: (id: string) => api.delete<HashEntryChange>(`/api/reputation/hashes/${seg(id)}`),
  approve: (id: string) => api.post<HashEntryChange>(`/api/reputation/hashes/${seg(id)}/approve`),
  reject: (id: string, reason?: string) =>
    api.post<HashEntryChange>(`/api/reputation/hashes/${seg(id)}/reject`, reason ? { reason } : {}),
  verdict: (sha256: string, signal?: AbortSignal) =>
    api.get<VerdictResponse>('/api/reputation/verdict', { sha256 }, signal),
  silenced: (signal?: AbortSignal) => api.get<BlindedSummary>('/api/reputation/silenced', {}, signal),
  intelFeed: (signal?: AbortSignal) => api.get<IntelFeedStatus>('/api/reputation/intel-feed', {}, signal),
};
