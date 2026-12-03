import { api } from './client';
import type { ReleaseChannel } from './install';
import type { RingGate } from './updates';

/**
 * Fleet updates (backend `openedr/api/routes_fleet.py`, docs/features/fleet-updates.md): per release ring and
 * platform, what the ring offers and where the tenant's endpoints stand against it. Every role of the tenant reads it.
 *
 * Three sources, never merged: what the ring OFFERS (`release`, `held`), what the endpoints REPORT (`states`,
 * `failing`, `staged`, `deferred`, `modes`) and whether they talk at all (`silent`).
 */

export type FleetState = 'current' | 'outdated' | 'ahead' | 'unknown';

export interface FleetCounts {
  /** Active devices of the tenant in this cell. */
  devices: number;
  /** Against the version the ring offers: on it, behind it, ahead of it (after a rollback), or not reported. */
  states: Record<FleetState, number>;
  /** Update check bad (never checked, no success for 72 h, failing): counted inside `states.outdated`. */
  failing: number;
  /** A version downloaded and waiting to be installed (`pendingVersion`). */
  staged: number;
  /** Why the last run left the product alone: the host's local window, the policy's schedule, or a pause. */
  deferred: { window: number; scheduled: number; paused: number };
  /** How the endpoints are told to update (`productMode`); `unreported`: an agent that does not say. */
  modes: { auto: number; scheduled: number; paused: number; unreported: number };
  /** Not in contact within the presence window (or silenced). */
  silent: number;
  /** Assigned to the ring but reading another catalog (an agent before the ring contract). */
  not_following: number;
  last_reported_at: string | null;
}

export interface FleetTarget extends FleetCounts {
  target: string;
  os: 'linux' | 'windows';
  release: { id: string; version: string; channel: ReleaseChannel } | null;
  since: string | null;
  pinned: boolean;
  downgrade_until: string | null;
  /** awaiting_promotion | gate_blocked | empty_ring | pinned_missing | awaiting_base */
  notes: string[];
  /** The candidate waiting in the previous ring and what holds it (host counts only for platform administrators). */
  held: RingGate | null;
}

export interface FleetRing extends FleetCounts {
  name: string;
  position: number;
  is_default: boolean;
  description: string | null;
  soak_hours: number;
  min_healthy_pct: number;
  auto_progress: boolean;
  /** The tenant's groups assigned to the ring. */
  groups: string[];
  targets: FleetTarget[];
}

export interface FleetUpdates {
  generated_at: string;
  default: string;
  rings: FleetRing[];
  totals: FleetCounts;
}

export const fleetApi = {
  get: (signal?: AbortSignal) => api.get<FleetUpdates>('/api/updates/fleet', undefined, signal),
};

export const TARGET_LABEL: Record<string, string> = {
  x86_64: 'Linux x86_64',
  aarch64: 'Linux aarch64',
  'windows-x86_64': 'Windows x86_64',
};

/**
 * The device list holding exactly the hosts a count of the fleet view counted: active hosts (the view counts no
 * other), of a ring and a release target (the architecture, not only the OS), in one state. `failing` and `outdated`
 * never overlap: a failing host counts inside outdated on the API, so "atrás" asks for the ones whose check is fine.
 */
export function fleetDevicesHref(filters: {
  ring?: string;
  target?: string;
  update?: FleetState | 'failing';
  online?: 'false';
}): string {
  const p = new URLSearchParams();
  p.set('state', 'active');
  if (filters.ring) p.set('ring', filters.ring);
  if (filters.target) p.set('target', filters.target);
  if (filters.update === 'failing') p.set('update_check', 'bad');
  else if (filters.update === 'outdated') {
    p.set('update', 'outdated');
    p.set('update_check', 'ok');
  } else if (filters.update) p.set('update', filters.update);
  if (filters.online) p.set('online', filters.online);
  const query = p.toString();
  return query ? `/devices?${query}` : '/devices';
}
