import type { LicenseStatus, SeatView } from '../api/license';

const STATE_TABLE = [
  { id: 'open', new_enrollment: 'accepted', fleet: 'capacity_and_remaining' },
  { id: 'full', new_enrollment: 'refused_limit', fleet: 'retire_replace_or_add' },
  { id: 'grace', new_enrollment: 'accepted_within_capacity', fleet: 'renew_or_import' },
  { id: 'paused', new_enrollment: 'paused', fleet: 'register_renew_or_import' },
  { id: 'unavailable', new_enrollment: 'paused_recoverable', fleet: 'check_clock_or_service' },
] as const;

/** The seat section of the status, as the backend (openedr/seats.py view) builds it. */
export function seat(state: SeatView['admission']['state'], overrides: Partial<SeatView> = {}): SeatView {
  const used = overrides.used ?? 0;
  const seats = overrides.seats ?? 0;
  return {
    used,
    used_before_0046: used,
    blocked: 0,
    deregister_pending: 0,
    seats,
    remaining: Math.max(0, seats - used),
    over_by: Math.max(0, used - seats),
    license_kind: seats ? 'edr_free' : null,
    cause: state === 'paused' ? 'absent' : state === 'unavailable' ? 'clock' : 'ok',
    reissue_recommended: false,
    admission: {
      state,
      verdict: state === 'open' || state === 'grace' ? 'admit' : state === 'full' ? 'seat_limit' : state === 'paused' ? 'license_required' : 'unavailable',
      new_enrollment: STATE_TABLE.find((r) => r.id === state)!.new_enrollment,
      refuses_now: false,
      would_refuse: state === 'full' || state === 'paused' || state === 'unavailable',
    },
    states: STATE_TABLE.map((r) => ({ ...r, current: r.id === state })),
    enforcement: {
      mode: 'observe',
      effective: 'observe',
      enforce_from: null,
      days_until_enforce: null,
      cohort: 'legacy',
      baseline_devices: 47,
      baseline_at: '2026-11-11T12:00:00Z',
      would_refuse_total: 0,
      would_refuse_last_at: null,
      refused_total: 0,
      refused_last_at: null,
    },
    ...overrides,
  };
}

export function status(overrides: Partial<LicenseStatus> = {}): LicenseStatus {
  return {
    state: 'none',
    error: null,
    plan: 'free',
    subject: null,
    features: [],
    seats: 0,
    license_seats: null,
    free_seats: 50,
    used: 0,
    usage: 'ok',
    over_limit: false,
    over_limit_since: null,
    max_organizations: null,
    kid: null,
    jti: null,
    fingerprint: null,
    issued_at: null,
    expires_at: null,
    grace_days: null,
    grace_until: null,
    days_left: null,
    installed_at: null,
    installed_by: null,
    env_tokens: { release_index: false, intel: false },
    attention: true,
    banner: 'absent',
    licensed: false,
    signup_url: 'https://www.segark.com/pt-br/signup',
    seat: seat('paused'),
    ...overrides,
  };
}

/** The free license from the SEGARK portal: 50 agents, agent + antimalware content. */
export const freeLicense = status({
  state: 'valid',
  plan: 'edr_free',
  subject: 'cus_free',
  features: ['linux_agent', 'av_content'],
  seats: 50,
  license_seats: 50,
  used: 47,
  usage: 'warning',
  kid: 'segark-2026-11',
  jti: 'f1f2f3',
  fingerprint: 'fedcba9876543210',
  issued_at: '2026-11-01T00:00:00Z',
  expires_at: '2027-11-01T00:00:00Z',
  grace_days: 30,
  days_left: 355,
  installed_at: '2026-11-05T12:00:00Z',
  installed_by: 'ana',
  attention: false,
  banner: null,
  licensed: true,
  seat: seat('open', { used: 47, seats: 50 }),
});

export const licensed = status({
  state: 'valid',
  attention: false,
  banner: null,
  licensed: true,
  plan: 'business',
  subject: 'cus_acme',
  features: ['linux_agent', 'av_content', 'intel'],
  seats: 200,
  license_seats: 200,
  used: 47,
  usage: 'ok',
  kid: 'segark-2026-11',
  jti: 'a1b2c3',
  fingerprint: '0123456789abcdef',
  issued_at: '2026-11-01T00:00:00Z',
  expires_at: '2026-12-15T12:00:00Z',
  grace_days: 15,
  days_left: 40,
  installed_at: '2026-11-05T12:00:00Z',
  installed_by: 'ana',
  seat: seat('open', { used: 47, seats: 200 }),
});
