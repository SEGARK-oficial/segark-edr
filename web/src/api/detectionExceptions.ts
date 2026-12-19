import { api, seg } from './client';

/**
 * Detection exceptions (backend `openedr/detection_exceptions.py`, docs/features/detection-exceptions.md): a rule,
 * optionally a process and/or file path (exact or ending in `*`), the parent's or any ancestor's path (same format)
 * and a command-line pattern (`*` wildcards), for one device, one group or the organisation, until a date. Matching detections are stored already closed as known false positives; the agent's own `SENSOR-*`
 * alerts are never matched. Analysts read them; administrators create and remove them.
 */

export type ExceptionScope = 'device' | 'group' | 'tenant';
export type ExceptionState = 'active' | 'expired' | 'removed';

export interface DetectionException {
  id: string;
  name: string;
  reason: string;
  policy_id: string;
  process_path: string | null;
  file_path: string | null;
  parent_path?: string | null;
  ancestor_path?: string | null;
  cmdline_pattern?: string | null;
  scope: ExceptionScope;
  device_id: string | null;
  hostname: string | null;
  group_name: string | null;
  created_by: string | null;
  created_at: string;
  expires_at: string;
  removed_at: string | null;
  hits: number;
  last_hit_at: string | null;
  source_alert_id: string | null;
  state: ExceptionState;
}

export interface ExceptionCreate {
  name: string;
  reason: string;
  policy_id: string;
  process_path?: string | null;
  file_path?: string | null;
  parent_path?: string | null;
  ancestor_path?: string | null;
  cmdline_pattern?: string | null;
  device_id?: string | null;
  group_name?: string | null;
  expires_at: string;
  source_alert_id?: string | null;
}

/** The agent's self-protection and anti-tamper rules: never an exception (the API refuses them too). */
export const isProtectedRule = (policyId: string) => policyId.toUpperCase().startsWith('SENSOR-');

/** Exact path, or a prefix ending in a single `*` (the API's rule). */
export function validPathPattern(value: string): boolean {
  if (!value || value.length > 1024 || [...value].some((ch) => ch.charCodeAt(0) < 32)) return false;
  const body = value.endsWith('*') ? value.slice(0, -1) : value;
  return !/[*?[]/.test(body);
}

/** Characters before the `*` of a parent or ancestor prefix (the API's `MIN_PREFIX`): `/*` would be every process. */
export const MIN_PREFIX = 4;
/** Characters of a command-line pattern that are not `*` (the API's `MIN_LITERAL`). */
export const MIN_LITERAL = 3;

/** A parent or ancestor path: exact, or a prefix ending in `*` with at least {@link MIN_PREFIX} characters. */
export function validLineagePattern(value: string): boolean {
  return validPathPattern(value) && (!value.endsWith('*') || value.length - 1 >= MIN_PREFIX);
}

/** One line up to 512 characters, `*` as the only wildcard, at least {@link MIN_LITERAL} other characters. */
export function validCmdlinePattern(value: string): boolean {
  if (!value || value.length > 512 || [...value].some((ch) => ch.charCodeAt(0) < 32 || ch.charCodeAt(0) === 127)) return false;
  return value.replaceAll('*', '').trim().length >= MIN_LITERAL;
}

/** The API's matcher (`cmdline_matches`): the whole command line, `*` = any run of characters, the rest literal. */
export function cmdlineMatches(pattern: string, value: string): boolean {
  const text = value.trim();
  if (!pattern) return true;
  if (!text) return false;
  const parts = pattern.split('*');
  if (parts.length === 1) return text === pattern;
  const head = parts[0];
  const tail = parts[parts.length - 1];
  if (!text.startsWith(head)) return false;
  let pos = head.length;
  for (const piece of parts.slice(1, -1)) {
    if (!piece) continue;
    const found = text.indexOf(piece, pos);
    if (found < 0) return false;
    pos = found + piece.length;
  }
  return text.length - pos >= tail.length && text.endsWith(tail);
}

export const detectionExceptionsApi = {
  list: (includeRemoved = false, signal?: AbortSignal) =>
    api.get<{ items: DetectionException[] }>('/api/detection-exceptions', includeRemoved ? { include_removed: true } : undefined, signal),
  create: (body: ExceptionCreate) => api.post<DetectionException>('/api/detection-exceptions', body),
  remove: (id: string) => api.request<DetectionException>('DELETE', `/api/detection-exceptions/${seg(id)}`),
};
