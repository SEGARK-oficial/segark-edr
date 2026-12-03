import { api, seg } from './client';

/**
 * Detection exceptions (backend `openedr/detection_exceptions.py`, docs/features/detection-exceptions.md): a rule,
 * optionally a process and/or file path (exact or ending in `*`), for one device, one group or the organisation,
 * until a date. Matching detections are stored already closed as known false positives; the agent's own `SENSOR-*`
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

export const detectionExceptionsApi = {
  list: (includeRemoved = false, signal?: AbortSignal) =>
    api.get<{ items: DetectionException[] }>('/api/detection-exceptions', includeRemoved ? { include_removed: true } : undefined, signal),
  create: (body: ExceptionCreate) => api.post<DetectionException>('/api/detection-exceptions', body),
  remove: (id: string) => api.request<DetectionException>('DELETE', `/api/detection-exceptions/${seg(id)}`),
};
