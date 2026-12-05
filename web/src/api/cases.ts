import { api, type Query } from './client';
import type { ActionState, AlertStatus, Severity } from './types';

export interface Assignee {
  id: string;
  name: string;
}

export type CaseStatus = 'open' | 'closed';
export type CasePriority = Extract<Severity, 'critical' | 'high' | 'medium' | 'low'>;
export const CASE_PRIORITIES: CasePriority[] = ['critical', 'high', 'medium', 'low'];
export type Classification = 'confirmed' | 'authorized' | 'false_positive' | 'inconclusive';

export interface InvestigationCase {
  id: string;
  title: string;
  status: CaseStatus;
  priority: CasePriority;
  assignee_id: string | null;
  assignee_name: string | null;
  created_at: string;
  updated_at: string;
  closed_at: string | null;
  classification: Classification | null;
  resolution: string | null;
  /** Opened by the automatic correlation (backend openedr/auto_cases.py), not by an analyst. */
  auto?: boolean;
}

export interface CaseEvent {
  id: number;
  kind: string;
  at: string;
  actor: string;
  detail: Record<string, string>;
}

export interface CaseNote {
  id: number;
  body: string;
  actor: string;
  at: string;
  attachment: { id: string; filename: string; media_type: string; size: number; sha256: string } | null;
}

export interface CaseDetail extends InvestigationCase {
  alerts: { id: string; title: string; severity: Severity; status: AlertStatus; device_id: string; hostname: string; last_seen: string }[];
  actions: { id: string; app_id: string; kind: string; state: ActionState; hostname: string; created_at: string; completed_at: string | null }[];
  events: CaseEvent[];
  alert_total: number;
  action_total: number;
  events_truncated: boolean;
  note_total: number;
}

export interface CaseQuery extends Query {
  status?: CaseStatus | 'all';
  q?: string;
  cursor?: string;
}

const path = (id: string) => `/api/cases/${encodeURIComponent(id)}`;
export const caseHref = (id: string) => `/cases/${encodeURIComponent(id)}`;

export const casesApi = {
  list: (query: CaseQuery, signal?: AbortSignal) =>
    api.get<{ items: InvestigationCase[]; next_cursor: string | null }>('/api/cases', query, signal),
  get: (id: string, signal?: AbortSignal) => api.get<CaseDetail>(path(id), undefined, signal),
  create: (body: { title: string; priority: CasePriority; assignee_id?: string; alert_id?: string }) =>
    api.post<InvestigationCase>('/api/cases', body),
  link: (id: string, alertId: string) => api.post<InvestigationCase>(`${path(id)}/alerts`, { alert_id: alertId }),
  unlink: (id: string, alertId: string) =>
    api.request<InvestigationCase>('DELETE', `${path(id)}/alerts/${encodeURIComponent(alertId)}`),
  /** All or nothing: refused when one of the detections already belongs to another case. */
  linkMany: (id: string, alertIds: string[]) => api.post<InvestigationCase>(`${path(id)}/alerts`, { alert_ids: alertIds }),
  notes: (id: string, before?: number, signal?: AbortSignal) =>
    api.get<{ items: CaseNote[]; next_before: number | null }>(`${path(id)}/notes`, { before }, signal),
  note: (id: string, body: string, file?: File) => {
    if (!file) return api.post<InvestigationCase>(`${path(id)}/notes`, { body });
    const form = new FormData();
    form.append('body', body);
    form.append('file', file);
    return api.request<InvestigationCase>('POST', `${path(id)}/notes/evidence`, { form });
  },
  evidence: (id: string, attachment: string) => api.download(`${path(id)}/evidence/${encodeURIComponent(attachment)}`),
  assign: (id: string, assigneeId: string) =>
    api.request<InvestigationCase>('PUT', `${path(id)}/assignee`, { body: { assignee_id: assigneeId } }),
  prioritize: (id: string, priority: CasePriority) =>
    api.request<InvestigationCase>('PUT', `${path(id)}/priority`, { body: { priority } }),
  close: (id: string, body: { classification: Classification; resolution: string }) =>
    api.post<InvestigationCase>(`${path(id)}/close`, body),
  reopen: (id: string) => api.post<InvestigationCase>(`${path(id)}/reopen`),
  assignees: (q: string, offset: number, signal?: AbortSignal) =>
    api.get<{ items: Assignee[]; next_offset: number | null }>('/api/triage/assignees', { q, offset }, signal),
};
