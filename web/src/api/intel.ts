import { api } from './client';

/** Intelligence sharing with SEGARK (contract K7; docs/features/intel-sharing.md). */

export type IntelLevel = 0 | 1 | 2 | 3;
export type ErasureState = 'none' | 'pending' | 'done' | 'failed';

export interface IntelTermsSection {
  heading: string;
  body: string;
}

export interface IntelTerms {
  version: string;
  title: string;
  sections: IntelTermsSection[];
  levels: { level: IntelLevel; name: string; summary: string }[];
}

export interface IntelSharing {
  configured: boolean;
  missing: string[];
  level: IntelLevel;
  terms_version: string | null;
  current_terms_version: string;
  terms_outdated: boolean;
  accepted_by: { id: string; username: string | null } | null;
  accepted_at: string | null;
  revoked_at: string | null;
  revoked_by: { id: string; username: string | null } | null;
  last_export_at: string | null;
  last_export_error: string | null;
  erasure_state: ErasureState;
  erasure_requested_at: string | null;
  erasure_done_at: string | null;
  erasure_error: string | null;
  batches_30d: Partial<Record<'pending' | 'sent' | 'failed' | 'discarded', number>>;
}

export interface IntelSubmission {
  id: string;
  alert_id: string | null;
  sha256: string;
  state: 'queued' | 'sent' | 'failed' | 'discarded';
  error: string | null;
  requested_at: string | null;
}

export const intelApi = {
  terms: (signal?: AbortSignal) => api.get<IntelTerms>('/api/intel/terms', {}, signal),
  sharing: (signal?: AbortSignal) => api.get<IntelSharing>('/api/intel/sharing', {}, signal),
  accept: (level: IntelLevel, termsVersion: string) =>
    api.request<IntelSharing>('PUT', '/api/intel/sharing', { body: { level, terms_version: termsVersion } }),
  revoke: () => api.delete<IntelSharing>('/api/intel/sharing'),
  submissions: (alertId: string, signal?: AbortSignal) =>
    api.get<{ items: IntelSubmission[]; level: IntelLevel }>('/api/intel/submissions', { alert_id: alertId }, signal),
  submit: (alertId: string) => api.post<IntelSubmission>('/api/intel/submissions', { alert_id: alertId }),
};
