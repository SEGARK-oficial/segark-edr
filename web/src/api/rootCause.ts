import { api } from './client';

/** `GET /api/alerts/{id}/origin` and `GET /api/cases/{id}/origin` (backend openedr/root_cause.py). */
export interface RootCause {
  alert_id: string;
  device_id: string;
  hostname: string;
  entry: {
    kind: 'remote_login' | 'scheduled';
    service: string;
    address?: string;
    user?: string;
    at: string | null;
    confirmed?: boolean;
    failures?: { count: number; first_at: string | null; truncated: boolean };
  } | null;
  files: {
    path: string;
    action: string;
    at: string | null;
    via: 'ssh_upload' | 'download' | 'local';
    urls: string[];
    by: { exe: string; pid: number | null; guid: string; cmdline?: string; link?: string };
  }[];
  downloads: { at: string | null; exe: string; cmdline: string; urls: string[] }[];
  chain: { at: string | null; kind: string; text: string }[];
  summary: string;
  gaps: string[];
}

const seg = (id: string) => encodeURIComponent(id);

export const rootCauseApi = {
  alert: (id: string, signal?: AbortSignal) => api.get<RootCause>(`/api/alerts/${seg(id)}/origin`, undefined, signal),
  case: (id: string, signal?: AbortSignal) => api.get<RootCause>(`/api/cases/${seg(id)}/origin`, undefined, signal),
};
