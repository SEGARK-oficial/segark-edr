import { api, seg, type Query } from './client';
import type {
  CollectedFile,
  MfaActivation,
  MfaSetup,
  Action,
  ActionCreate,
  ActionResult,
  Alert,
  AlertDetail,
  AlertNote,
  AlertPatch,
  AlertStats,
  AlertStatus,
  AuditEvent,
  AuditVerify,
  CursorList,
  Dashboard,
  Device,
  DeviceContainers,
  DevicePolicy,
  EnrollmentToken,
  EnrollmentTokenCreated,
  IocHit,
  IocType,
  ItemsList,
  OffsetList,
  ProcessTree,
  RelatedEvents,
  Role,
  SearchRequest,
  SearchResponse,
  SearchSchema,
  Tenant,
  TimelineBucket,
  DeviceActivityItem,
  UpdateCatalog,
  UpdatePackage,
  User,
} from './types';

export const authApi = {
  me: (signal?: AbortSignal) => api.get<User>('/api/auth/me', undefined, signal),
  changePassword: (currentPassword: string, newPassword: string) =>
    api.post<unknown>('/api/auth/change-password', {
      current_password: currentPassword,
      new_password: newPassword,
    }),
  mfaSetup: () => api.post<MfaSetup>('/api/auth/mfa/setup'),
  mfaActivate: (code: string) => api.post<MfaActivation>('/api/auth/mfa/activate', { code }),
  mfaDisable: (password: string, code: string) =>
    api.post<{ enabled: boolean }>('/api/auth/mfa/disable', { password, code }),
};

export const dashboardApi = {
  get: (signal?: AbortSignal) => api.get<Dashboard>('/api/dashboard', undefined, signal),
};

export interface DeviceQuery extends Query {
  state?: string;
  group?: string;
  q?: string;
  include_superseded?: boolean;
  limit?: number;
  offset?: number;
}

export const collectedFilesApi = {
  list: (query: { device_id?: string; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<OffsetList<CollectedFile>>('/api/collected-files', query, signal),
  download: (id: string) => api.download(`/api/collected-files/${seg(id)}/content`),
};

export const devicesApi = {
  list: (query: DeviceQuery, signal?: AbortSignal) => api.get<OffsetList<Device>>('/api/devices', query, signal),
  get: (id: string, signal?: AbortSignal) => api.get<Device>(`/api/devices/${seg(id)}`, undefined, signal),
  patch: (id: string, body: { group?: string; tags?: Record<string, string> }) =>
    api.patch<Device>(`/api/devices/${seg(id)}`, body),
  block: (id: string) => api.post<Device>(`/api/devices/${seg(id)}/block`),
  unblock: (id: string) => api.post<Device>(`/api/devices/${seg(id)}/unblock`),
  revoke: (id: string) => api.post<Device>(`/api/devices/${seg(id)}/revoke`),
  /** Agent package D: accept the new hardware (`rebaseline`) or forget the key (`reset`). Admin. */
  changeIdentity: (id: string, body: { action: 'rebaseline' | 'reset'; reason: string }) =>
    api.post<Device>(`/api/devices/${seg(id)}/identity`, body),
  createAction: (id: string, body: ActionCreate) => api.post<Action>(`/api/devices/${seg(id)}/actions`, body),
  policy: (id: string, signal?: AbortSignal) =>
    api.get<DevicePolicy>(`/api/devices/${seg(id)}/policy`, undefined, signal),
  timeline: (id: string, query: { from?: string; to?: string; bucket?: string }, signal?: AbortSignal) =>
    api.get<{ buckets: TimelineBucket[] }>(`/api/devices/${seg(id)}/timeline`, query, signal),
  /** The agent's lifecycle notices (install window, stops the platform confirmed), newest first: not alerts. */
  activity: (id: string, query: { limit?: number; cursor?: string; kind?: 'install_window' | 'authorized_stop' } = {}, signal?: AbortSignal) =>
    api.get<CursorList<DeviceActivityItem>>(`/api/devices/${seg(id)}/activity`, query, signal),
  processTree: (id: string, query: { pid?: string; guid?: string; alert_id?: string; at?: string }, signal?: AbortSignal) =>
    api.get<ProcessTree>(`/api/devices/${seg(id)}/process-tree`, query, signal),
  /** The containers seen on the host (last `days`) with their network isolation state. */
  containers: (id: string, query: { days?: number; state?: 'isolated'; running?: boolean } = {}, signal?: AbortSignal) =>
    api.get<DeviceContainers>(`/api/devices/${seg(id)}/containers`, query, signal),
};

export interface ActionQuery extends Query {
  case_id?: string;
  queue?: string;
  device_id?: string;
  state?: string;
  limit?: number;
  offset?: number;
}

export const actionsApi = {
  list: (query: ActionQuery, signal?: AbortSignal) => api.get<OffsetList<Action>>('/api/actions', query, signal),
  get: (id: string, signal?: AbortSignal) => api.get<Action>(`/api/actions/${seg(id)}`, undefined, signal),
  approve: (id: string) => api.post<Action>(`/api/actions/${seg(id)}/approve`),
  cancel: (id: string) => api.post<Action>(`/api/actions/${seg(id)}/cancel`),
  result: (id: string, signal?: AbortSignal) =>
    api.get<ActionResult>(`/api/actions/${seg(id)}/result`, undefined, signal),
};

export interface AlertQuery extends Query {
  status?: string[];
  severity?: string[];
  device_id?: string;
  source?: string;
  q?: string;
  mitre?: string;
  from?: string;
  to?: string;
  assignee_id?: string;
  limit?: number;
  cursor?: string;
}

export const alertsApi = {
  list: (query: AlertQuery, signal?: AbortSignal) => api.get<CursorList<Alert>>('/api/alerts', query, signal),
  stats: (query: { from?: string; to?: string }, signal?: AbortSignal) =>
    api.get<AlertStats>('/api/alerts/stats', query, signal),
  get: (id: string, signal?: AbortSignal) => api.get<AlertDetail>(`/api/alerts/${seg(id)}`, undefined, signal),
  patch: (id: string, body: AlertPatch) => api.patch<Alert>(`/api/alerts/${seg(id)}`, body),
  addNote: (id: string, body: string) => api.post<AlertNote>(`/api/alerts/${seg(id)}/notes`, { body }),
  bulk: (ids: string[], status: AlertStatus, resolution?: string) =>
    api.post<{ updated: number }>('/api/alerts/bulk', resolution ? { ids, status, resolution } : { ids, status }),
};

export const searchApi = {
  schema: (signal?: AbortSignal) => api.get<SearchSchema>('/api/search/schema', undefined, signal),
  events: (body: SearchRequest, signal?: AbortSignal) => api.post<SearchResponse>('/api/search/events', body, signal),
  ioc: (query: { type: IocType; value: string; from?: string; to?: string }, signal?: AbortSignal) =>
    api.get<{ hits: IocHit[] }>('/api/search/ioc', query, signal),
  related: (eventId: string, windowS: number, signal?: AbortSignal) =>
    api.get<RelatedEvents>(`/api/events/${seg(eventId)}/related`, { window_s: windowS }, signal),
};

export const usersApi = {
  list: (query: { limit: number; offset: number; q?: string; role?: Role }, signal?: AbortSignal) =>
    api.get<OffsetList<User>>('/api/users', query, signal),
  create: (body: { username: string; role: Role; full_name?: string; email?: string }) =>
    api.post<{ user: User; temporary_password: string }>('/api/users', body),
  patch: (id: string, body: { role?: Role; disabled?: boolean; full_name?: string; email?: string }) =>
    api.patch<User>(`/api/users/${seg(id)}`, body),
  resetPassword: (id: string) => api.post<{ temporary_password: string }>(`/api/users/${seg(id)}/reset-password`),
  resetMfa: (id: string) => api.post<{ mfa_enabled: boolean }>(`/api/users/${seg(id)}/reset-mfa`),
};

export const tokensApi = {
  list: (signal?: AbortSignal) => api.get<ItemsList<EnrollmentToken>>('/api/enrollment-tokens', undefined, signal),
  create: (body: {
    name: string;
    group?: string;
    tags?: Record<string, string>;
    /** Omitted: the API default (100). null: no limit, an explicit choice. */
    max_uses?: number | null;
    expires_in_days?: number;
    allow_session_reauth?: boolean;
  }) => api.post<EnrollmentTokenCreated>('/api/enrollment-tokens', body),
  revoke: (id: string) => api.post<EnrollmentToken>(`/api/enrollment-tokens/${seg(id)}/revoke`),
  siteBundle: () => api.download('/api/site-bundle'),
};

export const tenantsApi = {
  list: (signal?: AbortSignal) => api.get<ItemsList<Tenant>>('/api/tenants', undefined, signal),
  create: (body: { slug: string; name: string; admin_username: string }) =>
    api.post<{ tenant: Tenant; admin: User; temporary_password: string }>('/api/tenants', body),
  disable: (id: string, reason: string) => api.post<Tenant>(`/api/tenants/${seg(id)}/disable`, { reason }),
  enable: (id: string) => api.post<Tenant>(`/api/tenants/${seg(id)}/enable`),
  setMfaPolicy: (id: string, minRole: Role | null) =>
    api.post<Tenant>(`/api/tenants/${seg(id)}/mfa-policy`, { min_role: minRole }),
};

export const auditApi = {
  list: (query: { limit: number; action?: string; actor_id?: string; target_id?: string; from?: string; to?: string; before_id?: number }, signal?: AbortSignal) =>
    api.get<ItemsList<AuditEvent>>('/api/audit', query, signal),
  verify: () => api.get<AuditVerify>('/api/audit/verify'),
};

export const updatesApi = {
  packages: (signal?: AbortSignal) => api.get<ItemsList<UpdatePackage>>('/api/updates/packages', undefined, signal),
  upload: (form: FormData) => api.request<UpdatePackage>('POST', '/api/updates/packages', { form }),
  catalog: (signal?: AbortSignal) =>
    api.get<{ catalog: UpdateCatalog | null }>('/api/updates/catalog', undefined, signal),
  publishCatalog: (packageIds: string[]) =>
    api.post<{ id: string; status: string; sha256: string }>('/api/updates/catalog', { package_ids: packageIds }),
};
