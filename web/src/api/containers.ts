// Container inventory of the fleet (backend openedr/container_inventory.py, docs/features/container-inventory.md):
// the containers the Linux agents saw, their images and one host's summary.
import { api, seg, type Query } from './client';
import type { FacetValue } from './console';
import type { ContainerIsolationSummary, DeviceContainer } from './types';

/** `image=-`: the containers whose image the agent did not know. */
export const UNKNOWN_IMAGE = '-';

export type ContainerStateFilter = 'isolated' | 'pending' | 'not_isolated';
export type ContainerSort = 'last_seen' | 'name' | 'image' | 'host';
export type ImageSort = 'containers' | 'hosts' | 'detections' | 'last_seen' | 'isolated';

/** One (host, container) of `GET /api/containers`. */
export interface FleetContainer extends DeviceContainer {
  device_id: string;
  hostname: string | null;
  device: {
    hostname: string | null;
    os: string | null;
    state: string | null;
    /** What the per-row actions need (null: unknown host). */
    container_isolation: Pick<ContainerIsolationSummary, 'capability' | 'supported' | 'locked' | 'reason'> | null;
  };
}

export interface FleetContainers {
  items: FleetContainer[];
  total: number;
  limit: number;
  offset: number;
  window_days: number;
  /** More (host, container) pairs than the inventory reads at once: the newest ones are listed. */
  truncated: boolean;
  datalake_available: boolean;
  /** The data lake did not answer: only the isolated containers, from the platform's own state. */
  data_incomplete: boolean;
  facets: { runtime: FacetValue[]; namespace: FacetValue[]; state: FacetValue[]; running: FacetValue[] };
}

export interface ContainerQuery extends Query {
  days?: number;
  q?: string;
  device_id?: string;
  image?: string;
  runtime?: string;
  namespace?: string;
  state?: ContainerStateFilter;
  running?: boolean;
  sort?: ContainerSort;
  limit?: number;
  offset?: number;
}

export interface ImageRef {
  /** The full reference (`nginx:1.27`); null: unknown. */
  image: string | null;
  repository: string | null;
  tag: string | null;
  digest?: string | null;
}

export interface ContainerImage extends ImageRef {
  containers: number;
  running: number;
  hosts: number;
  first_seen: string | null;
  last_seen: string | null;
  /** Containers of the image isolated now (also those seen before the window). */
  isolated: number;
  detections: number;
  runtimes: string[];
}

export interface ContainerImages {
  items: ContainerImage[];
  total: number;
  limit: number;
  offset: number;
  /** The containers whose image the agent did not know, apart (null when none). */
  unknown: ContainerImage | null;
  window_days: number;
  truncated: boolean;
  datalake_available: boolean;
  data_incomplete: boolean;
}

export interface ImageQuery extends Query {
  days?: number;
  q?: string;
  runtime?: string;
  sort?: ImageSort;
  limit?: number;
  offset?: number;
}

/** `GET /api/devices/{id}/containers/summary`: the overview card. */
export interface DeviceContainerSummary {
  window_days: number;
  seen: number;
  running: number;
  isolated: number;
  pending: number;
  detections: number;
  last_seen: string | null;
  runtimes: FacetValue[];
  images: (ImageRef & { containers: number; running: number })[];
  image_count: number;
  namespaces: FacetValue[];
  pods: { namespace: string | null; pod: string; containers: number }[];
  truncated: boolean;
  datalake_available: boolean;
  data_incomplete: boolean;
  container_isolation: ContainerIsolationSummary;
}

export const containersApi = {
  list: (query: ContainerQuery, signal?: AbortSignal) => api.get<FleetContainers>('/api/containers', query, signal),
  images: (query: ImageQuery, signal?: AbortSignal) => api.get<ContainerImages>('/api/container-images', query, signal),
  deviceSummary: (deviceId: string, signal?: AbortSignal) =>
    api.get<DeviceContainerSummary>(`/api/devices/${seg(deviceId)}/containers/summary`, undefined, signal),
};
