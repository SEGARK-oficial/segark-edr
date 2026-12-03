import type { BehaviorChain, BehaviorConfidence, BehaviorObservation } from './behavior';
import { api, seg } from './client';

/**
 * História do incidente (backend `openedr/incident_story.py`, docs/features/historia-do-incidente.md): the processes
 * around one process (ancestors and descendants several levels deep, and the other children of each ancestor, one level:
 * the siblings), what each one did and the detections and
 * observations hung on it, with the prevalence in the organisation. Analyst and up.
 *
 * `link` says how an item is tied to its process: `guid` (strong: the row names the process), `pid_window` (weak: the
 * agent sends no guid on files, connections and DNS; same pid inside the process's life on the host) or `alert` (the
 * detection that opened the story, tied by the console alert's own record when the telemetry row names no process or
 * is gone).
 */

export type StoryLink = 'guid' | 'pid_window' | 'alert';

/**
 * How a process is tied to its parent (backend "The way up"): `guid` (the child names its parent by guid: observed),
 * `lineage` (the agent's lineage has the next node, checked to start before the child), `ppid` (weak: the newest exec of
 * the parent pid inside its window, no guid to confirm it) or `inferred` (Linux: a parent pid of 1 is the host's init).
 */
export type ParentLink = 'guid' | 'lineage' | 'ppid' | 'inferred';

/**
 * Where the way up stopped: `root` (the host's root: init, wininit, services.exe...), `parent_before_telemetry` (the
 * parent is known only by its guid: older than the agent's telemetry), `parent_unknown` (a parent pid with nothing to
 * tie it to), `pid_reused`, `no_parent`, `limits` or `process_not_found`.
 */
export type AncestryStop =
  | 'root'
  | 'parent_before_telemetry'
  | 'parent_unknown'
  | 'pid_reused'
  | 'no_parent'
  | 'limits'
  | 'process_not_found';

export interface StoryAncestry {
  complete: boolean;
  stop: AncestryStop;
  /** The pid of the parent that is missing, when there is one. */
  missing_pid: number | null;
  /** How many steps up each kind of tie made. */
  links: Partial<Record<ParentLink, number>>;
}

export interface StoryBucket<T> {
  items: T[];
  total: number;
  truncated: boolean;
}

interface PidItem {
  event_id: string;
  observed_at: string | null;
  link: StoryLink;
  exe: string;
  /** The row's executable is the process's image (false: probably a reused pid the telemetry missed). */
  exe_match: boolean;
}

export interface StoryFile extends PidItem {
  action: string;
  target_path: string;
  dest_path: string;
  count: number;
}

export interface StoryConnection extends PidItem {
  direction: string;
  protocol: string;
  remote_address: string;
  remote_port: number;
  local_port: number;
  sni: string;
  count: number;
  bytes_sent: number;
  bytes_received: number;
}

export interface StoryDns extends PidItem {
  query: string;
  query_type: string;
  resolver: string;
  count: number;
}

export interface StoryDetection {
  event_id: string;
  observed_at: string | null;
  link: StoryLink;
  external_id: string;
  name: string;
  severity: string;
  policy_id: string;
  rule_id: string;
  threat_source: string;
  mitre: string[];
  sha256: string;
  exe: string;
  cmdline: string;
  /** Only L2/W2 alerts carry the rule's confidence; '' = não informada. */
  confidence: BehaviorConfidence;
  alert_id: string | null;
  alert_status: string | null;
  /** The detection that opened the story (always present in it: see `IncidentStory.trigger`). */
  trigger?: boolean;
  /** A trigger read outside the story window. */
  outside_window?: boolean;
}

/** Where the detection that opened the story is, and where it came from. */
export interface StoryTrigger {
  event_id: string;
  observed_at: string | null;
  /** Guid of the node whose detections hold it; null: its process is not part of this story. */
  node: string | null;
  /** telemetry: the detection row; alert: rebuilt from the console alert (the telemetry has no row). */
  source: 'telemetry' | 'alert' | null;
  in_window: boolean;
  reason: 'not_in_telemetry' | 'process_not_in_story' | 'process_not_found' | string | null;
}

export type StoryObservation = Omit<BehaviorObservation, 'device_id'> & { link: StoryLink; sha256: string };

export interface Prevalence {
  value: string;
  hosts: number;
  occurrences: number;
}

export interface StoryNode {
  guid: string;
  parent_guid: string;
  /** `sibling`: another child of an ancestor, off the chain (one level: what it started is only counted). */
  relation: 'root' | 'ancestor' | 'descendant' | 'sibling';
  /** 0 = the process, -1 its parent, 1 its children… */
  level: number;
  /**
   * telemetry: an exec of the data lake; lineage: the node the agent snapshotted in an alert; guid: a process known only
   * by its guid (older than the telemetry: pid and, on Windows, creation time); inferred: Linux init (pid 1). The guid of
   * a node without one of its own is a key of the story only (`lineage:…`, `pid:…`, `inferred:1`).
   */
  source: 'telemetry' | 'lineage' | 'guid' | 'inferred';
  link_to_parent: ParentLink | null;
  pid: number;
  ppid: number;
  path: string;
  cmdline: string;
  uid: string;
  user: string;
  /**
   * From the exec's own telemetry (docs/features/processos-detalhados.md): '' when the agent did not send it; absent
   * on an older backend. sha256 is the binary's digest from the agent's hash cache (the hash shown in the prevalence
   * may also come from a detection or observation of the process).
   */
  groupname?: string;
  user_sid?: string;
  integrity?: string;
  sha256?: string;
  start: string | null;
  end: string | null;
  end_reason: 'exit' | 'pid_reused' | 'window';
  event_id: string;
  execs: number;
  /**
   * The child processes the story knows of (started in its window, plus the chain's next step). Null: not known (a
   * full page of children); absent on an older backend.
   */
  children_total?: number | null;
  files: StoryBucket<StoryFile>;
  network: StoryBucket<StoryConnection>;
  dns: StoryBucket<StoryDns>;
  detections: StoryBucket<StoryDetection>;
  observations: StoryBucket<StoryObservation>;
  prevalence: { sha256: Prevalence | null; path: Prevalence | null; cmdline: Prevalence | null };
}

export interface StoryLimits {
  ancestors: number;
  depth: number;
  nodes: number;
  window_hours: number;
  items: number;
  prevalence_days: number;
}

export interface StoryAlert {
  id: string;
  title: string;
  severity: string;
  confidence: BehaviorConfidence;
  status: string;
  observed_at: string | null;
  event_id: string;
  chain: BehaviorChain | null;
}

/** One source of the story in its window: what the data lake holds, and whether the window outlived its retention. */
export interface CoverageSource {
  source: 'process' | 'files' | 'network' | 'dns' | 'detections';
  rows: number;
  /** Rows that name their process by its guid; the others are tied to one by pid and time. Absent in older copies. */
  identified?: number;
  first: string | null;
  last: string | null;
  retention_days: number;
  /** The window is entirely (`all`) or partly (`part`) older than the retention: those rows are gone for good. */
  expired: 'all' | 'part' | null;
}

/**
 * What the agent reports about delivering its own telemetry, from its last status. CURRENT counters of the device
 * (`as_of`), lifetime ones for the losses: they say the device has gaps, not that this window has them.
 */
export interface CoverageAgent {
  as_of: string | null;
  reported_after_window: boolean;
  sensor_degraded: boolean;
  datafeed_enabled: boolean | null;
  backlog_seconds: number;
  pending_batches: number;
  dropped_rows: number;
  queue_losses: Record<string, number>;
  sensor_lost_samples: number;
  sensor_lost_since_last_status: number;
}

/**
 * What the agent lost that can reach the window, from the history the platform keeps of its loss counters
 * (backend `openedr/loss_history.py`). `collection`: lost while it happened (sensor, rows dropped before the queue);
 * `queue`: batches the agent's queue dropped, which hold older telemetry (`from` is how far back it can reach).
 */
export interface StoryLosses {
  /** When the history of this device starts. Null: no status handled yet. */
  tracked_since: string | null;
  /** The history starts at or before the window: "nothing recorded" speaks for the whole window. */
  covers_window: boolean;
  collection: {
    sensor_samples: number;
    sensor_events: number;
    sensor_alerts: number;
    dropped_rows: number;
    sensor_restarts: number;
    /** Losses the agent counted without a gap (absent before the platform read `<telemetryLoss>`). */
    gaps_evicted?: number;
    from: string | null;
    to: string | null;
  };
  queue: {
    queue_batches: number;
    queue_items: number;
    queue_ttl: number;
    queue_quota: number;
    queue_corrupt: number;
    queue_too_large: number;
    /** Rows pruned from the agent's local journal before the queue (older telemetry, like a dropped batch). */
    rows_pruned?: number;
    from: string | null;
    to: string | null;
  };
  /** The sensor's own loss intervals (`<telemetryLoss><gap>`); absent before the platform kept them. */
  gaps?: StoryGaps;
  truncated: boolean;
}

/** One interval in which one source of the sensor lost events (agent contract telemetria-perdas §5). */
export interface StoryGap {
  /** ringbuf, perf, lifecycle, engine_queue, table_rate, export_*, alerts, restart, kernel_rate, kernel_pressure… */
  source: string;
  detail: string | null;
  /** Who was limited at the origin (cgroup path, `cgroup:<id>`, `pid:<n>[@cgroup]` or `host`), `kernel_rate` only. */
  scope: string | null;
  from: string;
  to: string;
  /** Events lost; 0 on a `restart` gap means nothing was collected and nothing can be counted. */
  count: number;
}

export interface StoryGaps {
  /** Since when the agent reports gaps. Null: it never did (older agent). */
  tracked_since: string | null;
  /** It did for the whole window: no gap means the sensor reported no loss in it. */
  covers_window: boolean;
  items: StoryGap[];
  truncated: boolean;
}

export interface StoryCoverage {
  sources: CoverageSource[];
  /** Null: the agent has not sent a status yet (nothing can be said about its delivery). */
  agent: CoverageAgent | null;
  /** Absent in copies made before the platform kept the history. */
  losses?: StoryLosses | null;
}

export const STORY_SNAPSHOT_SCHEMA = 'segark.incident-story/1';

/** The document kept in a case (`POST …/incident-story/snapshot`): the story as it was, with who captured it and when. */
export interface StoryDocument {
  schema: string;
  captured_at: string;
  captured_by: string;
  alert: { id: string; title: string; severity: string; status: string; policy_id: string; mitre: string[]; observed_at: string | null; event_id: string | null };
  redaction: { command_line_secrets_masked: number };
  story: IncidentStory;
}

/** The story attached to a case as evidence (`POST …/incident-story/snapshot`). */
export interface StorySnapshot {
  case_id: string;
  note_id: number;
  attachment: { id: string; filename: string; media_type: string; size: number; sha256: string };
  schema: string;
  nodes: number;
  /** Credentials masked in the command lines of the copy (the telemetry itself is untouched). */
  secrets_masked: number;
}

export interface StorySiblings {
  shown: number;
  omitted: number;
  /** At most this many per ancestor (the oldest first) and `max` in all (the nearest ancestor first). */
  per_parent: number;
  max: number;
}

/**
 * Why the story holds no process off the chain to the detection: none in the window, no process telemetry from the
 * host, process rows without a guid, the process only known from the alert's lineage, or the bounds cut the others.
 */
export type TreeReason = 'no_other_processes' | 'process_telemetry_off' | 'guid_missing' | 'root_from_lineage' | 'limits';

export interface StoryTree {
  has_more_than_path: boolean;
  /** Processes of the story off the chain to the detection. */
  off_path: number;
  /** Null when there is more than the path. */
  reason: TreeReason | null;
}

export interface IncidentStory {
  device_id: string;
  hostname: string | null;
  alert: StoryAlert | null;
  root: string;
  found: boolean;
  /** `anchor`: the window is centred on the detection that opened the story (`alert`) or on the process's start. */
  window: { from: string; to: string; anchor?: 'alert' | 'process'; anchor_at?: string | null };
  /** The process started before the window: what it did before `window.from` is not listed. */
  before_window?: boolean;
  trigger?: StoryTrigger | null;
  /** What the window could see (absent on an older backend). */
  coverage?: StoryCoverage;
  prevalence_window: { from: string; to: string };
  limits: StoryLimits;
  /** `siblings`: the caps on the ancestors' other children left some out (absent on an older backend). */
  truncated: { ancestors: boolean; nodes: boolean; depth: boolean; items: boolean; siblings?: boolean };
  /** The ancestors' other children: shown, left out by the caps, and the caps (absent on an older backend). */
  siblings?: StorySiblings;
  /** Whether the full tree has more than the path, and why not (absent on an older backend or copy). */
  tree?: StoryTree | null;
  /** Whether the chain reached the host's root, where it stopped and how (absent on an older backend or copy). */
  ancestry?: StoryAncestry;
  nodes: StoryNode[];
}

/** The bounds the console asks for (query parameters of both endpoints). */
export interface StoryBounds {
  depth?: number;
  nodes?: number;
  window_h?: number;
  items?: number;
}

export const storyApi = {
  /** Attaches the detection's story, as it reads now, to a case (a versioned copy with command-line secrets masked). */
  snapshot: (alertId: string, caseId: string, bounds: StoryBounds, note = '') =>
    api.request<StorySnapshot>('POST', `/api/alerts/${seg(alertId)}/incident-story/snapshot`, {
      query: { ...bounds },
      body: { case_id: caseId, note },
    }),
  forAlert: (alertId: string, bounds: StoryBounds, signal?: AbortSignal) =>
    api.get<IncidentStory>(`/api/alerts/${seg(alertId)}/incident-story`, { ...bounds }, signal),
  forProcess: (
    deviceId: string,
    query: StoryBounds & { guid: string; at?: string; alert_id?: string },
    signal?: AbortSignal,
  ) => api.get<IncidentStory>(`/api/devices/${seg(deviceId)}/incident-story`, { ...query }, signal),
};
