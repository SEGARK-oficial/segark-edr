import { api, seg } from './client';

/**
 * Motor comportamental do agente em modo sombra (agent contract docs/contratos/comportamental.md): the device's
 * observations (`av_events` `behavior_observation`, never an alert) with the explainable chain, the count per rule
 * and the engine health (`<behavior/>` of the status). Analyst and up; `available: false` while the data lake is down.
 */

export type BehaviorSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical' | '';
export type BehaviorConfidence = 'low' | 'medium' | 'high' | '';

/** One step of `behavior_chain` (contract §3.3): only allow-listed evidence keys reach the console. */
export interface BehaviorStep {
  n: number;
  step: string;
  kind: string;
  seq: number;
  ts: string;
  process_guid?: string;
  parent_guid?: string;
  pid?: number;
  count: number;
  evidence?: Record<string, string | number>;
  truncated?: boolean;
}

export interface BehaviorChain {
  v: number;
  truncated: boolean;
  steps_total: number;
  steps: BehaviorStep[];
}

export interface BehaviorObservation {
  observed_at: string;
  event_id: string;
  device_id: string;
  detection_id: string;
  rule_id: string;
  rule_version: number | null;
  rule_title: string;
  severity: BehaviorSeverity;
  confidence: BehaviorConfidence;
  mitre: string[];
  mitre_primary: string;
  mitre_tactics: string[];
  mode: string;
  action: string;
  scope: string;
  first_ts: string;
  last_ts: string;
  pack: string;
  path: string;
  process_guid: string;
  parent_guid: string;
  /** null: the agent sent none, or the platform refused it (`chain_rejected` says why). */
  chain: BehaviorChain | null;
  chain_rejected: string;
  /** Rules `by: mark_origin` (governança de IA, fase 2B): the AI agent instance (`kboot8:pid:ticks`), else ''. */
  ai_instance?: string;
}

export interface BehaviorRuleCount {
  rule_id: string;
  rule_title: string;
  rule_version: number | null;
  severity: BehaviorSeverity;
  confidence: BehaviorConfidence;
  mitre_primary: string;
  observations: number;
  devices: number;
  first_seen: string;
  last_seen: string;
  device_id?: string;
  hostname?: string | null;
}

/** The `<behavior/>` element of the last status (strings, recognised attributes only). */
export type BehaviorEngine = Partial<Record<
  | 'mode'
  | 'policyMode'
  | 'policyRev'
  | 'policySeq'
  | 'policyRefused'
  | 'pack'
  | 'rulesLoaded'
  | 'rulesDisabled'
  | 'rulesDisabledUnknown'
  | 'eventsOffered'
  | 'eventsDroppedQueue'
  | 'eventsEvaluated'
  | 'eventsLate'
  | 'eventsWithoutIdentity'
  | 'observations'
  | 'observationsDropped'
  | 'detectionsSuppressed'
  | 'statesLive'
  | 'statesEvicted'
  | 'partialsEvicted'
  | 'treeEvicted'
  | 'bytesInUse'
  | 'memoryBudgetBytes'
  | 'engineFailures'
  | 'slowEvents'
  | 'maxEventMicros'
  // v2/L2 (additive): chunk version applied, rules promoted to alert, overrides of another rule version, L2 alerts
  | 'policyVersion'
  | 'rulesAlert'
  | 'rulesOverrideStale'
  | 'alerts'
  | 'alertsDropped'
  // `behavior-rules` content channel (additive): builtin | channel
  | 'packSource'
  // 12 hex of the pack's weights.json (measured weights of the marks); absent = no table, every mark weighs 1
  | 'packWeights'
  | 'packSequence'
  | 'packSwaps'
  | 'packRefused'
  | 'packFallbacks'
  | 'packError'
  | 'partialsDroppedSwap'
  // v3 response gate (additive): on|off, true|false, closed|open, `code=n,…`
  | 'responseLatch'
  | 'responseDryRun'
  | 'responseBreaker'
  | 'responseMaxPerMin'
  | 'responseRulesPermitted'
  | 'responseProposed'
  | 'responseRefused'
  | 'responseRefusedBy'
  | 'responseDryRunActions'
  | 'responseExecuted'
  | 'responseBreakerTrips'
  // Windows ETW sources of the engine (additive; Linux: 0)
  | 'sourceEventsFiltered'
  | 'sourceEventsDropped',
  string
>>;

export interface DeviceBehavior {
  notice: string;
  days: number;
  since: string;
  until: string;
  engine: BehaviorEngine | null;
  /** `behavior` chunk versions the agent announces (`<policy behaviorPolicyVersions>`; absent = [1]). */
  policy_versions?: number[];
  /** The version the platform sends it: the v3 response only to an agent that announces 3. */
  policy_version_sent?: number;
  /** `engine.responseRefusedBy` parsed: the response gate's refusals by code. */
  response_refused_by?: Record<string, number>;
  available: boolean;
  counts: BehaviorRuleCount[];
  items: BehaviorObservation[];
}

export interface BehaviorCounts {
  notice: string;
  since: string;
  until: string;
  by: 'rule' | 'device';
  available: boolean;
  items: BehaviorRuleCount[];
  total?: number;
}

export const behaviorApi = {
  device: (deviceId: string, query: { days?: number; rule_id?: string; limit?: number }, signal?: AbortSignal) =>
    api.get<DeviceBehavior>(`/api/devices/${seg(deviceId)}/behavior`, { ...query }, signal),
  counts: (
    query: { days?: number; since?: string; until?: string; device_id?: string; rule_id?: string; by?: 'rule' | 'device' },
    signal?: AbortSignal,
  ) => api.get<BehaviorCounts>('/api/behavior/observations/counts', { ...query }, signal),
};
