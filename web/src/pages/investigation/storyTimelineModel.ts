import type { IncidentStory, StoryLink } from '../../api/story';
import { artifactId, basename, fileActionLabel, processId, type ArtifactKind } from './storyGraphModel';

/**
 * The story in time order: every process start and exit, every detection and observation, and the listed files,
 * connections and DNS queries, one line each. Pure: the component only draws it. Each line names the graph node it
 * belongs to, so the timeline and the graph select each other.
 *
 * It lists what the story loaded: a list cut by the item limit is cut here too (`truncated` says how many were).
 */

export interface TimelineEvent {
  key: string;
  at: string;
  /** The graph node the line selects (a process, a group of its activity, or the trigger). */
  node: string;
  /** The process it belongs to. */
  owner: string;
  kind: 'start' | 'exit' | 'trigger' | ArtifactKind;
  text: string;
  detail: string;
  /** Tied to its process by PID inside its life, or by the console's record of the alert: not by its identity. */
  weak: boolean;
  /** How it is tied to its process; null for a process's own start and exit. */
  link: StoryLink | null;
  severity: string;
}

export interface Timeline {
  events: TimelineEvent[];
  /** Lists the story cut by its item limit: their later items are not on the timeline. */
  truncated: number;
}

/** An observed connection has a subject ("conectou-se a"); an associated one is only a connection seen near it. */
function connectionVerb(direction: string, link: StoryLink): string {
  if (link === 'guid') return direction === 'in' ? 'recebeu conexão de' : 'conectou-se a';
  return direction === 'in' ? 'conexão recebida de' : 'conexão com';
}

export function buildTimeline(story: IncidentStory): Timeline {
  const events: TimelineEvent[] = [];
  let truncated = 0;
  for (const n of story.nodes) {
    const name = basename(n.path) || n.guid;
    const who = `${name} (PID ${n.pid || '?'})`;
    const push = (e: Omit<TimelineEvent, 'owner'>) => events.push({ ...e, owner: n.guid });
    if (n.start) {
      push({ key: `s:${n.guid}`, at: n.start, node: processId(n.guid), kind: 'start', text: `${who} iniciou`, detail: n.cmdline, weak: false, link: null, severity: '' });
    }
    if (n.end && n.end_reason === 'exit') {
      push({ key: `x:${n.guid}`, at: n.end, node: processId(n.guid), kind: 'exit', text: `${who} encerrou`, detail: '', weak: false, link: null, severity: '' });
    }
    for (const d of n.detections.items) {
      if (!d.observed_at) continue;
      push({
        key: `d:${d.event_id}`,
        at: d.observed_at,
        node: artifactId(n.guid, d.trigger ? 'trigger' : 'detections'),
        kind: d.trigger ? 'trigger' : 'detections',
        text: d.name || d.policy_id || 'Detecção',
        detail: `em ${who}`,
        weak: d.link !== 'guid',
        link: d.link,
        severity: d.severity,
      });
    }
    for (const o of n.observations.items) {
      if (!o.observed_at) continue;
      push({ key: `o:${o.detection_id || o.event_id}`, at: o.observed_at, node: artifactId(n.guid, 'observations'), kind: 'observations', text: o.rule_title || o.rule_id || 'Observação em sombra', detail: `em ${who}`, weak: o.link !== 'guid', link: o.link, severity: '' });
    }
    for (const f of n.files.items) {
      if (!f.observed_at) continue;
      push({ key: `f:${f.event_id}`, at: f.observed_at, node: artifactId(n.guid, 'files'), kind: 'files', text: `${fileActionLabel(f.action)} ${f.target_path}`, detail: `por ${who}`, weak: f.link !== 'guid', link: f.link, severity: '' });
    }
    for (const c of n.network.items) {
      if (!c.observed_at) continue;
      push({ key: `n:${c.event_id}`, at: c.observed_at, node: artifactId(n.guid, 'network'), kind: 'network', text: `${connectionVerb(c.direction, c.link)} ${c.remote_address}:${c.remote_port}`, detail: `${c.link === 'guid' ? 'por' : 'associada a'} ${who}`, weak: c.link !== 'guid', link: c.link, severity: '' });
    }
    for (const q of n.dns.items) {
      if (!q.observed_at) continue;
      push({ key: `q:${q.event_id}`, at: q.observed_at, node: artifactId(n.guid, 'dns'), kind: 'dns', text: `${q.link === 'guid' ? 'consultou' : 'consulta DNS a'} ${q.query}`, detail: `${q.link === 'guid' ? 'por' : 'associada a'} ${who}`, weak: q.link !== 'guid', link: q.link, severity: '' });
    }
    for (const kind of ['detections', 'observations', 'files', 'network', 'dns'] as const) if (n[kind].truncated) truncated += 1;
  }
  // Same instant: a process starts before what it did, and the trigger closes the instant.
  const rank: Record<TimelineEvent['kind'], number> = { start: 0, files: 1, dns: 2, network: 3, observations: 4, detections: 5, trigger: 6, exit: 7 };
  events.sort((a, b) => a.at.localeCompare(b.at) || rank[a.kind] - rank[b.kind] || a.key.localeCompare(b.key));
  return { events, truncated };
}

/** How far an event is from the anchor (the detection): "−31 s", "+2 min 05 s", "no instante". Empty when unknown. */
export function offset(anchor: string | null | undefined, at: string): string {
  const a = anchor ? Date.parse(anchor) : NaN;
  const b = Date.parse(at);
  if (!Number.isFinite(a) || !Number.isFinite(b)) return '';
  const s = Math.round(Math.abs(b - a) / 1000);
  if (s === 0) return 'no instante';
  const sign = b < a ? '−' : '+';
  if (s < 60) return `${sign}${s} s`;
  const min = Math.floor(s / 60);
  if (min < 60) return `${sign}${min} min${s % 60 ? ` ${String(s % 60).padStart(2, '0')} s` : ''}`;
  const h = Math.floor(min / 60);
  if (h < 24) return `${sign}${h} h${min % 60 ? ` ${String(min % 60).padStart(2, '0')} min` : ''}`;
  return `${sign}${Math.floor(h / 24)} d${h % 24 ? ` ${h % 24} h` : ''}`;
}
