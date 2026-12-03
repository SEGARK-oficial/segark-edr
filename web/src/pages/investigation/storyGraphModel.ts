import type { IncidentStory, StoryDetection, StoryLink, StoryNode } from '../../api/story';

/**
 * The detection graph: the processes of an incident story as a left-to-right tree (who started whom), with what each
 * one did hung on it. Pure: the story in, positioned nodes and edges out (the component only draws them).
 *
 * Two readings of the same story:
 *
 * - `path`: only the chain that leads to the detection, in order (first observed ancestor … the process of the
 *   detection, then the event that fired), numbered step by step. Everything else stays collapsed behind a counter:
 *   the children of the process and, on each ancestor, the other processes it started (its siblings on the chain).
 * - `full`: every process of the story, each branch collapsible. The siblings are drawn quieter than the chain.
 *
 * `treeExtent` says whether `full` draws anything `path` does not: when it does not, the console says why (the
 * story's `tree.reason`) instead of offering the same picture twice.
 *
 * What a process did (files, connections, DNS, other detections, shadow observations) is one node per kind, never one
 * per event: a busy process stays one readable node with a count, and the list lives in the inspector. Those nodes are
 * drawn for the process of the detection by default (`activity`), for every process on request.
 *
 * Every link says what holds it (`evidence`): observed by the process's own identity (`guid`, solid), associated by PID
 * inside the process's life (`pid_window`, dashed), a group holding both (`mixed`, with the count of each), or the
 * console's record of the detection when the telemetry has no row for it (`alert`, dotted). The graph never draws an
 * association, or a group that is only partly observed, as if it were observed.
 */

export type Evidence = 'observed' | 'associated' | 'mixed' | 'alert';

/** How many of the listed items each kind of link holds (a cut list counts only what it lists). */
export interface EvidenceTally {
  observed: number;
  associated: number;
  alert: number;
}

/** What holds a set of links: one kind when they agree, `mixed` when they don't. An empty set reads as observed. */
export function evidenceOf(links: StoryLink[]): { evidence: Evidence; tally: EvidenceTally } {
  const tally: EvidenceTally = { observed: 0, associated: 0, alert: 0 };
  for (const l of links) {
    if (l === 'guid') tally.observed += 1;
    else if (l === 'alert') tally.alert += 1;
    else tally.associated += 1;
  }
  const kinds = (tally.observed > 0 ? 1 : 0) + (tally.associated > 0 ? 1 : 0) + (tally.alert > 0 ? 1 : 0);
  const evidence: Evidence =
    kinds > 1 ? 'mixed' : tally.associated > 0 ? 'associated' : tally.alert > 0 ? 'alert' : 'observed';
  return { evidence, tally };
}

/** Whether a link is drawn as anything less than observed (dashed or dotted). */
export const isWeak = (e: Evidence) => e !== 'observed';

export type GraphMode = 'path' | 'full';
export type GraphActivity = 'actor' | 'all' | 'none';
export type ArtifactKind = 'detections' | 'observations' | 'files' | 'network' | 'dns';
export const ARTIFACT_KINDS: ArtifactKind[] = ['detections', 'observations', 'files', 'network', 'dns'];
export type GraphFilters = Record<ArtifactKind, boolean>;
export const ALL_FILTERS: GraphFilters = { detections: true, observations: true, files: true, network: true, dns: true };

export const DENSE_BRANCH_SIZE = 8;

export const SIZE = { processW: 216, processH: 70, artifactW: 184, artifactH: 42, colGap: 116, rowGap: 14, pad: 28 };

/** `sibling`: another process an ancestor started (off the chain, one level). */
export type ProcessRole = 'first' | 'ancestor' | 'actor' | 'descendant' | 'sibling';

interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

export interface ProcessGNode extends Box {
  kind: 'process';
  id: string;
  guid: string;
  node: StoryNode;
  role: ProcessRole;
  /** On the chain that leads to the detection. */
  onPath: boolean;
  /** Position in that chain (1 = the first observed), null off the chain. */
  step: number | null;
  /** Child processes in the story, and whether they are drawn. */
  children: number;
  childrenShown: boolean;
  grouped: boolean;
  /** What it did, per kind (the story's totals; the trigger counts among the detections). */
  counts: Record<ArtifactKind, number>;
  /** The worst severity among its detections, '' when it has none. */
  severity: string;
}

export interface ArtifactGNode extends Box {
  kind: 'artifact';
  id: string;
  owner: string;
  artifact: ArtifactKind | 'trigger';
  total: number;
  label: string;
  sub: string;
  /** What ties it to its process, and how many listed items each kind of tie holds. */
  evidence: Evidence;
  tally: EvidenceTally;
  /** Not entirely observed by the process's identity (`evidence !== 'observed'`). */
  weak: boolean;
  severity: string;
  onPath: boolean;
  step: number | null;
}

export type GNode = ProcessGNode | ArtifactGNode;

export interface GEdge {
  id: string;
  from: string;
  to: string;
  label: string;
  evidence: Evidence;
  weak: boolean;
  onPath: boolean;
}

export interface GraphLayout {
  nodes: GNode[];
  edges: GEdge[];
  width: number;
  height: number;
  byId: Map<string, GNode>;
  parentOf: Map<string, string>;
  childrenOf: Map<string, string[]>;
  /** Node ids of the chain that leads to the detection, in order (the trigger last, when it is drawn). */
  path: string[];
  /** The process of the detection (the story's root when the trigger is not in it). */
  actor: string | null;
  first: string | null;
  trigger: string | null;
}

export interface GraphOptions {
  mode: GraphMode;
  activity: GraphActivity;
  filters: GraphFilters;
  /** Branches whose default was flipped by the analyst (`c:<guid>`): opened in `path`, closed in `full`. */
  toggled: ReadonlySet<string>;
  /** When set, dense branches draw only the route to the selected member. */
  revealedBranch?: ReadonlySet<string>;
}

export const processId = (guid: string) => `p:${guid}`;
export const artifactId = (guid: string, kind: ArtifactKind | 'trigger') => `a:${kind}:${guid}`;
export const toggleKey = (guid: string) => `c:${guid}`;

const SEVERITY_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, informational: 1, info: 1 };

export function worstSeverity(values: string[]): string {
  let best = '';
  for (const v of values) if ((SEVERITY_RANK[v] ?? 0) > (SEVERITY_RANK[best] ?? 0)) best = v;
  return best;
}

/** A real process guid (the story keys a node without one as `lineage:…`, `pid:…` or `inferred:1`). */
export function isProcessGuid(guid: string): boolean {
  return /^(?:[0-9a-f]{1,16}|win):[0-9]{1,10}:[0-9]{1,20}$/.test(guid);
}

/** How a process is named on the canvas and in the inspector: its image, else init or its pid. */
export function processLabel(node: Pick<StoryNode, 'path' | 'pid' | 'source'>): string {
  if (node.path) return basename(node.path) || node.path;
  if (node.source === 'inferred' || node.pid === 1) return 'init';
  return node.pid ? `PID ${node.pid}` : '(processo)';
}

/** The edge from a parent to the next step of the chain: observed, unless the walk up only associated them. */
export function parentEdge(next: StoryNode, from: string | null): { label: string; evidence: Evidence } {
  if (next.link_to_parent === 'ppid') return { label: 'pai pelo PPID', evidence: 'associated' };
  if (next.link_to_parent === 'inferred') return { label: 'PPID 1: init', evidence: 'associated' };
  return { label: `iniciou ${elapsed(from, next.start)}`.trim(), evidence: 'observed' };
}

/** The last component of a POSIX or Windows path (the whole text when it has none). */
export function basename(path: string): string {
  const cut = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
  return cut >= 0 && cut < path.length - 1 ? path.slice(cut + 1) : path;
}

const FILE_ACTION: Record<string, string> = {
  write: 'gravou',
  create: 'criou',
  open: 'abriu',
  read: 'leu',
  delete: 'removeu',
  unlink: 'removeu',
  rename: 'renomeou',
  chmod: 'mudou permissão',
  chown: 'mudou dono',
  exec: 'executou',
};

/** The verb of a file action in the console's language (the agent's own word when it is not a known one). */
export const fileActionLabel = (action: string) => FILE_ACTION[action] ?? action;

/** How long after `from` something happened: "+58 s", "+7 h 02 min", "+3 d 4 h". Empty when either is unknown. */
export function elapsed(from: string | null | undefined, to: string | null | undefined): string {
  const a = from ? Date.parse(from) : NaN;
  const b = to ? Date.parse(to) : NaN;
  if (!Number.isFinite(a) || !Number.isFinite(b) || b < a) return '';
  const s = Math.round((b - a) / 1000);
  if (s < 1) return '+0 s';
  if (s < 60) return `+${s} s`;
  const min = Math.floor(s / 60);
  if (min < 60) return `+${min} min${s % 60 ? ` ${String(s % 60).padStart(2, '0')} s` : ''}`;
  const h = Math.floor(min / 60);
  if (h < 24) return `+${h} h${min % 60 ? ` ${String(min % 60).padStart(2, '0')} min` : ''}`;
  const d = Math.floor(h / 24);
  return `+${d} d${h % 24 ? ` ${h % 24} h` : ''}`;
}

const plural = (n: number, one: string, many: string) => `${n.toLocaleString('pt-BR')} ${n === 1 ? one : many}`;

function isTrigger(d: StoryDetection): boolean {
  return d.trigger === true;
}

interface ArtifactText {
  label: string;
  sub: string;
  evidence: Evidence;
  tally: EvidenceTally;
  weak: boolean;
  severity: string;
  total: number;
}

function withEvidence(links: StoryLink[]): Pick<ArtifactText, 'evidence' | 'tally' | 'weak'> {
  const { evidence, tally } = evidenceOf(links);
  return { evidence, tally, weak: isWeak(evidence) };
}

function artifactText(node: StoryNode, kind: ArtifactKind): ArtifactText {
  if (kind === 'files') {
    const b = node.files;
    const only = b.total === 1 ? b.items[0] : undefined;
    const actions = [...new Set(b.items.map((f) => f.action))];
    return {
      label: only ? basename(only.target_path) || only.target_path : plural(b.total, 'arquivo', 'arquivos'),
      sub: only ? only.target_path : actions.slice(0, 3).map(fileActionLabel).join(', '),
      ...withEvidence(b.items.map((f) => f.link)),
      severity: '',
      total: b.total,
    };
  }
  if (kind === 'network') {
    const b = node.network;
    const only = b.total === 1 ? b.items[0] : undefined;
    const remotes = new Set(b.items.map((c) => c.remote_address));
    return {
      label: only ? `${only.remote_address}:${only.remote_port}` : plural(b.total, 'conexão', 'conexões'),
      sub: only ? only.sni || only.protocol : b.truncated ? 'vários destinos' : plural(remotes.size, 'destino', 'destinos'),
      ...withEvidence(b.items.map((c) => c.link)),
      severity: '',
      total: b.total,
    };
  }
  if (kind === 'dns') {
    const b = node.dns;
    const only = b.total === 1 ? b.items[0] : undefined;
    return {
      label: only ? only.query : plural(b.total, 'consulta DNS', 'consultas DNS'),
      sub: only ? `DNS ${only.query_type}`.trim() : b.items[0]?.query ? `${b.items[0].query}…` : '',
      ...withEvidence(b.items.map((q) => q.link)),
      severity: '',
      total: b.total,
    };
  }
  if (kind === 'observations') {
    const b = node.observations;
    const only = b.total === 1 ? b.items[0] : undefined;
    return {
      label: only ? only.rule_title || only.rule_id || 'Observação' : plural(b.total, 'observação', 'observações'),
      sub: 'motor comportamental, modo sombra',
      ...withEvidence(b.items.map((o) => o.link)),
      severity: '',
      total: b.total,
    };
  }
  const others = node.detections.items.filter((d) => !isTrigger(d));
  const total = node.detections.total - (node.detections.items.length - others.length);
  const only = total === 1 ? others[0] : undefined;
  return {
    label: only ? only.name || only.policy_id || 'Detecção' : plural(total, 'outra detecção', 'outras detecções'),
    sub: only ? only.policy_id : 'no mesmo processo',
    ...withEvidence(others.map((d) => d.link)),
    severity: worstSeverity(others.map((d) => d.severity)),
    total,
  };
}

const EDGE_LABEL: Record<ArtifactKind | 'trigger', string> = {
  trigger: 'disparou',
  detections: 'detectado',
  observations: 'observado',
  files: 'arquivos',
  network: 'conectou-se a',
  dns: 'consultou',
};

/**
 * The words on an activity edge. A verb ("conectou-se a", "gravou") only when every listed item names the process; an
 * association says so ("conexão associada"), and a mixed group gets a neutral noun (the inspector counts each kind).
 */
function activityEdgeLabel(node: StoryNode, kind: 'files' | 'network' | 'dns', evidence: Evidence): string {
  if (evidence === 'associated') {
    const many = node[kind].total !== 1;
    if (kind === 'files') return many ? 'arquivos associados' : 'arquivo associado';
    if (kind === 'network') return many ? 'conexões associadas' : 'conexão associada';
    return many ? 'consultas associadas' : 'consulta associada';
  }
  if (evidence === 'mixed') return kind === 'files' ? EDGE_LABEL.files : kind === 'network' ? 'conexões' : 'consultas DNS';
  if (kind !== 'files') return EDGE_LABEL[kind];
  const actions = [...new Set(node.files.items.map((f) => f.action))];
  return actions.length === 1 && !node.files.truncated ? fileActionLabel(actions[0]!) : EDGE_LABEL.files;
}

interface Tree {
  node: GNode;
  children: Tree[];
  /** The child this node lines up with (the next step of the chain). */
  primary: Tree | null;
}

function shift(tree: Tree, dy: number): void {
  tree.node.y += dy;
  for (const c of tree.children) shift(c, dy);
}

/**
 * Leaves take the next free slot; a parent sits beside the child that continues the chain (so the chain reads as one
 * straight line), else in the middle of its children. A parent taller than its children makes room for itself.
 */
function place(tree: Tree, depth: number, cursor: { y: number }): void {
  tree.node.x = SIZE.pad + depth * (SIZE.processW + SIZE.colGap);
  const top = cursor.y;
  if (tree.children.length === 0) {
    tree.node.y = top;
    cursor.y = top + tree.node.h + SIZE.rowGap;
    return;
  }
  for (const c of tree.children) place(c, depth + 1, cursor);
  const mid = (t: Tree) => t.node.y + t.node.h / 2;
  const first = tree.children[0]!;
  const last = tree.children[tree.children.length - 1]!;
  const centre = tree.primary ? mid(tree.primary) : (mid(first) + mid(last)) / 2;
  tree.node.y = centre - tree.node.h / 2;
  if (tree.node.y < top) {
    const dy = top - tree.node.y;
    shift(tree, dy);
    cursor.y += dy;
  }
  cursor.y = Math.max(cursor.y, tree.node.y + tree.node.h + SIZE.rowGap);
}

/** The story as a positioned graph. An empty story (process not found) gives an empty graph. */
export function buildGraph(story: IncidentStory, options: GraphOptions): GraphLayout {
  const empty: GraphLayout = {
    nodes: [],
    edges: [],
    width: 0,
    height: 0,
    byId: new Map(),
    parentOf: new Map(),
    childrenOf: new Map(),
    path: [],
    actor: null,
    first: null,
    trigger: null,
  };
  const root = story.nodes.find((n) => n.relation === 'root');
  if (!root) return empty;
  const byGuid = new Map(story.nodes.map((n) => [n.guid, n]));
  const ancestors = story.nodes.filter((n) => n.relation === 'ancestor').sort((a, b) => a.level - b.level);
  // Who started whom off the chain: the descendants and the ancestors' other children (siblings).
  const kids = new Map<string, StoryNode[]>();
  for (const n of story.nodes) {
    if (n.relation === 'root' || n.relation === 'ancestor') continue;
    kids.set(n.parent_guid, [...(kids.get(n.parent_guid) ?? []), n]);
  }
  for (const list of kids.values()) list.sort((a, b) => (a.start ?? '').localeCompare(b.start ?? '') || a.guid.localeCompare(b.guid));

  // The chain to the detection: the ancestors, the story's process and, when the trigger hangs on one of its
  // descendants (a story opened on a parent of the alert's process), the way down to it.
  const owner = story.trigger?.node ? byGuid.get(story.trigger.node) : undefined;
  const chain: StoryNode[] = [...ancestors, root];
  if (owner && owner.relation === 'descendant') {
    const down: StoryNode[] = [];
    for (let n: StoryNode | undefined = owner; n && n.guid !== root.guid && down.length < 64; n = byGuid.get(n.parent_guid)) down.unshift(n);
    chain.push(...down);
  }
  const onPath = new Set(chain.map((n) => n.guid));
  const actorGuid = owner && onPath.has(owner.guid) ? owner.guid : root.guid;
  const stepOf = new Map(chain.map((n, i) => [n.guid, i + 1]));

  const childrenShown = (guid: string, count: number) =>
    count > 0 && (options.mode === 'full' ? !options.toggled.has(toggleKey(guid)) : options.toggled.has(toggleKey(guid)));
  const activityShown = (guid: string) => options.activity === 'all' || (options.activity === 'actor' && guid === actorGuid);

  const edges: GEdge[] = [];
  const parentOf = new Map<string, string>();
  const childrenOf = new Map<string, string[]>();
  const link = (from: GNode, to: GNode, label: string, evidence: Evidence) => {
    edges.push({ id: `${from.id}>${to.id}`, from: from.id, to: to.id, label, evidence, weak: isWeak(evidence), onPath: from.onPath && to.onPath });
    parentOf.set(to.id, from.id);
    childrenOf.set(from.id, [...(childrenOf.get(from.id) ?? []), to.id]);
  };

  const artifact = (node: StoryNode, kind: ArtifactKind): Tree | null => {
    if (!options.filters[kind]) return null;
    const text = artifactText(node, kind);
    if (text.total <= 0) return null;
    return {
      node: {
        kind: 'artifact',
        id: artifactId(node.guid, kind),
        owner: node.guid,
        artifact: kind,
        ...text,
        onPath: false,
        step: null,
        x: 0,
        y: 0,
        w: SIZE.artifactW,
        h: SIZE.artifactH,
      },
      children: [],
      primary: null,
    };
  };

  const roleOf = (n: StoryNode): ProcessRole => {
    if (n.guid === actorGuid) return 'actor';
    if (n.guid === chain[0]!.guid && chain.length > 1) return 'first';
    if (n.relation === 'descendant' || n.relation === 'sibling') return n.relation;
    return 'ancestor';
  };

  let triggerId: string | null = null;
  const build = (n: StoryNode, next: StoryNode | undefined): Tree => {
    const below = (kids.get(n.guid) ?? []).filter((c) => c.guid !== next?.guid);
    // The step after this one on the chain is always drawn; the other children follow the branch's switch.
    const grouped = options.revealedBranch !== undefined && below.length > DENSE_BRANCH_SIZE;
    const shown = !grouped && childrenShown(n.guid, below.length);
    const fired = n.detections.items.find(isTrigger);
    const pnode: ProcessGNode = {
      kind: 'process',
      id: processId(n.guid),
      guid: n.guid,
      node: n,
      role: roleOf(n),
      onPath: onPath.has(n.guid),
      step: stepOf.get(n.guid) ?? null,
      children: below.length,
      childrenShown: shown,
      grouped,
      counts: {
        detections: n.detections.total,
        observations: n.observations.total,
        files: n.files.total,
        network: n.network.total,
        dns: n.dns.total,
      },
      severity: worstSeverity(n.detections.items.map((d) => d.severity)),
      x: 0,
      y: 0,
      w: SIZE.processW,
      h: SIZE.processH,
    };
    const tree: Tree = { node: pnode, children: [], primary: null };
    const add = (child: Tree, label: string, evidence: Evidence, primary = false) => {
      tree.children.push(child);
      if (primary) tree.primary = child;
      link(pnode, child.node, label, evidence);
    };
    // Above the chain: the event that fired and what else was detected or observed on the process.
    if (fired && n.guid === actorGuid) {
      const tnode: ArtifactGNode = {
        kind: 'artifact',
        id: artifactId(n.guid, 'trigger'),
        owner: n.guid,
        artifact: 'trigger',
        total: 1,
        label: fired.name || fired.policy_id || story.alert?.title || 'Detecção',
        sub: fired.link === 'alert' ? 'registro da detecção' : 'abriu esta investigação',
        ...withEvidence([fired.link]),
        severity: fired.severity,
        onPath: true,
        step: chain.length + 1,
        x: 0,
        y: 0,
        w: SIZE.artifactW,
        h: SIZE.artifactH,
      };
      triggerId = tnode.id;
      // With nothing else beside it, the process lines up with the event it fired (one straight chain); with its
      // children drawn it sits in the middle of them.
      add({ node: tnode, children: [], primary: null }, EDGE_LABEL.trigger, tnode.evidence, !next && !shown);
    }
    if (activityShown(n.guid)) {
      for (const kind of ['detections', 'observations'] as const) {
        const a = artifact(n, kind);
        if (a) add(a, EDGE_LABEL[kind], (a.node as ArtifactGNode).evidence);
      }
    }
    if (next) {
      const edge = parentEdge(next, n.start);
      add(build(next, chain[chain.indexOf(next) + 1]), edge.label, edge.evidence, true);
    }
    const visibleChildren = grouped ? below.filter((c) => options.revealedBranch?.has(c.guid)) : shown ? below : [];
    for (const c of visibleChildren) add(build(c, undefined), `iniciou ${elapsed(n.start, c.start)}`.trim(), 'observed');
    if (activityShown(n.guid)) {
      for (const kind of ['files', 'network', 'dns'] as const) {
        const a = artifact(n, kind);
        if (a) {
          const ev = (a.node as ArtifactGNode).evidence;
          add(a, activityEdgeLabel(n, kind, ev), ev);
        }
      }
    }
    return tree;
  };

  const top = build(chain[0]!, chain[1]);
  place(top, 0, { y: SIZE.pad });
  const nodes: GNode[] = [];
  const walk = (t: Tree) => {
    nodes.push(t.node);
    t.children.forEach(walk);
  };
  walk(top);
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const path = [...chain.map((n) => processId(n.guid)), ...(triggerId ? [triggerId] : [])];
  return {
    nodes,
    edges,
    width: Math.max(...nodes.map((n) => n.x + n.w)) + SIZE.pad,
    height: Math.max(...nodes.map((n) => n.y + n.h)) + SIZE.pad,
    byId,
    parentOf,
    childrenOf,
    path,
    actor: processId(actorGuid),
    first: chain.length > 1 ? processId(chain[0]!.guid) : null,
    trigger: triggerId,
  };
}

/**
 * How much of the story each reading can draw: the processes of the chain to the detection (`path`), those the full
 * tree adds to it (`offPath`, every branch open) and, of these, how many are siblings (other children of an ancestor).
 * `offPath === 0`: the full tree is the path again.
 */
export function treeExtent(story: IncidentStory): { path: number; offPath: number; siblings: number } {
  const full = buildGraph(story, { mode: 'full', activity: 'none', filters: ALL_FILTERS, toggled: new Set() });
  const drawn = full.nodes.filter((n): n is ProcessGNode => n.kind === 'process');
  const path = drawn.filter((n) => n.onPath).length;
  return { path, offPath: drawn.length - path, siblings: drawn.filter((n) => n.role === 'sibling').length };
}

/** The SVG path of an edge: out of the parent's right side, into the child's left side, with horizontal tangents. */
export function edgePath(from: Box, to: Box): string {
  const x1 = from.x + from.w;
  const y1 = from.y + from.h / 2;
  const x2 = to.x;
  const y2 = to.y + to.h / 2;
  const bend = Math.max(24, (x2 - x1) / 2);
  return `M${x1},${y1} C${x1 + bend},${y1} ${x2 - bend},${y2} ${x2},${y2}`;
}

/**
 * Where an edge's label ends: just before the child, above the line. The edges of one parent have fanned out there
 * (labels never pile up at the parent) and the last stretch of the curve is horizontal, so the text sits on it.
 */
export function edgeLabelAt(to: Box): { x: number; y: number } {
  return { x: to.x - 12, y: to.y + to.h / 2 - 6 };
}
