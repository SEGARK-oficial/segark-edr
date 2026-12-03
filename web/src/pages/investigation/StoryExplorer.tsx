import { useEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type PointerEvent, type ReactNode } from 'react';
import { useSearchParams } from 'react-router';
import type { AncestryStop, IncidentStory, TreeReason } from '../../api/story';
import { Icon, type IconName } from '../../components/icons';
import { Modal } from '../../components/Modal';
import { Card, SearchInput, Segmented, SeverityBadge, Time } from '../../components/ui';
import { formatNumber } from '../../lib/format';
import { readPref, writePref } from '../../lib/theme';
import { EVIDENCE_TEXT, KIND_ICON, KIND_LABEL, StoryGraph } from './StoryGraph';
import { resolveSelection, StoryInspector } from './StoryInspector';
import { StoryTimeline } from './StoryTimeline';
import {
  ALL_FILTERS,
  ARTIFACT_KINDS,
  basename,
  buildGraph,
  elapsed,
  processId,
  processLabel,
  toggleKey,
  treeExtent,
  type ArtifactKind,
  type Evidence,
  type GraphActivity,
  type GraphFilters,
  type GraphLayout,
  type GraphMode,
} from './storyGraphModel';

/**
 * The investigation of one story: the chain that led to the detection first, then the graph (two readings of it) with
 * an inspector beside it, or the same story as a plain list. The view, the reading and the selected node live in the
 * URL (`view`, `mode`, `node`), so a link opens the investigation exactly where the analyst was.
 */

type View = 'graph' | 'list';

const FILTER_TEXT: Record<ArtifactKind, string> = {
  detections: 'Detecções',
  observations: 'Observações',
  files: 'Arquivos',
  network: 'Rede',
  dns: 'DNS',
};

interface Step {
  key: string;
  icon: IconName;
  kicker: string;
  title: ReactNode;
  sub: ReactNode;
  target: string | null;
  tone?: 'first' | 'actor' | 'trigger' | 'coverage' | 'warning';
  /** A step that is not a node: what a click on it does (the coverage step opens the notices). */
  onClick?: () => void;
  expanded?: boolean;
}

/** The chain at a glance, like the header of a threat graph: where, where it starts being visible, who, what fired. */
function PathStrip({
  story,
  layout,
  selected,
  onSelect,
  coverage,
}: {
  story: IncidentStory;
  layout: GraphLayout;
  selected: string | null;
  onSelect: (id: string) => void;
  /** The last step: how complete the picture is, opening the notices that say why. */
  coverage?: { issues: number; windowText: string; open: boolean; onToggle: () => void };
}) {
  const first = layout.first ? layout.byId.get(layout.first) : undefined;
  const actor = layout.actor ? layout.byId.get(layout.actor) : undefined;
  const steps: Step[] = [
    { key: 'device', icon: 'devices', kicker: 'Dispositivo', title: story.hostname || story.device_id, sub: null, target: null },
  ];
  if (first && first.kind === 'process') {
    steps.push({
      key: 'first',
      icon: 'cpu',
      kicker: 'Primeiro processo observado',
      title: basename(first.node.path) || first.node.guid,
      sub: first.node.start ? <Time value={first.node.start} /> : 'início anterior à telemetria',
      target: first.id,
      tone: 'first',
    });
  }
  if (actor && actor.kind === 'process') {
    steps.push({
      key: 'actor',
      icon: 'cpu',
      kicker: story.alert ? 'Processo da detecção' : 'Processo investigado',
      title: basename(actor.node.path) || actor.node.guid,
      sub: (
        <>
          PID {actor.node.pid || '?'}
          {first && first.kind === 'process' && elapsed(first.node.start, actor.node.start) ? ` · ${elapsed(first.node.start, actor.node.start)}` : ''}
        </>
      ),
      target: actor.id,
      tone: 'actor',
    });
  }
  if (story.alert) {
    steps.push({
      key: 'trigger',
      icon: 'warning',
      kicker: 'Detectado',
      title: (
        <>
          <SeverityBadge severity={story.alert.severity} /> {story.alert.title}
        </>
      ),
      sub: <Time value={story.trigger?.observed_at ?? story.alert.observed_at} />,
      target: layout.trigger,
      tone: 'trigger',
    });
  }
  if (coverage) {
    steps.push({
      key: 'coverage',
      icon: coverage.issues > 0 ? 'warning' : 'success',
      kicker: 'Cobertura',
      title: coverage.issues > 0 ? `${formatNumber(coverage.issues)} ${coverage.issues === 1 ? 'aviso' : 'avisos'}` : 'Sem aviso',
      sub: coverage.windowText ? `janela de ${coverage.windowText}` : null,
      target: null,
      tone: coverage.issues > 0 ? 'warning' : 'coverage',
      onClick: coverage.onToggle,
      expanded: coverage.open,
    });
  }
  return (
    <ol className="sx-strip" aria-label="Caminho até a detecção">
      {steps.map((s, i) => {
        const body = (
          <>
            <span className={`sx-strip-icon${s.tone ? ` tone-${s.tone}` : ''}`} aria-hidden="true">
              <Icon name={s.icon} size={18} />
            </span>
            <span className="sx-strip-text">
              <span className="sx-strip-kicker">{s.kicker}</span>
              <span className="sx-strip-title">{s.title}</span>
              {s.sub ? <span className="sx-strip-sub">{s.sub}</span> : null}
            </span>
          </>
        );
        return (
          <li key={s.key}>
            {i > 0 ? (
              <span className="sx-strip-arrow" aria-hidden="true">
                <Icon name="chevronRight" size={16} />
              </span>
            ) : null}
            {s.onClick ? (
              <button type="button" className="sx-strip-step" aria-expanded={s.expanded} aria-controls="sx-notices" onClick={s.onClick}>
                {body}
              </button>
            ) : s.target ? (
              <button
                type="button"
                className={`sx-strip-step${selected === s.target ? ' is-selected' : ''}`}
                aria-pressed={selected === s.target}
                onClick={() => onSelect(s.target!)}
              >
                {body}
              </button>
            ) : (
              <span className="sx-strip-step">{body}</span>
            )}
          </li>
        );
      })}
    </ol>
  );
}

const TREE_REASON: Record<TreeReason, string> = {
  no_other_processes: 'Nenhum outro processo na janela da detecção',
  process_telemetry_off: 'A telemetria de processos está desligada neste host',
  root_from_lineage: 'A cadeia veio da linhagem do alerta (sem telemetria de processos)',
  guid_missing: 'Os processos não trazem identificador (guid)',
  limits: 'Os limites da história deixaram os outros processos de fora',
};

/**
 * Why the full tree draws nothing the path does not, from the story's own `tree.reason` (a copy or a backend without
 * it: no other process in the story). A story without a detection speaks of its window, not the detection's.
 */
export function treeReasonText(story: IncidentStory): string {
  const reason = story.tree?.reason ?? 'no_other_processes';
  if (reason === 'no_other_processes' && !story.alert) return 'Nenhum outro processo na janela investigada';
  return TREE_REASON[reason] ?? TREE_REASON.no_other_processes;
}

const ANCESTRY_STOP: Record<Exclude<AncestryStop, 'root'>, (pid: string) => string> = {
  parent_before_telemetry: (pid) => `A cadeia para no pai${pid}: processo anterior à telemetria do agente, conhecido só pelo identificador`,
  parent_unknown: (pid) => `A cadeia para no pai${pid}: nenhum processo da telemetria se liga a ele com segurança`,
  pid_reused: (pid) => `A cadeia para no pai${pid}: o PID já era de outro processo, que começou depois do filho`,
  no_parent: () => 'A cadeia para aqui: o processo não informa pai',
  limits: () => 'A cadeia passa do limite de ancestrais da história',
  process_not_found: () => 'O processo não foi encontrado na telemetria nem na linhagem do alerta',
};

/**
 * Whether the chain reaches the host's root (init, wininit, services.exe...) and, when not, where and why it stops; how
 * many steps were only associated by the parent pid. Null for a copy or a backend without `ancestry`.
 */
export function ancestryText(story: IncidentStory): string | null {
  const a = story.ancestry;
  if (!a) return null;
  const pid = a.missing_pid ? ` (PID ${a.missing_pid})` : '';
  const head = a.complete ? 'Cadeia completa: da raiz do host ao processo investigado' : ANCESTRY_STOP[a.stop as Exclude<AncestryStop, 'root'>]?.(pid);
  if (!head) return null;
  const weak = (a.links.ppid ?? 0) + (a.links.inferred ?? 0);
  return weak > 0 ? `${head} · ${weak} ${weak === 1 ? 'ligação associada' : 'ligações associadas'} pelo PPID (tracejada)` : head;
}

const lower = (text: string) => text.charAt(0).toLowerCase() + text.slice(1);

const EVIDENCE_ORDER: Evidence[] = ['observed', 'associated', 'mixed', 'alert'];

/**
 * The legend of what is drawn, beside the canvas: only the kinds of link present, each with how many edges it holds,
 * so the legend never promises a meaning the graph does not use (and says when a group is only partly observed).
 */
function EvidenceLegend({ layout, processes, offPath }: { layout: GraphLayout; processes: number; offPath: number }) {
  const counts = new Map<Evidence, number>();
  for (const e of layout.edges) counts.set(e.evidence, (counts.get(e.evidence) ?? 0) + 1);
  const drawn = layout.nodes.filter((n) => n.kind === 'process').length;
  const total = `${formatNumber(processes)} ${processes === 1 ? 'processo' : 'processos'}${offPath > 0 ? ` (${formatNumber(offPath)} fora do caminho)` : ''}`;
  return (
    <p className="sx-legend" aria-label="Legenda das ligações do grafo">
      {EVIDENCE_ORDER.filter((ev) => counts.has(ev)).map((ev) => (
        <span key={ev} className="sx-legend-item">
          <span className={`sx-legend-line ev-${ev}`} aria-hidden="true" />
          <span>
            <strong>{EVIDENCE_TEXT[ev].label}</strong> ({formatNumber(counts.get(ev)!)}): {EVIDENCE_TEXT[ev].hint}
          </span>
        </span>
      ))}
      <span className="sx-legend-count">{drawn === processes ? total : `${total} · ${formatNumber(drawn)} no grafo`}</span>
    </p>
  );
}

const SPLIT_KEY = 'openedr.story.inspector';
const SPLIT_MIN = 18;
const SPLIT_MAX = 40;
const SPLIT_DEFAULT = 24;
const SPLIT_STEPS = Array.from({ length: SPLIT_MAX - SPLIT_MIN + 1 }, (_, i) => String(SPLIT_MIN + i));

/** Below this width the graph is a second reading: the story opens as the list, the graph one click away (expanded). */
const NARROW = '(max-width: 720px)';

function useNarrow(): boolean {
  const query = () => typeof window !== 'undefined' && typeof window.matchMedia === 'function' && window.matchMedia(NARROW).matches;
  const [narrow, setNarrow] = useState(query);
  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return;
    const media = window.matchMedia(NARROW);
    const follow = () => setNarrow(media.matches);
    media.addEventListener?.('change', follow);
    return () => media.removeEventListener?.('change', follow);
  }, []);
  return narrow;
}

/**
 * What it takes to draw a selected node the current reading leaves out: the branches to open (in `path` they open on
 * request, in `full` they are open unless closed) and the activity to draw. Null when the id names nothing.
 */
export function revealPlan(
  story: IncidentStory,
  id: string,
  mode: GraphMode,
  toggled: ReadonlySet<string>,
): { toggled: Set<string>; activity: GraphActivity | null; filter: ArtifactKind | null } | null {
  const selection = resolveSelection(story, id);
  if (!selection) return null;
  const byGuid = new Map(story.nodes.map((n) => [n.guid, n]));
  // The chain to the detection is always drawn (buildGraph): ancestors, the story's process and the way down to the
  // trigger's process. Only the branches between the selection and that chain need opening (a sibling: its ancestor).
  const chain = new Set(story.nodes.filter((n) => n.relation === 'root' || n.relation === 'ancestor').map((n) => n.guid));
  for (let n = story.trigger?.node ? byGuid.get(story.trigger.node) : undefined, i = 0; n && i < 64; n = byGuid.get(n.parent_guid), i++) chain.add(n.guid);
  const next = new Set(toggled);
  for (let child = selection.node, i = 0; !chain.has(child.guid) && i < 64; i++) {
    const parent = byGuid.get(child.parent_guid);
    if (!parent) break;
    const key = toggleKey(parent.guid);
    if (mode === 'path') next.add(key);
    else next.delete(key);
    child = parent;
  }
  const kind = selection.type === 'group' ? selection.kind : null;
  return { toggled: next, activity: kind ? 'all' : null, filter: kind };
}

export function StoryExplorer({
  story,
  list,
  notices,
  issues = 0,
  windowText = '',
  actions,
  onMore,
}: {
  story: IncidentStory;
  /** The same story as a plain list (the textual, keyboard-first alternative to the graph). */
  list: ReactNode;
  /** What the story left out and why (window, limits, coverage): folded under one line, opened from the strip. */
  notices?: ReactNode;
  /** How many of those notices there are (the strip's coverage step). */
  issues?: number;
  windowText?: string;
  /** Beside the view controls: what can be done with the investigation (keep it in a case). */
  actions?: ReactNode;
  onMore?: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const narrow = useNarrow();
  const asked = params.get('view');
  const view: View = asked === 'list' || asked === 'graph' ? asked : narrow ? 'list' : 'graph';
  // The full tree only when it draws more than the path: else the path, and why (a link with `mode=full` too).
  const extent = useMemo(() => treeExtent(story), [story]);
  const fullDiffers = extent.offPath > 0;
  const askedFull = params.get('mode') === 'full';
  const mode: GraphMode = askedFull && fullDiffers ? 'full' : 'path';
  const onlyPath = fullDiffers ? '' : treeReasonText(story);
  const ancestry = ancestryText(story);
  const [activity, setActivity] = useState<GraphActivity>('actor');
  const [filters, setFilters] = useState<GraphFilters>(ALL_FILTERS);
  const [toggled, setToggled] = useState<ReadonlySet<string>>(new Set());
  const [noticesOpen, setNoticesOpen] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(true);
  const [showAll, setShowAll] = useState(false);
  const [browseBranch, setBrowseBranch] = useState<string | null>(null);
  const [branchSearch, setBranchSearch] = useState('');
  const [revealedBranch, setRevealedBranch] = useState<ReadonlySet<string>>(new Set());
  const expandButton = useRef<HTMLButtonElement>(null);
  const [split, setSplit] = useState(() => Number(readPref(SPLIT_KEY, SPLIT_STEPS, String(SPLIT_DEFAULT))));
  const body = useRef<HTMLDivElement>(null);
  const inspector = useRef<HTMLDivElement>(null);
  const noticesRef = useRef<HTMLDetailsElement>(null);

  const layoutMode = mode === 'full' && !showAll && story.nodes.length > 16 ? 'path' : mode;
  const layout = useMemo(() => buildGraph(story, {
    mode: layoutMode, activity, filters, toggled, revealedBranch: showAll ? undefined : revealedBranch,
  }), [story, layoutMode, activity, filters, toggled, showAll, revealedBranch]);
  const branchMembers = useMemo(() => {
    if (browseBranch === null) return [];
    const q = branchSearch.trim().toLowerCase();
    const path = new Set(layout.path);
    return story.nodes
      .filter((node) => !path.has(processId(node.guid)) && (!browseBranch || node.parent_guid === browseBranch))
      .filter((node) => !q || [node.path, String(node.pid), node.guid].some((field) => field.toLowerCase().includes(q)))
      .sort((a, b) => (a.start ?? '').localeCompare(b.start ?? ''));
  }, [story.nodes, layout.path, browseBranch, branchSearch]);
  const openBranch = (guid: string) => {
    setBranchSearch('');
    setBrowseBranch(guid);
  };
  const chosen = params.get('node');
  const selected = chosen ?? layout.trigger ?? layout.actor;
  const selection = resolveSelection(story, selected);
  // A node the analyst selected (in the full tree, the timeline, the list) that this reading does not draw.
  const hidden = selection !== null && selected !== null && !layout.byId.has(selected);

  const put = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) {
      if (v === null) next.delete(k);
      else next.set(k, v);
    }
    setParams(next, { replace: true });
  };
  const select = (id: string) => put({ node: id });
  const setMode = (m: GraphMode) => {
    setToggled(new Set());
    setRevealedBranch(new Set());
    setShowAll(false);
    put({ mode: m === 'full' ? 'full' : null });
  };
  const toggle = (guid: string) => {
    const node = layout.byId.get(processId(guid));
    if (node?.kind === 'process' && node.grouped) {
      openBranch(guid);
      return;
    }
    const next = new Set(toggled);
    const key = toggleKey(guid);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    setToggled(next);
  };
  const reveal = (id: string) => {
    const plan = revealPlan(story, id, layoutMode, toggled);
    if (!plan) return;
    const byGuid = new Map(story.nodes.map((node) => [node.guid, node]));
    const visiblePath = new Set<string>();
    for (let node = resolveSelection(story, id)?.node; node && !visiblePath.has(node.guid); node = byGuid.get(node.parent_guid)) {
      visiblePath.add(node.guid);
    }
    setRevealedBranch(visiblePath);
    setToggled(plan.toggled);
    if (plan.activity && activity !== 'all') setActivity(plan.activity);
    if (plan.filter && !filters[plan.filter]) setFilters({ ...filters, [plan.filter]: true });
  };
  const activityOf = (guid: string) => activity === 'all' || (activity === 'actor' && layout.actor === `p:${guid}`);
  const processes = story.nodes.length;
  const toggleNotices = () => {
    const open = !noticesOpen;
    setNoticesOpen(open);
    if (open) window.requestAnimationFrame(() => noticesRef.current?.scrollIntoView?.({ block: 'nearest' }));
  };

  const resize = (value: number) => {
    const next = Math.min(SPLIT_MAX, Math.max(SPLIT_MIN, Math.round(value)));
    setSplit(next);
    writePref(SPLIT_KEY, String(next));
  };
  const dragging = useRef(false);
  const onSplitDown = (e: PointerEvent<HTMLDivElement>) => {
    dragging.current = true;
    e.currentTarget.setPointerCapture?.(e.pointerId);
  };
  const onSplitMove = (e: PointerEvent<HTMLDivElement>) => {
    const box = body.current?.getBoundingClientRect();
    if (!dragging.current || !box || box.width === 0) return;
    const rem = parseFloat(getComputedStyle(document.documentElement).fontSize) || 16;
    resize((box.right - e.clientX) / rem);
  };
  const onSplitKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const moves: Record<string, number> = { ArrowLeft: 1, ArrowRight: -1, Home: SPLIT_MAX - split, End: SPLIT_MIN - split };
    if (!(e.key in moves)) return;
    e.preventDefault();
    resize(split + moves[e.key]!);
  };

  const selectionName =
    selection === null
      ? ''
      : selection.type === 'process'
        ? `${basename(selection.node.path) || selection.node.guid} (PID ${selection.node.pid || '?'})`
        : selection.type === 'trigger'
          ? selection.detection.name || selection.detection.policy_id || 'detecção'
          : `${KIND_LABEL[selection.kind][1]} de ${basename(selection.node.path) || selection.node.guid}`;

  const graphView = (
    <>
      <div
        className={`sx-body${inspectorOpen ? '' : ' is-canvas-only'}`}
        ref={body}
        style={{ '--si-width': `${split}rem` } as CSSProperties}
      >
        <div className="sx-canvas">
          {hidden ? (
            <p className="sx-hidden state state-info" role="status">
              <span>
                <strong>{selectionName}</strong> está fora do {mode === 'path' ? 'caminho exibido' : 'que a árvore mostra agora'}.
              </span>{' '}
              <button type="button" className="btn btn-small" onClick={() => selected && reveal(selected)}>
                Mostrar no grafo
              </button>
            </p>
          ) : null}
          <StoryGraph
            layout={layout}
            selected={selected}
            onSelect={select}
            onToggle={toggle}
            activityOf={activityOf}
            focusKey={`${story.root}|${story.window.from}|${mode}|${expanded}`}
          />
          <button type="button" className="sx-skip" onClick={() => {
            if (inspector.current) {
              inspector.current.focus();
            } else {
              setInspectorOpen(true);
              window.requestAnimationFrame(() => inspector.current?.focus());
            }
          }}>
            Ir para os detalhes do item selecionado
          </button>
        </div>
        {narrow || !inspectorOpen ? null : (
          <div
            className="sx-split"
            role="separator"
            aria-orientation="vertical"
            aria-label="Largura do painel de detalhes"
            aria-valuemin={SPLIT_MIN}
            aria-valuemax={SPLIT_MAX}
            aria-valuenow={split}
            aria-valuetext={`${split} rem`}
            tabIndex={0}
            onKeyDown={onSplitKey}
            onPointerDown={onSplitDown}
            onPointerMove={onSplitMove}
            onPointerUp={() => (dragging.current = false)}
            onPointerCancel={() => (dragging.current = false)}
            onDoubleClick={() => resize(SPLIT_DEFAULT)}
            title="Arraste ou use as setas para mudar a largura dos detalhes (duplo clique volta ao padrão)"
          />
        )}
        {inspectorOpen ? (
          <div className="sx-inspector" ref={inspector} tabIndex={-1}>
            <StoryInspector story={story} selected={selected} onSelect={select} onMore={onMore} />
          </div>
        ) : null}
      </div>
      {ancestry ? (
        <p className={`sx-ancestry${story.ancestry?.complete ? ' is-complete' : ''}`} role="note">
          {ancestry}
        </p>
      ) : null}
      <EvidenceLegend layout={layout} processes={processes} offPath={extent.offPath} />
      <StoryTimeline story={story} selected={selected} onSelect={select} />
    </>
  );

  return (
    <div className="sx" onKeyDown={expanded ? (e) => {
      if (e.key !== 'Escape' || browseBranch !== null) return;
      setExpanded(false);
      expandButton.current?.focus();
    } : undefined}>
      <PathStrip
        story={story}
        layout={layout}
        selected={view === 'graph' ? selected : null}
        onSelect={(id) => put({ node: id, view: narrow ? 'graph' : null })}
        coverage={notices ? { issues, windowText, open: noticesOpen, onToggle: toggleNotices } : undefined}
      />
      {notices ? (
        <details
          id="sx-notices"
          ref={noticesRef}
          className={`sx-notices${issues > 0 ? ' has-issues' : ''}`}
          open={noticesOpen}
          onToggle={(e) => setNoticesOpen(e.currentTarget.open)}
        >
          <summary>
            <strong>Telemetria no período</strong>
            {windowText ? ` · janela de ${windowText}` : ''} ·{' '}
            {issues > 0 ? `${formatNumber(issues)} ${issues === 1 ? 'aviso pode deixar' : 'avisos podem deixar'} o quadro incompleto` : 'nenhum aviso'}
          </summary>
          {notices}
        </details>
      ) : null}
      <p className="sr-only" aria-live="polite">
        {selectionName ? `Selecionado: ${selectionName}` : ''}
      </p>
      <Card flush className={`sx-card${expanded ? ' is-expanded' : ''}`}>
        <div className="sx-toolbar" role="group" aria-label="Como ver a investigação">
          <Segmented<View>
            legend="Vista"
            value={view}
            onChange={(v) => put({ view: v === 'list' ? 'list' : narrow ? 'graph' : null })}
            options={[
              { value: 'graph', label: 'Grafo' },
              { value: 'list', label: 'Lista' },
            ]}
          />
          {view === 'graph' ? (
            <>
              <Segmented<GraphMode>
                legend="Leitura do grafo"
                value={mode}
                onChange={setMode}
                options={[
                  { value: 'path', label: 'Caminho da detecção' },
                  { value: 'full', label: 'Explorar árvore', disabled: onlyPath ? `A árvore completa é o próprio caminho: ${lower(onlyPath)}.` : undefined },
                ]}
              />
              {onlyPath ? (
                <p className="sx-tree-note" role="note">
                  <Icon name="info" size={13} /> {askedFull ? 'Mostrando o caminho da detecção. ' : ''}
                  {onlyPath}.
                </p>
              ) : null}
              <details className="sx-more">
                <summary>
                  Atividade e filtros
                  {activity !== 'actor' || ARTIFACT_KINDS.some((k) => !filters[k]) ? <span className="sx-more-dot" aria-label="alterados" /> : null}
                </summary>
                <div className="sx-more-body">
                  {mode === 'full' ? (
                    <label className="check-inline">
                      <input type="checkbox" checked={showAll} onChange={(e) => { setToggled(new Set()); setShowAll(e.target.checked); }} />
                      Desenhar todos os processos
                    </label>
                  ) : null}
                  <label className="sx-field">
                    <span>Atividade no grafo</span>
                    <select value={activity} onChange={(e) => setActivity(e.target.value as GraphActivity)}>
                      <option value="actor">{story.alert ? 'Só do processo da detecção' : 'Só do processo investigado'}</option>
                      <option value="all">De todos os processos</option>
                      <option value="none">Só processos</option>
                    </select>
                  </label>
                  <fieldset className="sx-filters">
                    <legend className="sr-only">Tipos de atividade mostrados</legend>
                    {ARTIFACT_KINDS.map((kind) => (
                      <label key={kind} className="check-inline" title={`${KIND_LABEL[kind][1]} como nós do grafo`}>
                        <input
                          type="checkbox"
                          checked={filters[kind]}
                          disabled={activity === 'none'}
                          onChange={(e) => setFilters({ ...filters, [kind]: e.target.checked })}
                        />
                        <Icon name={KIND_ICON[kind]} size={13} /> {FILTER_TEXT[kind]}
                      </label>
                    ))}
                  </fieldset>
                </div>
              </details>
              {fullDiffers ? (
                <button type="button" className="btn btn-small" onClick={() => openBranch('')}>
                  Localizar processos
                </button>
              ) : null}
              <button type="button" className="btn btn-small" aria-pressed={inspectorOpen} onClick={() => setInspectorOpen(!inspectorOpen)}>
                Detalhes
              </button>
              <button ref={expandButton} type="button" className="btn btn-small" aria-pressed={expanded} onClick={() => setExpanded(!expanded)}>
                <Icon name={expanded ? 'close' : 'maximize'} size={14} /> {expanded ? 'Fechar tela ampliada' : 'Ampliar'}
              </button>
            </>
          ) : null}
          {actions ? <div className="sx-actions">{actions}</div> : null}
        </div>
        {view === 'graph' ? graphView : <div className="sx-list">{list}</div>}
      </Card>
      {browseBranch !== null ? (
        <Modal title={browseBranch ? 'Processos do ramo' : 'Processos fora do caminho'} onClose={() => setBrowseBranch(null)}>
          <div className="stack">
            <SearchInput label="Buscar processo" placeholder="Executável, PID ou GUID" value={branchSearch} onChange={(e) => setBranchSearch(e.target.value)} />
            <p className="muted small" role="status">{formatNumber(branchMembers.length)} processos</p>
            <ul className="sx-branch-list">
              {branchMembers.map((node) => (
                <li key={node.guid}>
                  <button type="button" onClick={() => {
                    const id = processId(node.guid);
                    select(id);
                    reveal(id);
                    setInspectorOpen(true);
                    setBrowseBranch(null);
                  }}>
                    <span><strong>{processLabel(node)}</strong> <span className="muted">PID {node.pid}</span></span>
                    {node.detections.total ? <span className="muted">{node.detections.total} det.</span> : null}
                    <code>{node.path || node.guid}</code>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </Modal>
      ) : null}
    </div>
  );
}
