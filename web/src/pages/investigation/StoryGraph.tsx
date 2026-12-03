import { useCallback, useEffect, useLayoutEffect, useRef, useState, type KeyboardEvent, type PointerEvent } from 'react';
import { Icon, type IconName } from '../../components/icons';
import { formatNumber } from '../../lib/format';
import {
  ARTIFACT_KINDS,
  artifactId,
  edgeLabelAt,
  edgePath,
  type ArtifactGNode,
  type ArtifactKind,
  type Evidence,
  type EvidenceTally,
  type GNode,
  type GraphLayout,
  type ProcessGNode,
  processLabel,
} from './storyGraphModel';
import './storyGraph.css';

/**
 * The canvas of the detection graph: edges in one SVG, nodes as real buttons on top of it (focusable, readable by a
 * screen reader, with the browser's own text truncation). It scrolls natively; dragging the background pans, the
 * controls zoom. Arrow keys walk the tree: left to the parent, right to the next step, up and down among siblings.
 */

export const KIND_ICON: Record<ArtifactKind | 'trigger', IconName> = {
  trigger: 'warning',
  detections: 'detections',
  observations: 'eye',
  files: 'file',
  network: 'globe',
  dns: 'server',
};

export const KIND_LABEL: Record<ArtifactKind, [string, string]> = {
  detections: ['detecção', 'detecções'],
  observations: ['observação em sombra', 'observações em sombra'],
  files: ['arquivo', 'arquivos'],
  network: ['conexão', 'conexões'],
  dns: ['consulta DNS', 'consultas DNS'],
};

/** What a link means, in the words of the legend, the inspector and the screen reader. */
export const EVIDENCE_TEXT: Record<Evidence, { label: string; hint: string }> = {
  observed: { label: 'Observado', hint: 'a linha traz o GUID do processo' },
  associated: { label: 'Associado', hint: 'só PID e horário coincidem com a vida do processo' },
  mixed: { label: 'Misto', hint: 'parte observada pelo GUID, parte associada por PID e horário' },
  alert: { label: 'Registro da detecção', hint: 'dados do alerta do console, sem linha na telemetria' },
};

/** "2 observados, 3 associados por PID e horário" (only the kinds present). */
export function tallyText(t: EvidenceTally): string {
  const parts: string[] = [];
  if (t.observed) parts.push(`${formatNumber(t.observed)} ${t.observed === 1 ? 'observado' : 'observados'} pelo GUID`);
  if (t.associated) parts.push(`${formatNumber(t.associated)} ${t.associated === 1 ? 'associado' : 'associados'} por PID e horário`);
  if (t.alert) parts.push(`${formatNumber(t.alert)} do registro da detecção`);
  return parts.join(', ');
}

function evidenceAria(n: ArtifactGNode): string {
  if (n.evidence === 'observed') return '';
  if (n.evidence === 'associated') return ', associação por PID e janela';
  if (n.evidence === 'alert') return ', registro da detecção';
  return `, evidência mista: ${tallyText(n.tally)}`;
}

const ZOOMS = [0.5, 0.65, 0.8, 1, 1.2];
/** Below this the node text is too small to read: the graph is not shrunk further on its own. */
const READABLE = 0.8;

const ROLE_TAG: Partial<Record<ProcessGNode['role'], string>> = {
  first: '1º observado',
  actor: 'Processo da detecção',
};

function processName(n: ProcessGNode): string {
  return processLabel(n.node);
}

function processAria(n: ProcessGNode, parent: string | null): string {
  const parts = [`Processo ${processName(n)}`, `PID ${n.node.pid || 'desconhecido'}`];
  if (n.node.user || n.node.uid) parts.push(`usuário ${n.node.user || n.node.uid}`);
  if (ROLE_TAG[n.role]) parts.push(ROLE_TAG[n.role]!.toLowerCase());
  // the quieter style of a sibling, in words
  if (n.role === 'sibling') parts.push('fora do caminho da detecção');
  for (const kind of ARTIFACT_KINDS) {
    const c = n.counts[kind];
    if (c > 0) parts.push(`${formatNumber(c)} ${KIND_LABEL[kind][c === 1 ? 0 : 1]}`);
  }
  // who started it, without the mouse: the edge's direction is only drawn
  parts.push(parent ? `iniciado por ${parent}` : n.step === 1 ? 'primeiro processo observado' : 'pai fora da história');
  return parts.join(', ');
}

/** The name of the process a node hangs on (its parent for a process, its owner for an activity), or null. */
function parentName(layout: GraphLayout, id: string): string | null {
  const parent = layout.parentOf.get(id);
  const node = parent ? layout.byId.get(parent) : undefined;
  return node && node.kind === 'process' ? processName(node) : null;
}

function ProcessNode({
  n,
  parent,
  selected,
  activityDrawn,
  onSelect,
  onToggle,
  onArrow,
}: {
  n: ProcessGNode;
  /** The process that started it, when it is drawn. */
  parent: string | null;
  selected: string | null;
  activityDrawn: boolean;
  onSelect: (id: string) => void;
  onToggle: (guid: string) => void;
  onArrow: (id: string, e: KeyboardEvent) => void;
}) {
  const chips = ARTIFACT_KINDS.filter((k) => n.counts[k] > 0);
  const hot = selected === n.id;
  return (
    <div
      className={`sg-node sg-process role-${n.role}${n.onPath ? ' on-path' : ''}${hot ? ' is-selected' : ''}${n.severity ? ` has-sev sev-edge-${n.severity}` : ''}`}
      style={{ left: n.x, top: n.y, width: n.w, height: n.h }}
    >
      {ROLE_TAG[n.role] ? <span className="sg-tag">{ROLE_TAG[n.role]}</span> : null}
      <button
        type="button"
        className="sg-main"
        data-focus={n.id}
        aria-pressed={hot}
        aria-label={processAria(n, parent)}
        title={n.node.cmdline || n.node.path}
        onClick={() => onSelect(n.id)}
        onKeyDown={(e) => onArrow(n.id, e)}
      >
        {n.step !== null ? (
          <span className="sg-step" aria-hidden="true">
            {n.step}
          </span>
        ) : null}
        <span className="sg-icon" aria-hidden="true">
          <Icon name="cpu" size={16} />
        </span>
        <span className="sg-text">
          <span className="sg-name">{processName(n)}</span>
          <span className="sg-sub">
            PID {n.node.pid || '?'}
            {n.node.user || n.node.uid ? ` · ${n.node.user || `uid ${n.node.uid}`}` : ''}
          </span>
        </span>
      </button>
      <div className="sg-chips">
        {activityDrawn
          ? null
          : chips.map((kind) => (
              <button
                key={kind}
                type="button"
                className={`sg-chip kind-${kind}${selected === artifactId(n.guid, kind) ? ' is-selected' : ''}`}
                aria-label={`${formatNumber(n.counts[kind])} ${KIND_LABEL[kind][n.counts[kind] === 1 ? 0 : 1]} de ${processName(n)}`}
                title={`${formatNumber(n.counts[kind])} ${KIND_LABEL[kind][n.counts[kind] === 1 ? 0 : 1]}`}
                onClick={() => onSelect(artifactId(n.guid, kind))}
              >
                <Icon name={KIND_ICON[kind]} size={12} />
                {formatNumber(n.counts[kind])}
              </button>
            ))}
        {n.children > 0 ? (
          <button
            type="button"
            className="sg-chip sg-expander"
            aria-expanded={n.grouped ? undefined : n.childrenShown}
            aria-haspopup={n.grouped ? 'dialog' : undefined}
            aria-label={`${n.grouped ? 'Explorar' : n.childrenShown ? 'Recolher' : 'Mostrar'} ${formatNumber(n.children)} ${n.children === 1 ? 'processo iniciado' : 'processos iniciados'} por ${processName(n)}`}
            title={n.grouped ? 'Ver os processos deste ramo' : n.childrenShown ? 'Recolher os processos iniciados por este' : 'Mostrar os processos iniciados por este'}
            onClick={() => onToggle(n.guid)}
          >
            <Icon name={n.childrenShown ? 'minus' : 'plus'} size={12} />
            {formatNumber(n.children)} <Icon name="cpu" size={12} />
          </button>
        ) : null}
      </div>
    </div>
  );
}

function ArtifactNode({
  n,
  selected,
  onSelect,
  onArrow,
}: {
  n: ArtifactGNode;
  selected: boolean;
  onSelect: (id: string) => void;
  onArrow: (id: string, e: KeyboardEvent) => void;
}) {
  return (
    <button
      type="button"
      className={`sg-node sg-artifact kind-${n.artifact} ev-${n.evidence}${n.weak ? ' is-weak' : ''}${selected ? ' is-selected' : ''}${n.severity ? ` sev-edge-${n.severity}` : ''}`}
      style={{ left: n.x, top: n.y, width: n.w, height: n.h }}
      data-focus={n.id}
      aria-pressed={selected}
      aria-label={`${n.label}${n.sub ? `, ${n.sub}` : ''}${evidenceAria(n)}`}
      title={[n.sub ? `${n.label} · ${n.sub}` : n.label, n.evidence === 'observed' ? '' : `${EVIDENCE_TEXT[n.evidence].label}: ${tallyText(n.tally)}`].filter(Boolean).join('\n')}
      onClick={() => onSelect(n.id)}
      onKeyDown={(e) => onArrow(n.id, e)}
    >
      {n.step !== null ? (
        <span className="sg-step" aria-hidden="true">
          {n.step}
        </span>
      ) : null}
      <span className="sg-icon" aria-hidden="true">
        <Icon name={KIND_ICON[n.artifact]} size={14} />
      </span>
      <span className="sg-text">
        <span className="sg-name">{n.label}</span>
        {n.sub ? <span className="sg-sub">{n.sub}</span> : null}
      </span>
      {n.evidence === 'mixed' ? (
        <span className="sg-mixed" aria-hidden="true">
          {formatNumber(n.tally.observed)}/{formatNumber(n.tally.observed + n.tally.associated + n.tally.alert)}
        </span>
      ) : null}
    </button>
  );
}

/**
 * How to show the chain to the detection when the whole graph does not fit: the largest readable zoom at which the
 * chain fits, the chain's line in the middle; when even the readable zoom cannot hold it, its END (the process of the
 * detection and the event that fired) stays in view and the first ancestors scroll off to the left.
 */
export function framePath(layout: GraphLayout, width: number, height: number): { zoom: number; left: number; top: number } {
  const nodes = layout.path.map((id) => layout.byId.get(id)).filter((n): n is GNode => !!n);
  if (nodes.length === 0) return { zoom: READABLE, left: 0, top: 0 };
  const x1 = Math.min(...nodes.map((n) => n.x));
  const x2 = Math.max(...nodes.map((n) => n.x + n.w));
  const y1 = Math.min(...nodes.map((n) => n.y));
  const y2 = Math.max(...nodes.map((n) => n.y + n.h));
  const margin = 24;
  const room = Math.min((width - 2 * margin) / (x2 - x1), (height - 2 * margin) / (y2 - y1), 1);
  const zoom = [...ZOOMS].reverse().find((z) => z <= room && z >= READABLE) ?? READABLE;
  const fits = (x2 - x1) * zoom + 2 * margin <= width;
  const left = fits ? x1 * zoom - margin : x2 * zoom + margin - width;
  const top = ((y1 + y2) / 2) * zoom - height / 2;
  return { zoom, left: Math.max(0, Math.round(left)), top: Math.max(0, Math.round(top)) };
}

export function StoryGraph({
  layout,
  selected,
  onSelect,
  onToggle,
  activityOf,
  focusKey,
}: {
  layout: GraphLayout;
  selected: string | null;
  onSelect: (id: string) => void;
  onToggle: (guid: string) => void;
  /** Whether a process's activity is drawn as nodes (then its counters would only repeat them). */
  activityOf: (guid: string) => boolean;
  /** Changes when the graph should bring the process of the detection back into view (mode, story). */
  focusKey: string;
}) {
  const viewport = useRef<HTMLDivElement>(null);
  const [zoom, setZoom] = useState(1);
  const drag = useRef<{ x: number; y: number; left: number; top: number } | null>(null);

  const centre = useCallback(
    (id: string | null, scale: number) => {
      const el = viewport.current;
      const node = id ? layout.byId.get(id) : undefined;
      if (!el || !node || typeof el.scrollTo !== 'function') return;
      el.scrollTo({
        left: Math.max(0, (node.x + node.w / 2) * scale - el.clientWidth / 2),
        top: Math.max(0, (node.y + node.h / 2) * scale - el.clientHeight / 2),
      });
    },
    [layout],
  );

  // A new story or another reading of it: the whole graph when it fits at a readable size, else the chain to the
  // detection (first observed … trigger) framed on its own (see `framePath`). Not on every re-layout: opening a branch
  // must not move what the analyst is looking at.
  const pending = useRef<{ left: number; top: number } | null>(null);
  useLayoutEffect(() => {
    const el = viewport.current;
    if (!el || el.clientWidth === 0 || layout.width === 0) return;
    const room = Math.min(el.clientWidth / layout.width, el.clientHeight / layout.height, 1);
    const whole = [...ZOOMS].reverse().find((z) => z <= room);
    if (whole !== undefined && whole >= READABLE) {
      pending.current = null;
      setZoom(whole);
      if (typeof el.scrollTo === 'function') el.scrollTo({ left: 0, top: 0 });
      return;
    }
    const frame = framePath(layout, el.clientWidth, el.clientHeight);
    pending.current = { left: frame.left, top: frame.top };
    setZoom(frame.zoom);
    if (typeof el.scrollTo === 'function') el.scrollTo(pending.current);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusKey]);
  // The canvas takes its new size only after the zoom is applied: scroll again once it has.
  useLayoutEffect(() => {
    const el = viewport.current;
    if (pending.current && el && typeof el.scrollTo === 'function') el.scrollTo(pending.current);
    pending.current = null;
  }, [zoom]);

  // A selection made elsewhere (the path strip, the inspector) is brought into view when it is off screen. Only when
  // the selection itself changes: the first framing and the zoom are the effects above.
  const shown = useRef(selected);
  useEffect(() => {
    if (shown.current === selected) return;
    shown.current = selected;
    const el = viewport.current;
    const node = selected ? layout.byId.get(selected) : undefined;
    if (!el || !node || el.clientWidth === 0) return;
    const left = node.x * zoom;
    const top = node.y * zoom;
    const off =
      left < el.scrollLeft ||
      left + node.w * zoom > el.scrollLeft + el.clientWidth ||
      top < el.scrollTop ||
      top + node.h * zoom > el.scrollTop + el.clientHeight;
    if (off) centre(selected, zoom);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selected]);

  const fit = () => {
    const el = viewport.current;
    if (!el || layout.width === 0) return;
    const wanted = Math.min(el.clientWidth / layout.width, el.clientHeight / layout.height, 1);
    const next = [...ZOOMS].reverse().find((z) => z <= wanted) ?? ZOOMS[0]!;
    setZoom(next);
    if (typeof el.scrollTo === 'function') el.scrollTo({ left: 0, top: 0 });
  };
  const step = (dir: 1 | -1) => {
    const i = ZOOMS.indexOf(zoom);
    setZoom(ZOOMS[Math.min(ZOOMS.length - 1, Math.max(0, i + dir))]!);
  };

  // aria-disabled, not disabled: a disabled button leaves the toolbar's arrow order and loses focus when zoom changes
  const controls: { label: string; icon: IconName; disabled: boolean; run: () => void }[] = [
    { label: 'Aproximar', icon: 'plus', disabled: zoom === ZOOMS[ZOOMS.length - 1], run: () => step(1) },
    { label: 'Afastar', icon: 'minus', disabled: zoom === ZOOMS[0], run: () => step(-1) },
    { label: 'Ajustar à tela', icon: 'fit', disabled: false, run: fit },
    { label: 'Centralizar na detecção', icon: 'target', disabled: false, run: () => centre(layout.trigger ?? layout.actor, zoom) },
  ];
  const [activeControl, setActiveControl] = useState(2);
  const onControlsKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const last = controls.length - 1;
    const moves: Record<string, number> = {
      ArrowRight: (activeControl + 1) % controls.length,
      ArrowLeft: (activeControl + last) % controls.length,
      Home: 0,
      End: last,
    };
    if (!(e.key in moves)) return;
    e.preventDefault();
    const next = moves[e.key]!;
    setActiveControl(next);
    e.currentTarget.querySelector<HTMLElement>(`[data-control="${next}"]`)?.focus();
  };

  const focusNode = (id: string | undefined) => {
    if (!id) return;
    viewport.current?.querySelector<HTMLElement>(`[data-focus="${CSS.escape(id)}"]`)?.focus();
  };
  const onArrow = (id: string, e: KeyboardEvent) => {
    const parent = layout.parentOf.get(id);
    const siblings = parent ? (layout.childrenOf.get(parent) ?? []) : [];
    const at = siblings.indexOf(id);
    let target: string | undefined;
    if (e.key === 'ArrowLeft') target = parent;
    else if (e.key === 'ArrowRight') {
      const kids = layout.childrenOf.get(id) ?? [];
      target = kids.find((k) => layout.path.includes(k)) ?? kids[0];
    } else if (e.key === 'ArrowUp') target = siblings[at - 1];
    else if (e.key === 'ArrowDown') target = siblings[at + 1];
    else return;
    e.preventDefault();
    focusNode(target);
  };

  const onPointerDown = (e: PointerEvent<HTMLDivElement>) => {
    const el = viewport.current;
    if (!el || e.button !== 0 || (e.target as HTMLElement).closest('.sg-node, .sg-controls')) return;
    drag.current = { x: e.clientX, y: e.clientY, left: el.scrollLeft, top: el.scrollTop };
    el.setPointerCapture?.(e.pointerId);
    el.classList.add('is-panning');
  };
  const onPointerMove = (e: PointerEvent<HTMLDivElement>) => {
    const el = viewport.current;
    if (!el || !drag.current) return;
    el.scrollLeft = drag.current.left - (e.clientX - drag.current.x);
    el.scrollTop = drag.current.top - (e.clientY - drag.current.y);
  };
  const onPointerUp = (e: PointerEvent<HTMLDivElement>) => {
    drag.current = null;
    viewport.current?.releasePointerCapture?.(e.pointerId);
    viewport.current?.classList.remove('is-panning');
  };

  return (
    <div className="sg">
      <div
        className="sg-viewport"
        ref={viewport}
        role="group"
        aria-label="Grafo da detecção"
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={onPointerUp}
        onPointerCancel={onPointerUp}
      >
        <div className="sg-canvas" style={{ width: layout.width * zoom, height: layout.height * zoom }}>
          <div className="sg-scale" style={{ width: layout.width, height: layout.height, transform: `scale(${zoom})` }}>
            <svg className="sg-edges" width={layout.width} height={layout.height} aria-hidden="true" focusable="false">
              <defs>
                <marker id="sg-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                  <path d="M0,0.5 L7,4 L0,7.5 z" className="sg-arrow" />
                </marker>
                <marker id="sg-arrow-path" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
                  <path d="M0,0.5 L7,4 L0,7.5 z" className="sg-arrow sg-arrow-path" />
                </marker>
              </defs>
              {layout.edges.map((e) => {
                const from = layout.byId.get(e.from)!;
                const to = layout.byId.get(e.to)!;
                const at = edgeLabelAt(to);
                return (
                  <g key={e.id} className={`sg-edge ev-${e.evidence}${e.weak ? ' is-weak' : ''}${e.onPath ? ' on-path' : ''}`}>
                    <path d={edgePath(from, to)} markerEnd={`url(#${e.onPath ? 'sg-arrow-path' : 'sg-arrow'})`} />
                    {e.label && (e.onPath || layout.nodes.length <= 16 || e.to === selected) ? (
                      <text x={at.x} y={at.y} textAnchor="end">
                        {e.label}
                      </text>
                    ) : null}
                  </g>
                );
              })}
            </svg>
            {layout.nodes.map((n: GNode) =>
              n.kind === 'process' ? (
                <ProcessNode
                  key={n.id}
                  n={n}
                  parent={parentName(layout, n.id)}
                  selected={selected}
                  activityDrawn={activityOf(n.guid)}
                  onSelect={onSelect}
                  onToggle={onToggle}
                  onArrow={onArrow}
                />
              ) : (
                <ArtifactNode key={n.id} n={n} selected={selected === n.id} onSelect={onSelect} onArrow={onArrow} />
              ),
            )}
          </div>
        </div>
      </div>
      {/* APG toolbar: one tab stop, arrows move between the controls, Home and End go to the ends */}
      <div className="sg-controls" role="toolbar" aria-label="Controles do grafo" onKeyDown={onControlsKey}>
        {controls.map((c, i) => (
          <button
            key={c.label}
            type="button"
            className="btn-icon"
            aria-label={c.label}
            title={c.label}
            aria-disabled={c.disabled || undefined}
            tabIndex={i === activeControl ? 0 : -1}
            data-control={i}
            onFocus={() => setActiveControl(i)}
            onClick={() => (c.disabled ? undefined : c.run())}
          >
            <Icon name={c.icon} />
          </button>
        ))}
        <span className="sg-zoom" aria-live="polite">
          {Math.round(zoom * 100)}%
        </span>
      </div>
    </div>
  );
}
