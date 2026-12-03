import { useState, type ReactNode } from 'react';
import { useParams, useSearchParams } from 'react-router';
import { ApiError } from '../../api/client';
import {
  storyApi,
  type CoverageSource,
  type IncidentStory,
  type Prevalence,
  type StoryBounds,
  type StoryBucket,
  type StoryLink,
  type StoryLosses,
  type StoryNode,
  type StoryTrigger,
} from '../../api/story';
import { Confidence } from '../../components/Confidence';
import { ContextLink } from '../../components/ContextLink';
import { useNotify } from '../../components/Notices';
import { Badge, Breadcrumbs, Card, Field, InlineError, Loadable, Mono, PageHeader, SeverityBadge, Time } from '../../components/ui';
import { Icon } from '../../components/icons';
import { useAsync, type AsyncState } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatBytes, formatNumber } from '../../lib/format';
import { ALERT_STATUS_LABEL, label } from '../../lib/labels';
import { deviceHref, processTreeHref } from '../../lib/routes';
import { ChainSteps } from '../devices/DeviceBehaviorCard';
import { StoryExplorer } from './StoryExplorer';
import { gapNotes } from './lossGaps';
import './incidentStory.css';

/**
 * História do incidente (backend `openedr/incident_story.py`, docs/features/historia-do-incidente.md): from a detection
 * (`/alerts/:id/story`) or a process of a device (`/devices/:id/story?guid=…`), the ancestors and the
 * descendants several levels deep, what each process did (files, connections, DNS) and the detections and behavioral
 * observations hung on it, with the prevalence in the organisation. Every item says how it is tied to its process:
 * by guid (strong) or by PID inside the process's life on the host (weak, never read as causality).
 */

const DEPTHS = [1, 2, 4, 8];
const NODES = [50, 150, 500];
const WINDOWS = [1, 6, 24, 72];
const ITEMS = [5, 20, 100];
const DEFAULT_BOUNDS: Required<StoryBounds> = { depth: 4, nodes: 150, window_h: 6, items: 20 };
const MAX_ITEMS = 100;
/** Deeper trees keep their order but stop indenting past this many levels (narrow screens). */
const MAX_INDENT = 12;

const END_REASON: Record<StoryNode['end_reason'], string> = {
  exit: 'encerrado',
  pid_reused: 'PID reutilizado depois',
  window: 'até o fim da janela',
};

/** The engine's `info` is the console's `informational` (the same badge as every other severity). */
function severityOf(s: string): string {
  return s === 'info' ? 'informational' : s || 'unknown';
}

export function LinkBadge({ link }: { link: StoryLink }) {
  if (link === 'alert') {
    return (
      <Badge tone="info" title="Dados do alerta do console: a telemetria não tem a linha deste evento (fora da retenção ou ainda não gravada)">
        registro da detecção
      </Badge>
    );
  }
  return link === 'guid' ? (
    <Badge tone="success" title="Processo identificado pelo agente: a linha traz o GUID deste processo">
      observado
    </Badge>
  ) : (
    <Badge tone="warning" title="Associado por PID e horário: a linha não traz o GUID; o PID coincide com a vida do processo no host. Não prova autoria">
      associado
    </Badge>
  );
}

function ExeMismatch({ exe, match }: { exe: string; match: boolean }) {
  if (match || !exe) return null;
  return (
    <Badge tone="danger" title={`O executável da linha é ${exe}: provável PID reutilizado que a telemetria não viu`}>
      executável diferente
    </Badge>
  );
}

function prevalenceText(p: Prevalence | null): string | null {
  if (!p) return null;
  return `${formatNumber(p.hosts)} ${p.hosts === 1 ? 'host' : 'hosts'} · ${formatNumber(p.occurrences)} ${p.occurrences === 1 ? 'ocorrência' : 'ocorrências'}`;
}

function PrevalenceLine({ node, days }: { node: StoryNode; days: number }) {
  const parts: [string, string | null][] = [
    ['Hash', prevalenceText(node.prevalence.sha256)],
    ['Imagem', prevalenceText(node.prevalence.path)],
    ['Linha de comando', prevalenceText(node.prevalence.cmdline)],
  ];
  const shown = parts.filter(([, v]) => v !== null);
  if (shown.length === 0) return null;
  return (
    <div className="story-prevalence" aria-label="Prevalência na organização">
      <span className="field-label">Prevalência na organização ({days} dias)</span>{' '}
      {shown.map(([k, v]) => (
        <span key={k} className="story-chip">
          {k}: {v}
        </span>
      ))}
    </div>
  );
}

function bucketTitle(name: string, bucket: StoryBucket<unknown>): string {
  return bucket.truncated
    ? `${name} (${formatNumber(bucket.items.length)} de ${formatNumber(bucket.total)})`
    : `${name} (${formatNumber(bucket.total)})`;
}

function Activity<T extends { event_id: string; observed_at: string | null; link: StoryLink; exe: string; exe_match: boolean }>({
  name,
  bucket,
  render,
}: {
  name: string;
  bucket: StoryBucket<T>;
  render: (item: T) => ReactNode;
}) {
  if (bucket.total === 0) return null;
  return (
    <details className="details">
      <summary>{bucketTitle(name, bucket)}</summary>
      <ul className="story-items" aria-label={name}>
        {bucket.items.map((item) => (
          <li key={item.event_id}>
            <Time value={item.observed_at} /> {render(item)} <LinkBadge link={item.link} />{' '}
            <ExeMismatch exe={item.exe} match={item.exe_match} />
          </li>
        ))}
      </ul>
      {bucket.truncated ? <p className="muted small">Cortado pelo limite de itens por processo.</p> : null}
    </details>
  );
}

function Detections({ node }: { node: StoryNode }) {
  const b = node.detections;
  if (b.total === 0) return null;
  return (
    <div className="story-detections">
      <span className="field-label">{bucketTitle('Detecções', b)}</span>
      <ul className="story-items" aria-label="Detecções">
        {b.items.map((d) => (
          <li key={d.event_id} className={d.trigger ? 'story-trigger-item' : undefined} aria-current={d.trigger ? 'true' : undefined}>
            <SeverityBadge severity={d.severity || 'unknown'} /> <Confidence value={d.confidence} />{' '}
            {d.alert_id ? <ContextLink to={`/alerts/${encodeURIComponent(d.alert_id)}`}>{d.name || d.policy_id}</ContextLink> : d.name}
            {d.alert_status ? <span className="muted small"> · {label(ALERT_STATUS_LABEL, d.alert_status)}</span> : null}{' '}
            <Time value={d.observed_at} /> <LinkBadge link={d.link} />{' '}
            {d.trigger ? (
              <Badge tone="critical" title="A detecção que abriu esta história">
                abriu esta história
              </Badge>
            ) : null}{' '}
            {d.outside_window ? (
              <Badge tone="neutral" title="Buscada à parte: o evento está fora da janela da história">
                fora da janela
              </Badge>
            ) : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

function Observations({ node }: { node: StoryNode }) {
  const b = node.observations;
  if (b.total === 0) return null;
  return (
    <div className="story-detections">
      <span className="field-label">{bucketTitle('Observações do motor comportamental (modo sombra)', b)}</span>
      <ul className="story-items" aria-label="Observações">
        {b.items.map((o) => (
          <li key={o.detection_id || o.event_id}>
            <SeverityBadge severity={severityOf(o.severity)} /> <Confidence value={o.confidence} /> <Mono>{o.rule_id || '—'}</Mono>{' '}
            {o.rule_title} <Time value={o.observed_at} /> <LinkBadge link={o.link} />
            <details>
              <summary>{o.chain ? `Cadeia: ${formatNumber(o.chain.steps.length)} passos` : 'Cadeia'}</summary>
              <ChainSteps chain={o.chain} rejected={o.chain_rejected} />
            </details>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** DOM id of a process card (the trigger banner jumps to it). A guid has ':' in it: fine for an id, not for a selector. */
export function nodeAnchor(guid: string): string {
  return `proc-${guid.replace(/[^A-Za-z0-9_-]/g, '-')}`;
}

function NodeCard({ node, story }: { node: StoryNode; story: IncidentStory }) {
  const root = node.relation === 'root';
  const fired = !!story.trigger?.node && story.trigger.node === node.guid;
  return (
    <div
      id={nodeAnchor(node.guid)}
      tabIndex={-1}
      className={`proc ${root ? 'proc-current' : ''} ${fired ? 'proc-trigger' : ''}`}
      aria-current={root ? 'true' : undefined}
      aria-label={`Processo ${node.path || node.guid}`}
    >
      <div className="proc-head">
        <strong>{node.path || '(processo)'}</strong>
        <span className="muted">
          {' '}
          PID {node.pid || '?'}
          {node.ppid ? ` · PPID ${node.ppid}` : ''}
          {node.user || node.uid ? ` · usuário ${node.user || node.uid}` : ''}
        </span>{' '}
        {root ? <Badge tone="info">processo investigado</Badge> : null}{' '}
        {node.source === 'lineage' ? (
          <Badge tone="neutral" title="Mais antigo que a telemetria: o nó que o agente fotografou na detecção">
            da cadeia do alerta
          </Badge>
        ) : null}
        <div className="cell-sub">
          {node.start ? (
            <>
              <Time value={node.start} /> → {node.end_reason === 'window' ? END_REASON.window : <><Time value={node.end} /> ({END_REASON[node.end_reason]})</>}
            </>
          ) : (
            'início desconhecido'
          )}
          {node.execs > 1 ? ` · ${formatNumber(node.execs)} execs` : ''} · <Mono>{node.guid}</Mono>
        </div>
      </div>
      {node.cmdline ? <div className="mono pre-wrap proc-cmd">{node.cmdline}</div> : null}
      <PrevalenceLine node={node} days={story.limits.prevalence_days} />
      <Detections node={node} />
      <Observations node={node} />
      <Activity
        name="Arquivos"
        bucket={node.files}
        render={(f) => (
          <>
            {f.action} <Mono>{f.target_path}</Mono>
            {f.dest_path ? <> → <Mono>{f.dest_path}</Mono></> : null}
            {f.count > 1 ? <span className="muted small"> ×{formatNumber(f.count)}</span> : null}
          </>
        )}
      />
      <Activity
        name="Conexões"
        bucket={node.network}
        render={(c) => (
          <>
            {c.direction} {c.protocol} <Mono>{`${c.remote_address}:${c.remote_port}`}</Mono>
            {c.sni ? <> ({c.sni})</> : null}
            <span className="muted small">
              {' '}
              ↑{formatBytes(c.bytes_sent)} ↓{formatBytes(c.bytes_received)}
            </span>
          </>
        )}
      />
      <Activity
        name="DNS"
        bucket={node.dns}
        render={(q) => (
          <>
            <Mono>{q.query}</Mono> <span className="muted small">{q.query_type}</span>
          </>
        )}
      />
      {node.guid ? (
        <ContextLink className="btn-link" to={processTreeHref(story.device_id, { guid: node.guid, at: node.start })}>
          Árvore de processos deste nó
        </ContextLink>
      ) : null}
    </div>
  );
}

/**
 * The tree depth first from its first ancestor: each process of the chain, its next step first (the chain reads
 * straight down to the process and its descendants), then the other processes it started (an ancestor's siblings of
 * the chain), children by start.
 */
export function storyOrder(nodes: StoryNode[]): { node: StoryNode; indent: number }[] {
  const ancestors = nodes.filter((n) => n.relation === 'ancestor').sort((a, b) => a.level - b.level);
  const root = nodes.find((n) => n.relation === 'root');
  const children = new Map<string, StoryNode[]>();
  for (const n of nodes) {
    if (n.relation !== 'descendant' && n.relation !== 'sibling') continue;
    children.set(n.parent_guid, [...(children.get(n.parent_guid) ?? []), n]);
  }
  for (const list of children.values()) list.sort((a, b) => (a.start ?? '').localeCompare(b.start ?? '') || a.guid.localeCompare(b.guid));
  if (!root) return ancestors.map((node, i) => ({ node, indent: i }));
  const chain = [...ancestors, root];
  const out: { node: StoryNode; indent: number }[] = [];
  const seen = new Set<string>();
  const walk = (node: StoryNode, indent: number) => {
    if (seen.has(node.guid)) return;
    seen.add(node.guid);
    out.push({ node, indent });
    const at = chain.indexOf(node);
    if (at >= 0 && at < chain.length - 1) walk(chain[at + 1]!, indent + 1);
    for (const c of children.get(node.guid) ?? []) walk(c, indent + 1);
  };
  walk(chain[0]!, 0);
  return out;
}

/** What the caps on the ancestors' other children left out ("3 outros processos dos ancestrais ficaram de fora…"). */
export function siblingsCutText(story: IncidentStory): string {
  const s = story.siblings;
  const caps = s ? ` (até ${formatNumber(s.per_parent)} por ancestral e ${formatNumber(s.max)} no total, dentro do teto de ${formatNumber(story.limits.nodes)} processos)` : '';
  if (!s || s.omitted <= 0) return `outros processos iniciados pelos ancestrais ficaram de fora${caps}`;
  return `${formatNumber(s.omitted)} ${s.omitted === 1 ? 'outro processo iniciado pelos ancestrais ficou' : 'outros processos iniciados pelos ancestrais ficaram'} de fora${caps}`;
}

function TruncationNotice({ story }: { story: IncidentStory }) {
  const t = story.truncated;
  const l = story.limits;
  const cut = [
    t.ancestors ? `há ancestrais além de ${l.ancestors}` : null,
    t.depth ? `há descendentes abaixo de ${l.depth} níveis` : null,
    t.nodes ? `o teto de ${l.nodes} processos cortou descendentes` : null,
    t.items ? `alguma lista passou de ${l.items} itens por processo` : null,
    t.siblings ? siblingsCutText(story) : null,
  ].filter(Boolean);
  if (cut.length === 0) return null;
  return (
    <p className="state state-warning" role="status">
      História recortada pelos limites: {cut.join('; ')}. Aumente os limites acima para ver mais.
    </p>
  );
}

const TRIGGER_REASON: Record<string, string> = {
  not_in_telemetry:
    'A telemetria não tem a linha deste evento (fora da retenção, ou a ingestão ainda não a gravou): o item abaixo foi reconstruído do registro do alerta.',
  process_not_in_story:
    'O processo desta detecção não faz parte desta história (ela foi aberta em outro processo). Amplie a janela ou abra a história pela detecção.',
  process_not_found: 'O processo desta detecção não foi encontrado na telemetria nem na cadeia do alerta.',
};

/**
 * The detection that opened the story, first: what fired, when, on which process, and where the evidence came from.
 * It is always in the answer (`story.trigger`), whatever the window and the item limit cut.
 */
function TriggerBanner({ story }: { story: IncidentStory }) {
  const t: StoryTrigger | null | undefined = story.trigger;
  const alert = story.alert;
  if (!t || !alert) return null;
  const node = t.node ? story.nodes.find((n) => n.guid === t.node) : undefined;
  const jump = () => {
    if (!node) return;
    const el = document.getElementById(nodeAnchor(node.guid));
    el?.scrollIntoView({ block: 'center' });
    el?.focus({ preventScroll: true });
  };
  return (
    <section className="story-trigger" aria-label="Evento que abriu a história">
      <div className="story-trigger-icon" aria-hidden="true">
        <Icon name="warning" size={18} />
      </div>
      <div className="story-trigger-body">
        <div className="story-trigger-kicker">Evento que abriu esta história</div>
        <div className="story-trigger-title">
          <SeverityBadge severity={alert.severity} /> <Confidence value={alert.confidence} />{' '}
          <ContextLink to={`/alerts/${encodeURIComponent(alert.id)}`}>{alert.title || 'Detecção'}</ContextLink>
        </div>
        <div className="story-trigger-meta">
          <span>
            <Time value={t.observed_at ?? alert.observed_at} />
          </span>
          {node ? (
            <span>
              no processo <Mono>{node.path || node.guid}</Mono> (PID {node.pid || '?'})
            </span>
          ) : null}
          <span>
            {t.source === 'alert' ? (
              <Badge tone="warning" title={TRIGGER_REASON.not_in_telemetry}>
                reconstruído do alerta
              </Badge>
            ) : t.source === 'telemetry' ? (
              <Badge tone="success" title="A linha da detecção está na telemetria">
                evento na telemetria
              </Badge>
            ) : null}
          </span>
          {!t.in_window ? <Badge tone="neutral">fora da janela</Badge> : null}
        </div>
        {t.reason && TRIGGER_REASON[t.reason] ? <p className="story-trigger-reason">{TRIGGER_REASON[t.reason]}</p> : null}
      </div>
      <div className="story-trigger-actions">
        {node ? (
          <button type="button" className="btn btn-small" onClick={jump}>
            Ir para o processo
          </button>
        ) : null}
        {t.event_id ? (
          <ContextLink className="btn btn-small" to={`/investigation/events/${encodeURIComponent(t.event_id)}/related`}>
            Eventos relacionados
          </ContextLink>
        ) : null}
      </div>
    </section>
  );
}

/** The smallest window that reaches back to the process's start (72 h when even that does not). */
export function windowToCover(story: IncidentStory): number | null {
  const root = story.nodes.find((n) => n.relation === 'root');
  const anchor = story.window.anchor_at ? Date.parse(story.window.anchor_at) : NaN;
  const start = root?.start ? Date.parse(root.start) : NaN;
  if (!Number.isFinite(anchor) || !Number.isFinite(start)) return null;
  const hours = Math.ceil((anchor - start) / 3_600_000);
  const next = WINDOWS.find((w) => w >= hours) ?? WINDOWS[WINDOWS.length - 1]!;
  return next > story.limits.window_hours ? next : null;
}

function BeforeWindowNotice({ story, onWiden }: { story: IncidentStory; onWiden?: (hours: number) => void }) {
  if (!story.before_window) return null;
  const root = story.nodes.find((n) => n.relation === 'root');
  const wider = windowToCover(story);
  return (
    <p className="state state-info story-before" role="status">
      <span>
        O processo investigado começou antes da janela
        {root?.start ? (
          <>
            {' '}
            (em <Time value={root.start} />)
          </>
        ) : null}
        : o que ele fez antes de <Time value={story.window.from} /> não está listado.
      </span>{' '}
      {wider && onWiden ? (
        <button type="button" className="btn btn-small" onClick={() => onWiden(wider)}>
          Ampliar a janela para {wider} h
        </button>
      ) : null}
    </p>
  );
}

function BoundsForm({ bounds, onChange }: { bounds: Required<StoryBounds>; onChange: (b: Required<StoryBounds>) => void }) {
  const pick = (key: keyof StoryBounds, values: number[], text: string, fmt: (v: number) => string) => (
    <Field label={text}>
      <select value={bounds[key]} onChange={(e) => onChange({ ...bounds, [key]: Number(e.target.value) })}>
        {values.map((v) => (
          <option key={v} value={v}>
            {fmt(v)}
          </option>
        ))}
      </select>
    </Field>
  );
  return (
    <form className="filters filters-plain" aria-label="Limites da história" onSubmit={(e) => e.preventDefault()}>
      {pick('depth', DEPTHS, 'Níveis de descendentes', (v) => String(v))}
      {pick('nodes', NODES, 'Processos no total', (v) => String(v))}
      {pick('window_h', WINDOWS, 'Janela (antes e depois)', (v) => `${v} h`)}
      {pick('items', ITEMS, 'Itens por processo e tipo', (v) => String(v))}
    </form>
  );
}

/** The story as a plain list: every process a card with everything it did (the textual twin of the graph). */
function StoryList({ story }: { story: IncidentStory }) {
  const rows = storyOrder(story.nodes);
  return (
    <>
      <TriggerBanner story={story} />
      {story.alert?.chain ? (
        <section aria-label="Cadeia comportamental do alerta" className="story-chain">
          <h3>Cadeia comportamental do alerta</h3>
          <p className="muted small">
            <SeverityBadge severity={story.alert.severity} /> <Confidence value={story.alert.confidence} />
          </p>
          <ChainSteps chain={story.alert.chain} rejected="" />
        </section>
      ) : null}
      <h3>Processos e o que cada um fez</h3>
      <p className="muted small">
        {formatNumber(story.nodes.length)} processos, do mais antigo ao mais novo; o recuo é quem iniciou quem. Ligações:{' '}
        <LinkBadge link="guid" /> observada (a linha traz o GUID do processo) · <LinkBadge link="pid_window" /> associada (só o PID e o horário
        coincidem com a vida do processo).
      </p>
      <ol className="tree" aria-label="História do incidente">
        {rows.map(({ node, indent }) => (
          <li key={node.guid} aria-level={indent + 1} style={{ marginLeft: `${Math.min(indent, MAX_INDENT) * 1.25}rem` }}>
            <NodeCard node={node} story={story} />
          </li>
        ))}
      </ol>
    </>
  );
}

const SOURCE_LABEL: Record<CoverageSource['source'], string> = {
  process: 'Processos',
  files: 'Arquivos',
  network: 'Rede',
  dns: 'DNS',
  detections: 'Detecções',
};

/** "22 min", "3 h 10 min": how late the agent's oldest queued batch is. */
function ago(seconds: number): string {
  const min = Math.round(seconds / 60);
  return min < 60 ? `${min} min` : `${Math.floor(min / 60)} h${min % 60 ? ` ${min % 60} min` : ''}`;
}

const FEEDS: CoverageSource['source'][] = ['files', 'network', 'dns'];

function count(n: number, one: string, many: string): string {
  return `${formatNumber(n)} ${n === 1 ? one : many}`;
}

/** Whether the file, network and DNS rows of the window name the process that made them, in words. */
export function identityText(sources: CoverageSource[]): string | null {
  const feeds = sources.filter((s) => FEEDS.includes(s.source) && s.rows > 0 && s.identified !== undefined);
  if (feeds.length === 0) return null;
  const named = feeds.reduce((n, s) => n + (s.identified ?? 0), 0);
  const rows = feeds.reduce((n, s) => n + s.rows, 0);
  if (named === 0) {
    return 'Arquivos, rede e DNS desta janela não trazem a identidade do processo (o agente deste dispositivo não a envia nesses feeds): são associados a um processo pelo PID e pelo horário.';
  }
  if (named === rows) return 'Arquivos, rede e DNS desta janela nomeiam o processo que os fez: a ligação é observada, não inferida.';
  return `Identidade do processo nas linhas da janela: ${feeds
    .map((s) => `${SOURCE_LABEL[s.source].toLowerCase()} ${formatNumber(s.identified ?? 0)} de ${formatNumber(s.rows)}`)
    .join(' · ')}. As demais são associadas pelo PID e pelo horário.`;
}

function Span({ from, to }: { from: string | null; to: string | null }) {
  if (!from || !to) return null;
  return (
    <>
      {' '}
      entre <Time value={from} /> e <Time value={to} />
    </>
  );
}

/** What the agent lost that can reach the window (the history of its counters), one note per kind of loss. */
function lossNotes(l: StoryLosses): { key: string; node: ReactNode }[] {
  const notes: { key: string; node: ReactNode }[] = [];
  const col = l.collection;
  const parts = [
    col.sensor_samples > 0 ? count(col.sensor_samples, 'amostra perdida pelo sensor', 'amostras perdidas pelo sensor') : '',
    col.sensor_events > 0 ? count(col.sensor_events, 'evento descartado pelo sensor', 'eventos descartados pelo sensor') : '',
    col.sensor_alerts > 0 ? count(col.sensor_alerts, 'alerta descartado pelo sensor', 'alertas descartados pelo sensor') : '',
    col.dropped_rows > 0 ? count(col.dropped_rows, 'linha descartada antes da fila', 'linhas descartadas antes da fila') : '',
  ].filter(Boolean);
  if (parts.length > 0) {
    notes.push({
      key: 'collection',
      node: (
        <>
          Nesta janela o agente deixou de coletar: {parts.join(', ')}
          <Span from={col.from} to={col.to} />. O que foi perdido não aparece na investigação.
        </>
      ),
    });
  }
  if (col.sensor_restarts > 0) {
    notes.push({
      key: 'restarts',
      node: `O sensor reiniciou ${count(col.sensor_restarts, 'vez', 'vezes')} nesta janela: o que ele deixou de ver até voltar não é contado.`,
    });
  }
  const q = l.queue;
  if (q.queue_batches > 0 || q.queue_too_large > 0) {
    const why = [
      q.queue_ttl > 0 ? `${formatNumber(q.queue_ttl)} por tempo na fila` : '',
      q.queue_quota > 0 ? `${formatNumber(q.queue_quota)} por cota de disco` : '',
      q.queue_corrupt > 0 ? `${formatNumber(q.queue_corrupt)} ilegíveis` : '',
      q.queue_too_large > 0 ? `${formatNumber(q.queue_too_large)} itens grandes demais` : '',
    ].filter(Boolean);
    notes.push({
      key: 'queue',
      node: (
        <>
          A fila do agente descartou {count(q.queue_batches, 'lote', 'lotes')} ({formatNumber(q.queue_items)} itens) sem entregar
          {why.length > 0 ? ` (${why.join(', ')})` : ''}: o conteúdo é de algum momento
          <Span from={q.from} to={q.to} /> e pode incluir eventos desta janela.
        </>
      ),
    });
  }
  if (!l.covers_window && l.tracked_since) {
    notes.push({
      key: 'tracked',
      node: (
        <>
          O histórico de perdas deste dispositivo começa em <Time value={l.tracked_since} />: para a parte da janela anterior a isso
          não há registro de perda.
        </>
      ),
    });
  }
  if (l.truncated) notes.push({ key: 'truncated', node: 'Há mais registros de perda do que os somados aqui: os números são um mínimo.' });
  return notes;
}

/**
 * What the window could see: per source, the events the platform holds for the device in it, and anything that says
 * the picture may be incomplete (retention, a queue that is behind, telemetry the agent lost). "No connection listed"
 * must never read as "no connection made". Losses come from the history of the agent's counters when the platform has
 * it for the whole window; only without it are the agent's lifetime totals shown, and named as such.
 */
/** What makes the window's picture possibly incomplete, one note each (the agent's delivery, retention, losses). */
export function coverageNotes(story: IncidentStory): { key: string; node: ReactNode }[] {
  const c = story.coverage;
  if (!c) return [];
  const expired = c.sources.filter((s) => s.expired);
  const a = c.agent;
  const l = c.losses ?? null;
  const lost = a ? (a.queue_losses.queueLostBatches ?? 0) : 0;
  const notes: { key: string; node: ReactNode }[] = [];
  if (expired.length > 0) {
    notes.push({
      key: 'expired',
      node: `${expired.every((s) => s.expired === 'all') ? 'A janela' : 'Parte da janela'} é anterior à retenção de ${expired
        .map((s) => `${SOURCE_LABEL[s.source].toLowerCase()} (${s.retention_days} dias)`)
        .join(', ')}: essas linhas não existem mais na plataforma.`,
    });
  }
  if (!a) notes.push({ key: 'no-status', node: 'O agente ainda não enviou status: não há como avaliar a entrega da telemetria dele.' });
  if (a?.sensor_degraded) {
    notes.push({ key: 'degraded', node: 'O sensor do agente roda em modo degradado: processos, arquivos e rede podem não estar sendo coletados.' });
  }
  if (a && a.datafeed_enabled === false) notes.push({ key: 'datafeed', node: 'O envio de telemetria está desligado neste dispositivo.' });
  if (a && a.backlog_seconds >= 900 && !a.reported_after_window) {
    notes.push({
      key: 'backlog',
      node: `O agente tem telemetria na fila há ${ago(a.backlog_seconds)}: eventos recentes desta janela podem ainda não ter chegado.`,
    });
  }
  if (l) notes.push(...lossNotes(l));
  if (l) notes.push(...gapNotes(l));
  // Without a history that covers the window, the agent's lifetime totals are all there is: shown, and named as such.
  const totalsOnly = !l || !l.covers_window;
  if (a && lost > 0 && totalsOnly) {
    notes.push({
      key: 'lifetime-queue',
      node: `O agente relata ${count(lost, 'lote perdido', 'lotes perdidos')} (${formatNumber(a.queue_losses.queueLostItems ?? 0)} itens) desde a criação da fila. É um contador atual do dispositivo, não desta janela: pode haver lacunas.`,
    });
  }
  if (a && (a.dropped_rows > 0 || a.sensor_lost_samples > 0) && totalsOnly) {
    notes.push({
      key: 'lifetime-collection',
      node: `O agente relata ${formatNumber(a.dropped_rows)} linhas descartadas antes da fila e ${formatNumber(a.sensor_lost_samples)} amostras perdidas pelo sensor (contadores atuais do dispositivo).`,
    });
  }
  return notes;
}

/**
 * How many things the analyst should know before trusting the picture: coverage notes, the process starting before
 * the window, the limits cutting the story, the trigger outside it. The path strip and the folded notices show it.
 */
export function storyIssues(story: IncidentStory): number {
  const t = story.truncated;
  const cut = t.ancestors || t.depth || t.nodes || t.items || t.siblings ? 1 : 0;
  const trigger = story.trigger && story.trigger.node === null && story.trigger.reason && TRIGGER_REASON[story.trigger.reason] ? 1 : 0;
  return coverageNotes(story).length + (story.before_window ? 1 : 0) + cut + trigger;
}

/** The window in hours, from its bounds ("6 h"). */
export function windowHours(story: IncidentStory): string {
  const ms = Date.parse(story.window.to) - Date.parse(story.window.from);
  return Number.isFinite(ms) && ms > 0 ? `${formatNumber(Math.round(ms / 3_600_000))} h` : '';
}

export function CoverageNotice({ story }: { story: IncidentStory }) {
  const c = story.coverage;
  if (!c) return null;
  const a = c.agent;
  const l = c.losses ?? null;
  const notes = coverageNotes(story);
  const identity = identityText(c.sources);
  return (
    <section className="story-coverage" aria-label="Cobertura da janela">
      <span className="field-label">Telemetria no período</span>
      <ul className="story-coverage-sources">
        {c.sources.map((s) => (
          <li
            key={s.source}
            className={s.rows === 0 ? 'is-empty' : undefined}
            title={
              s.rows === 0
                ? 'Nenhum evento desta fonte na janela: pode não ter havido atividade, ou a fonte não cobria o host'
                : `Eventos do dispositivo nesta fonte dentro da janela (retenção de ${s.retention_days} dias)${
                    s.identified !== undefined ? `; ${formatNumber(s.identified)} nomeiam o processo pelo guid` : ''
                  }`
            }
          >
            {SOURCE_LABEL[s.source]} <strong>{s.rows === 0 ? 'nenhum evento' : formatNumber(s.rows)}</strong>
          </li>
        ))}
      </ul>
      {identity ? <p className="muted small story-coverage-identity">{identity}</p> : null}
      {notes.length > 0 ? (
        <ul className="state state-warning story-coverage-warnings" role="status">
          {notes.map((n) => (
            <li key={n.key}>{n.node}</li>
          ))}
        </ul>
      ) : (
        <span className="muted small">
          {l?.covers_window ? (
            <>
              Nenhuma perda registrada pelo agente alcança esta janela (histórico de perdas desde <Time value={l.tracked_since} />
              ).
            </>
          ) : (
            <>
              Sem sinal de perda relatado pelo agente
              {a?.as_of ? (
                <>
                  {' '}
                  (status de <Time value={a.as_of} />)
                </>
              ) : null}
              .
            </>
          )}
        </span>
      )}
    </section>
  );
}

/** What the story covers and what it left out, above either view. */
/** The bounds of the story, out of the way: what they are is always readable, changing them is one click. */
function Limits({ bounds, onChange }: { bounds: Required<StoryBounds>; onChange: (b: Required<StoryBounds>) => void }) {
  return (
    <details className="details story-limits">
      <summary>
        Limites da investigação: janela de {bounds.window_h} h, {bounds.depth} níveis, {bounds.nodes} processos, {bounds.items} itens por
        processo
      </summary>
      <BoundsForm bounds={bounds} onChange={onChange} />
    </details>
  );
}

function StoryNotices({ story, onWiden }: { story: IncidentStory; onWiden?: (hours: number) => void }) {
  const anchor = story.window.anchor;
  const t = story.trigger;
  return (
    <div className="story-notices">
      <p className="muted small">
        Janela de <Time value={story.window.from} /> a <Time value={story.window.to} />
        {anchor === 'alert' ? ', centrada na detecção' : anchor === 'process' ? ', centrada no início do processo' : ''}.
      </p>
      {t && t.node === null && t.reason && TRIGGER_REASON[t.reason] ? (
        <p className="state state-info" role="status">
          {TRIGGER_REASON[t.reason]}
        </p>
      ) : null}
      <BeforeWindowNotice story={story} onWiden={onWiden} />
      <TruncationNotice story={story} />
      <CoverageNotice story={story} />
    </div>
  );
}

/** The device's events over the story's window, in the historical search (a pivot when no process could be drawn). */
export function windowEventsHref(story: IncidentStory): string {
  const p = new URLSearchParams({ tab: 'events', device_id: story.device_id, range: 'custom', from: story.window.from, to: story.window.to, run: '1' });
  return `/investigation?${p.toString()}`;
}

/**
 * No process to draw: what IS known stays on screen (the detection, when it fired and where that came from, the window
 * asked and what it could see) with the ways to keep looking, instead of an empty card.
 */
function MissingProcess({ story, onWiden }: { story: IncidentStory; onWiden?: (hours: number) => void }) {
  const t = story.trigger;
  const at = t?.observed_at ?? story.alert?.observed_at ?? story.window.anchor_at ?? null;
  const wider = WINDOWS.find((w) => w > story.limits.window_hours);
  return (
    <Card title="Processo não encontrado">
      <p className="state state-warning" role="status">
        {onWiden
          ? 'O processo desta detecção não está na telemetria desta janela nem na cadeia que o agente registrou no alerta: não há processos para desenhar.'
          : 'Quando a cópia foi feita, o processo não estava na telemetria da janela nem na cadeia que o agente registrou no alerta.'}
      </p>
      <dl className="si-rows">
        {story.alert ? (
          <div>
            <dt>Detecção</dt>
            <dd>
              <SeverityBadge severity={story.alert.severity} /> {story.alert.title}
            </dd>
          </div>
        ) : null}
        {at ? (
          <div>
            <dt>Disparo</dt>
            <dd>
              <Time value={at} />
              {t?.source === 'alert' ? <span className="muted small"> · registro da detecção (sem linha na telemetria)</span> : null}
            </dd>
          </div>
        ) : null}
        <div>
          <dt>Dispositivo</dt>
          <dd>{story.hostname || story.device_id}</dd>
        </div>
        <div>
          <dt>Janela consultada</dt>
          <dd>
            <Time value={story.window.from} /> a <Time value={story.window.to} />
          </dd>
        </div>
      </dl>
      <CoverageNotice story={story} />
      {onWiden ? (
        <div className="button-row">
          {t?.event_id ? (
            <ContextLink to={`/investigation/events/${encodeURIComponent(t.event_id)}/related`}>Eventos próximos ao disparo</ContextLink>
          ) : null}
          <ContextLink to={windowEventsHref(story)}>Eventos do dispositivo na janela</ContextLink>
          {wider ? (
            <button type="button" className="btn btn-small" onClick={() => onWiden(wider)}>
              Ampliar a janela para {wider} h
            </button>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}

function StoryBody({
  story,
  onWiden,
  onMore,
  actions,
}: {
  story: IncidentStory;
  onWiden: (hours: number) => void;
  onMore?: () => void;
  /** Beside the graph's view controls (keeping the investigation in a case). */
  actions?: ReactNode;
}) {
  if (!story.found) return <MissingProcess story={story} onWiden={onWiden} />;
  return (
    <StoryExplorer
      story={story}
      list={<StoryList story={story} />}
      notices={<StoryNotices story={story} onWiden={onWiden} />}
      issues={storyIssues(story)}
      windowText={windowHours(story)}
      actions={actions}
      onMore={onMore}
    />
  );
}

/**
 * A story kept as case evidence, drawn from the stored copy: the same graph, timeline, inspector and notices, with
 * nothing that would ask the telemetry again (no wider window, no more items).
 */
export function StoredStory({ story }: { story: IncidentStory }) {
  if (!story.found) return <MissingProcess story={story} />;
  return (
    <StoryExplorer
      story={story}
      list={<StoryList story={story} />}
      notices={<StoryNotices story={story} />}
      issues={storyIssues(story)}
      windowText={windowHours(story)}
    />
  );
}

function NoGuid({ fallback }: { fallback?: ReactNode }) {
  return (
    <Card title="História do incidente">
      <p className="muted">
        Esta detecção não traz o guid do processo (agente anterior ao contexto de detecção): sem ele, a história não
        consegue ligar processos com segurança.
      </p>
      {fallback}
    </Card>
  );
}

function StoryScreen({
  state,
  bounds,
  onBounds,
  crumbs,
  subtitle,
  fallback,
}: {
  state: AsyncState<IncidentStory>;
  bounds: Required<StoryBounds>;
  onBounds: (b: Required<StoryBounds>) => void;
  crumbs: { label: string; to?: string }[];
  subtitle: ReactNode;
  fallback?: ReactNode;
}) {
  usePageTitle('História do incidente');
  return (
    <>
      <Breadcrumbs items={[...crumbs, { label: 'História do incidente' }]} />
      <PageHeader title="História do incidente" meta={subtitle} />
      {state.error instanceof ApiError && state.error.code === 'no_process_guid' ? (
        <NoGuid fallback={fallback} />
      ) : (
        <Loadable state={state} loadingText="Montando a história…">
          {(story) => (
            <StoryBody
              story={story}
              onWiden={(hours) => onBounds({ ...bounds, window_h: hours })}
              onMore={bounds.items < MAX_ITEMS ? () => onBounds({ ...bounds, items: MAX_ITEMS }) : undefined}
            />
          )}
        </Loadable>
      )}
      <Limits bounds={bounds} onChange={onBounds} />
    </>
  );
}

/**
 * Keeps the investigation as evidence: the story as it reads now, copied into the detection's case (a versioned
 * document with command-line secrets masked). The telemetry ages out of the data lake; the case must not lose what
 * the analyst saw.
 */
function AttachToCase({ alertId, caseId, bounds }: { alertId: string; caseId: string | null; bounds: Required<StoryBounds> }) {
  const notify = useNotify();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<{ filename: string; sha256: string; masked: number } | null>(null);
  const attach = async () => {
    if (!caseId) return;
    setBusy(true);
    setError(null);
    try {
      const out = await storyApi.snapshot(alertId, caseId, bounds);
      setDone({ filename: out.attachment.filename, sha256: out.attachment.sha256, masked: out.secrets_masked });
      notify('success', 'Investigação anexada ao caso como evidência.');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="story-attach">
      <button
        type="button"
        className="btn btn-small"
        disabled={!caseId || busy}
        onClick={() => void attach()}
        aria-describedby="story-attach-hint"
        title={
          caseId
            ? 'Guarda uma cópia do que está na tela, com credenciais das linhas de comando mascaradas: continua no caso quando a telemetria sair da retenção'
            : undefined
        }
      >
        <Icon name="cases" size={14} /> {busy ? 'Anexando…' : 'Anexar ao caso'}
      </button>
      {caseId ? (
        done ? (
          <span id="story-attach-hint" className="small" role="status" title={`${done.filename} · SHA-256 ${done.sha256}`}>
            Anexada{done.masked > 0 ? ` (${formatNumber(done.masked)} ${done.masked === 1 ? 'segredo mascarado' : 'segredos mascarados'})` : ''} ·{' '}
            <ContextLink to={`/cases/${encodeURIComponent(caseId)}`}>abrir o caso</ContextLink>
          </span>
        ) : (
          <span id="story-attach-hint" className="sr-only">
            Guarda uma cópia do que está na tela no caso da detecção, com credenciais mascaradas.
          </span>
        )
      ) : (
        <span id="story-attach-hint" className="muted small">
          Sem caso vinculado
        </span>
      )}
      <InlineError error={error} />
    </div>
  );
}

/**
 * The "Investigação" tab of a detection (AlertDetailPage): the same story, inside the detection, without leaving it.
 * `guid` false means the detection names no process: the tab says why and where to go instead of a failed request.
 */
export function AlertInvestigation({ alertId, caseId, fallback }: { alertId: string; caseId?: string | null; fallback?: ReactNode }) {
  const [bounds, setBounds] = useState(DEFAULT_BOUNDS);
  const state = useAsync((signal) => storyApi.forAlert(alertId, bounds, signal), [alertId, bounds]);
  if (state.error instanceof ApiError && state.error.code === 'no_process_guid') return <NoGuid fallback={fallback} />;
  return (
    <div className="stack">
      <Loadable state={state} loadingText="Montando a investigação…">
        {(story) => (
          <StoryBody
            story={story}
            onWiden={(hours) => setBounds({ ...bounds, window_h: hours })}
            onMore={bounds.items < MAX_ITEMS ? () => setBounds({ ...bounds, items: MAX_ITEMS }) : undefined}
            actions={<AttachToCase alertId={alertId} caseId={caseId ?? null} bounds={bounds} />}
          />
        )}
      </Loadable>
      <Limits bounds={bounds} onChange={setBounds} />
    </div>
  );
}

/** `/alerts/:id/story`: from a detection's actor process. */
export function AlertStoryPage() {
  const { id = '' } = useParams();
  const [bounds, setBounds] = useState(DEFAULT_BOUNDS);
  const state = useAsync((signal) => storyApi.forAlert(id, bounds, signal), [id, bounds]);
  const story = state.data;
  return (
    <StoryScreen
      state={state}
      bounds={bounds}
      onBounds={setBounds}
      crumbs={[
        { label: 'Detecções', to: '/alerts' },
        { label: story?.alert?.title || 'Detecção', to: `/alerts/${encodeURIComponent(id)}` },
      ]}
      subtitle={
        story ? (
          <>
            {story.alert ? <SeverityBadge severity={story.alert.severity} /> : null}
            {story.alert ? <Confidence value={story.alert.confidence} /> : null}
            <span>
              em <ContextLink to={deviceHref(story.device_id)}>{story.hostname || story.device_id}</ContextLink>
            </span>
          </>
        ) : null
      }
      fallback={<ContextLink to={`/alerts/${encodeURIComponent(id)}`}>Voltar à detecção (árvore de processos por PID)</ContextLink>}
    />
  );
}

/** `/devices/:id/story?guid=…&alert=…&at=…`: from one process of a device. */
export function ProcessStoryPage() {
  const { id = '' } = useParams();
  const [params] = useSearchParams();
  const guid = params.get('guid') ?? '';
  const alertId = params.get('alert') ?? '';
  const at = params.get('at') ?? '';
  const [bounds, setBounds] = useState(DEFAULT_BOUNDS);
  const state = useAsync(
    (signal) => storyApi.forProcess(id, { guid, alert_id: alertId || undefined, at: at || undefined, ...bounds }, signal),
    [id, guid, alertId, at, bounds],
    { enabled: !!guid },
  );
  const story = state.data;
  return (
    <StoryScreen
      state={state}
      bounds={bounds}
      onBounds={setBounds}
      crumbs={[
        { label: 'Dispositivos', to: '/devices' },
        { label: story?.hostname || 'Dispositivo', to: deviceHref(id) },
      ]}
      subtitle={
        <>
          <span>
            Processo <Mono>{guid || '—'}</Mono>
          </span>
          {story?.alert ? (
            <span>
              · da detecção <ContextLink to={`/alerts/${encodeURIComponent(story.alert.id)}`}>{story.alert.title}</ContextLink>
            </span>
          ) : null}
        </>
      }
    />
  );
}
