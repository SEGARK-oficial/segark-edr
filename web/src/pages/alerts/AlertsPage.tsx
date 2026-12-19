import { ContextLink } from '../../components/ContextLink';
import { Confidence, hasConfidence } from '../../components/Confidence';
import { DeviceRef } from '../../components/DeviceRef';
import { useCallback, useEffect, useMemo, useState, type FormEvent, type MouseEvent } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { caseHref } from '../../api/cases';
import { consoleApi, type AlertListQuery, type FacetValue } from '../../api/console';
import type { AlertStatus, Severity } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { bucketRange, SeverityHistogramChart } from '../../components/charts';
import { DeleteItem } from '../../components/DeleteItem';
import { FacetGroup, FacetPanel, FilterChips } from '../../components/facets';
import { Icon } from '../../components/icons';
import { Modal } from '../../components/Modal';
import { useNotify, type NoticeOptions } from '../../components/Notices';
import {
  PRESET_LABEL,
  rangeFromParams,
  rangeToParams,
  resolveRange,
  TimeRangeFields,
  type RangeValue,
} from '../../components/TimeRange';
import {
  Badge,
  Button,
  Card,
  CursorPager,
  Field,
  InlineError,
  KeyValue,
  Loadable,
  PageHeader,
  SearchInput,
  SeverityBadge,
  Time,
  UpdatedAt,
} from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { useFitViewport } from '../../hooks/useFitViewport';
import { useMediaQuery } from '../../hooks/useMediaQuery';
import { usePageTitle } from '../../hooks/usePageTitle';
import { usePolling, useUpdatedAt } from '../../hooks/usePolling';
import { useTogglePref } from '../../lib/theme';
import { formatLocal, formatNumber, formatUtc, parseDate, plural, shortId } from '../../lib/format';
import {
  ALERT_SOURCE_LABEL,
  ALERT_STATUSES,
  ALERT_STATUS_LABEL,
  CLOSING_STATUSES,
  OPEN_STATUSES,
  SEVERITIES,
  SEVERITY_LABEL,
  THREAT_SOURCES,
  THREAT_SOURCE_LABEL,
  ALERT_CATEGORIES,
  ALERT_CATEGORY_LABEL,
  label,
} from '../../lib/labels';
import { mitreName, mitreShown } from '../../lib/mitre';
import { AlertPreview } from './AlertPreview';
import { AssignDialog } from './AssignDetection';
import { LinkCaseDialog } from '../cases/CaseDialogs';
import { AuthorizationBadge, CategoryBadge } from './AgentTamperCard';
import { PolicyCategoryBadge } from './PolicyEventCard';
import { scanTargetText } from './DetectionContext';
import { ResolutionPresets } from './resolution';
import { repeatLabel, updateAuthorizedLabel } from './repeats';

const LIMIT = 50;
/** The queue refreshes itself while the tab is visible (no event stream for lists). */
const REFRESH_MS = 30_000;
const SOURCES = ['detection', 'av'] as const;
/**
 * With no severity chosen the queue hides the informational detections (telemetry-grade findings that drown it):
 * it asks for every other severity. `info=1` lists them too; choosing "Informativa" in the panel is explicit.
 */
export const DEFAULT_SEVERITIES: Severity[] = SEVERITIES.filter((s) => s !== 'informational');

export interface DetectionFilters {
  status: AlertStatus[];
  severity: Severity[];
  /** With no severity chosen: list the informational detections too (`info=1`). */
  informational: boolean;
  source: string[];
  /** Detection origin (contract §7.6 `threat_source`). */
  threatSource: string[];
  /** Alert category (`agent_tamper` = "Adulteração do agente"). */
  category: string[];
  deviceId: string;
  mitre: string;
  policyId: string;
  q: string;
  mine: boolean;
  unassigned: boolean;
  /** Newest first unless the analyst picks another order (`sort=priority|oldest`). */
  sort: 'priority' | 'recent' | 'oldest';
  range: RangeValue;
}

function csv<T extends string>(value: string | null, allowed: readonly T[]): T[] {
  if (!value) return [];
  return value.split(',').filter((v): v is T => (allowed as readonly string[]).includes(v));
}

/** Filters live in the URL (shareable, bookmarkable). Without `status` the queue shows open
 * detections; `status=` (empty) means every status. Without `severity` it hides the informational ones
 * unless `info=1` (`DEFAULT_SEVERITIES`). `det` is the previewed detection. */
export function filtersFromParams(params: URLSearchParams): DetectionFilters {
  return {
    status: params.has('status') ? csv(params.get('status'), ALERT_STATUSES) : [...OPEN_STATUSES],
    severity: csv(params.get('severity'), SEVERITIES),
    informational: params.get('info') === '1',
    source: csv(params.get('source'), SOURCES),
    threatSource: csv(params.get('threat_source'), THREAT_SOURCES),
    category: csv(params.get('category'), ALERT_CATEGORIES),
    deviceId: params.get('device_id') ?? '',
    mitre: params.get('mitre') ?? '',
    policyId: params.get('policy_id') ?? '',
    q: params.get('q') ?? '',
    mine: params.get('mine') === '1',
    unassigned: params.get('mine') !== '1' && params.get('unassigned') === '1',
    sort: params.get('sort') === 'priority' ? 'priority' : params.get('sort') === 'oldest' ? 'oldest' : 'recent',
    range: rangeFromParams(params, 'any'),
  };
}

export function filtersToParams(f: DetectionFilters, keep?: URLSearchParams): URLSearchParams {
  const p = new URLSearchParams();
  p.set('status', f.status.join(','));
  if (f.severity.length) p.set('severity', f.severity.join(','));
  else if (f.informational) p.set('info', '1');
  if (f.source.length) p.set('source', f.source.join(','));
  if (f.threatSource.length) p.set('threat_source', f.threatSource.join(','));
  if (f.category.length) p.set('category', f.category.join(','));
  if (f.deviceId) p.set('device_id', f.deviceId);
  if (f.mitre) p.set('mitre', f.mitre);
  if (f.policyId) p.set('policy_id', f.policyId);
  if (f.q.trim()) p.set('q', f.q.trim());
  if (f.mine) p.set('mine', '1');
  if (f.unassigned) p.set('unassigned', '1');
  if (f.sort !== 'recent') p.set('sort', f.sort);
  if (f.range.preset !== 'any') rangeToParams(f.range, p);
  const det = keep?.get('det');
  if (det) p.set('det', det);
  return p;
}

function toQuery(f: DetectionFilters, me: string | undefined): AlertListQuery {
  return {
    status: f.status.join(','),
    severity: (f.severity.length || f.informational ? f.severity : DEFAULT_SEVERITIES).join(','),
    source: f.source.join(','),
    threat_source: f.threatSource.join(',') || undefined,
    category: f.category.join(',') || undefined,
    device_id: f.deviceId || undefined,
    mitre: f.mitre || undefined,
    policy_id: f.policyId || undefined,
    q: f.q.trim() || undefined,
    assignee_id: f.mine ? me : undefined,
    unassigned: f.unassigned || undefined,
  };
}

/** A selected value that the facet no longer lists stays visible (count 0) so it can be unchecked. */
function withSelected(values: FacetValue[] | undefined, selected: string[]): FacetValue[] {
  const list = values ?? [];
  const missing = selected.filter((s) => s && !list.some((v) => v.value === s)).map((value) => ({ value, count: 0 }));
  return [...list, ...missing];
}

const RANGE_PRESETS: RangeValue['preset'][] = ['any', '24h', '7d', '30d', 'custom'];

/**
 * Coming back from a detection: the queue finds the row that was opened, scrolls it into view and focuses its link,
 * so the analyst continues where they were (the filters and the period are already in the URL). Per tab and per
 * filter set; storage that throws or is missing just means no restoring.
 */
const LAST_OPENED = 'openedr.alerts.opened';

function rememberOpened(filterKey: string, id: string): void {
  try {
    window.sessionStorage.setItem(LAST_OPENED, JSON.stringify({ filterKey, id }));
  } catch {
    // private window or blocked storage
  }
}

function takeOpened(filterKey: string): string | null {
  try {
    const raw = window.sessionStorage.getItem(LAST_OPENED);
    if (!raw) return null;
    const last = JSON.parse(raw) as { filterKey?: string; id?: string };
    if (last.filterKey !== filterKey || !last.id) return null;
    window.sessionStorage.removeItem(LAST_OPENED);
    return last.id;
  } catch {
    return null;
  }
}

/** The first technique, and the others one click away (a long list made the rows two lines tall). */
function MitreCell({ mitre: stored }: { mitre: string[] }) {
  const [open, setOpen] = useState(false);
  // ATT&CK v20.1, as the platform stores them (lib/mitre.ts); a former id would show as its successor
  const mitre = mitreShown(stored).map((m) => m.id);
  if (mitre.length === 0) return <>—</>;
  const all = mitre.map((m) => (mitreName(m) ? `${m} · ${mitreName(m)}` : m)).join('\n');
  if (mitre.length === 1 || open) {
    return (
      <span className="mitre-cell" title={all}>
        {mitre.join(', ')}
      </span>
    );
  }
  return (
    <span className="mitre-cell" title={all}>
      {mitre[0]}{' '}
      <button
        type="button"
        className="mitre-more"
        aria-expanded={false}
        aria-label={`Mostrar mais ${mitre.length - 1} ${mitre.length === 2 ? 'técnica' : 'técnicas'}: ${mitre.slice(1).join(', ')}`}
        onClick={(e) => {
          e.stopPropagation();
          setOpen(true);
        }}
      >
        +{mitre.length - 1}
      </button>
    </span>
  );
}

const TODAY_TIME = new Intl.DateTimeFormat('pt-BR', { hour: '2-digit', minute: '2-digit' });
const DAY_TIME = new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

/** The queue's time: "14:05" today, "27/11 14:05" before (the full date and UTC on hover, like `Time`). */
export function queueTimeText(date: Date, now = new Date()): string {
  const sameDay = date.getFullYear() === now.getFullYear() && date.getMonth() === now.getMonth() && date.getDate() === now.getDate();
  return sameDay ? TODAY_TIME.format(date) : DAY_TIME.format(date);
}

function QueueTime({ value }: { value: string | null | undefined }) {
  const date = parseDate(value);
  if (!date) return <Time value={value} />;
  return (
    <time dateTime={date.toISOString()} title={`${formatLocal(date)} · ${formatUtc(date)}`}>
      {queueTimeText(date)}
    </time>
  );
}

/** One number of the queue's summary; a button when it filters the queue. */
function Kpi({
  label: text,
  value,
  hint,
  tone,
  active,
  onClick,
}: {
  label: string;
  value: number | null | undefined;
  hint?: string;
  tone?: 'danger';
  active?: boolean;
  onClick?: () => void;
}) {
  const body = (
    <>
      <span className="kpi-value">{value === undefined || value === null ? '—' : formatNumber(value)}</span>
      <span className="kpi-label">{text}</span>
    </>
  );
  const className = `kpi${tone ? ` kpi-${tone}` : ''}${active ? ' kpi-active' : ''}`;
  return onClick ? (
    <button type="button" className={className} title={hint} aria-pressed={active} onClick={onClick}>
      {body}
    </button>
  ) : (
    <div className={className} title={hint}>
      {body}
    </div>
  );
}

export function AlertsPage() {
  usePageTitle('Detecções');
  const auth = useAuth();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const preview = params.get('det');
  const filterKey = useMemo(() => {
    const p = new URLSearchParams(params);
    p.delete('det');
    return p.toString();
  }, [params]);
  const filters = useMemo(() => filtersFromParams(new URLSearchParams(filterKey)), [filterKey]);
  const query = useMemo(() => toQuery(filters, auth.user?.id), [filters, auth.user?.id]);
  const [cursors, setCursors] = useState<string[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [text, setText] = useState(filters.q);

  useEffect(() => {
    setCursors([]);
    setSelected(new Set());
    setText(filters.q);
  }, [filters]);

  const cursor = cursors[cursors.length - 1];
  const list = useAsync((signal) => consoleApi.alerts({ ...query, ...resolveRange(filters.range), sort: filters.sort, limit: LIMIT, cursor }, signal), [query, cursor]);
  const facets = useAsync((signal) => consoleApi.alertFacets({ ...query, ...resolveRange(filters.range) }, signal), [query]);
  useEffect(() => {
    if (!list.data) return;
    const id = takeOpened(filterKey);
    if (!id) return;
    const link = document.querySelector<HTMLElement>(`[data-alert-row="${CSS.escape(id)}"] .cell-main a`);
    if (!link) return;
    link.scrollIntoView?.({ block: 'center' });
    link.focus();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [list.data]);

  // flushSync: a checkbox driven by the URL must not flicker back while the router transition runs.
  const apply = (change: Partial<DetectionFilters>) =>
    setParams(filtersToParams({ ...filters, ...change }, params), { flushSync: true });
  const setPreview = useCallback(
    (id: string | null) =>
      setParams(
        (current) => {
          const next = new URLSearchParams(current);
          if (id) next.set('det', id);
          else next.delete('det');
          return next;
        },
        { replace: true },
      ),
    [setParams],
  );
  const closePreview = useCallback(() => setPreview(null), [setPreview]);
  const reloadList = list.reload;
  const reloadFacets = facets.reload;
  const reloadAll = useCallback(() => {
    reloadList();
    reloadFacets();
  }, [reloadList, reloadFacets]);
  const [autoRefresh, setAutoRefresh] = useTogglePref('openedr.alerts.autorefresh', true);
  const [showFilters, setShowFilters] = useTogglePref('openedr.alerts.filters', false);
  const [showOverview, setShowOverview] = useTogglePref('openedr.alerts.overview', true);
  // With the preview open the list keeps its room: below a very wide window the filters step aside (the button
  // brings them back and closes the preview) instead of squeezing the list between them and the panel.
  const roomy = useMediaQuery('(min-width: 1680px)');
  const facetsShown = showFilters && (!preview || roomy);
  const page = useFitViewport<HTMLDivElement>();
  usePolling(reloadAll, REFRESH_MS, autoRefresh);
  const updatedAt = useUpdatedAt(list.loading, list.data);

  const f = facets.data?.facets;
  const canTriage = auth.can('analyst');
  const items = useMemo(() => list.data?.items ?? [], [list.data]);
  const allSelected = items.length > 0 && items.every((a) => selected.has(a.id));
  const deviceLabel = (id: string) => f?.device.find((d) => d.value === id)?.label ?? shortId(id);

  // The view tabs (Abertas, Minhas, Sem responsável, Encerradas) already say which statuses are
  // listed: a status chip appears only for a narrower choice made in the filter panel.
  const sameSet = (a: readonly string[], b: readonly string[]) => a.length === b.length && b.every((x) => a.includes(x));
  const severityDefault = filters.severity.length === 0;
  const hiddenInformational = f?.severity.find((v) => v.value === 'informational')?.count ?? 0;
  const statusFromView = sameSet(filters.status, OPEN_STATUSES) || sameSet(filters.status, CLOSING_STATUSES);
  const chips = [
    ...(statusFromView ? [] : filters.status).map((s) => ({
      key: `status-${s}`,
      text: `Status: ${ALERT_STATUS_LABEL[s]}`,
      onRemove: () => apply({ status: filters.status.filter((x) => x !== s) }),
    })),
    // The default hides the informational detections: said as a chip, and removing it lists them too.
    ...(severityDefault
      ? [
          filters.informational
            ? { key: 'sev-info', text: 'Com informativas', onRemove: () => apply({ informational: false }) }
            : {
                key: 'sev-default',
                text: `Informativas ocultas${hiddenInformational ? ` (${formatNumber(hiddenInformational)})` : ''}`,
                onRemove: () => apply({ informational: true }),
              },
        ]
      : filters.severity.map((s) => ({
          key: `sev-${s}`,
          text: `Severidade: ${SEVERITY_LABEL[s]}`,
          onRemove: () => apply({ severity: filters.severity.filter((x) => x !== s) }),
        }))),
    ...filters.source.map((s) => ({
      key: `src-${s}`,
      text: `Origem: ${label(ALERT_SOURCE_LABEL, s)}`,
      onRemove: () => apply({ source: filters.source.filter((x) => x !== s) }),
    })),
    ...filters.threatSource.map((s) => ({
      key: `ts-${s}`,
      text: `Fonte: ${label(THREAT_SOURCE_LABEL, s)}`,
      onRemove: () => apply({ threatSource: filters.threatSource.filter((x) => x !== s) }),
    })),
    ...filters.category.map((s) => ({
      key: `cat-${s}`,
      text: `Categoria: ${label(ALERT_CATEGORY_LABEL, s)}`,
      onRemove: () => apply({ category: filters.category.filter((x) => x !== s) }),
    })),
    ...(filters.mitre ? [{ key: 'mitre', text: `MITRE: ${filters.mitre}`, onRemove: () => apply({ mitre: '' }) }] : []),
    ...(filters.deviceId
      ? [{ key: 'dev', text: `Dispositivo: ${deviceLabel(filters.deviceId)}`, onRemove: () => apply({ deviceId: '' }) }]
      : []),
    ...(filters.policyId
      ? [{ key: 'pol', text: `Regra: ${filters.policyId}`, onRemove: () => apply({ policyId: '' }) }]
      : []),
    ...(filters.q ? [{ key: 'q', text: `Texto: “${filters.q}”`, onRemove: () => apply({ q: '' }) }] : []),
    ...(filters.range.preset !== 'any'
      ? [
          {
            key: 'range',
            text: `Período: ${PRESET_LABEL[filters.range.preset]}`,
            onRemove: () => apply({ range: { preset: 'any' } }),
          },
        ]
      : []),
  ];
  const facetCount =
    filters.severity.length +
    filters.source.length +
    filters.threatSource.length +
    filters.category.length +
    (filters.mitre ? 1 : 0) +
    (filters.deviceId ? 1 : 0) +
    (filters.policyId ? 1 : 0);

  const toggle = (id: string) =>
    setSelected((s) => {
      const next = new Set(s);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const onRowClick = (e: MouseEvent<HTMLTableRowElement>, id: string) => {
    if ((e.target as HTMLElement).closest('a, button, input, label, select, textarea')) return;
    setPreview(id);
  };
  const histogram = facets.data?.histogram;
  const statusCount = (status: AlertStatus) => f?.status.find((v) => v.value === status)?.count;
  const count = facets.data?.critical_unassigned ?? 0;
  const view = filters.mine ? 'mine' : filters.unassigned ? 'unassigned'
    : filters.status.length && filters.status.every((s) => CLOSING_STATUSES.includes(s)) ? 'closed'
    : filters.status.length === OPEN_STATUSES.length && OPEN_STATUSES.every((s) => filters.status.includes(s)) ? 'open' : '';
  // Not gated on list.loading: the 30 s refresh would unmount the bulk bar and drop what the analyst
  // had chosen in it. A filter or page change already clears the selection itself.
  const visibleSelection = items.filter((a) => selected.has(a.id)).map((a) => a.id);
  const chooseView = (key: string) => apply({
    status: key === 'closed' ? [...CLOSING_STATUSES] : [...OPEN_STATUSES],
    mine: key === 'mine',
    unassigned: key === 'unassigned',
  });
  // Step through the page's detections from the preview, without going back to the list.
  const onStep = useMemo(() => {
    const index = items.findIndex((a) => a.id === preview);
    if (index < 0) return undefined;
    return {
      previous: index > 0 ? () => setPreview(items[index - 1].id) : null,
      next: index < items.length - 1 ? () => setPreview(items[index + 1].id) : null,
    };
  }, [items, preview, setPreview]);

  return (
    <div
      ref={page.ref}
      className={`detections-page${preview ? ' has-side-panel' : ''}${page.fit ? ' page-fit' : ''}`}
    >
      <PageHeader
        title="Detecções"
        subtitle="Priorize detecções, revise evidências e acompanhe a triagem."
        meta={<UpdatedAt at={updatedAt} live={autoRefresh} />}
        actions={
          <>
            <TimeRangeFields value={filters.range} onChange={(range) => apply({ range })} presets={RANGE_PRESETS} />
            <Button
              icon={autoRefresh ? 'pause' : 'play'}
              aria-pressed={autoRefresh}
              onClick={() => setAutoRefresh(!autoRefresh)}
              title="Recarrega a fila a cada 30 segundos enquanto esta aba estiver visível"
            >
              Atualização automática
            </Button>
            <Button icon="refresh" onClick={reloadAll}>
              Atualizar
            </Button>
            <Button
              variant="ghost"
              icon={showOverview ? 'chevronUp' : 'chevronDown'}
              aria-pressed={showOverview}
              onClick={() => setShowOverview(!showOverview)}
            >
              {showOverview ? 'Ocultar resumo' : 'Mostrar resumo'}
            </Button>
            {auth.can('analyst') ? (
              <Link className="btn btn-ghost" to="/alerts/exceptions">
                Exceções
              </Link>
            ) : null}
          </>
        }
      />
      {showOverview ? (
        <section className="detection-overview" aria-label="Resumo das detecções">
          <div className="detection-kpis">
            <Kpi label="Detecções" value={facets.data?.total} hint="Na vista, no período e nos filtros escolhidos" />
            <Kpi
              label="Novas"
              value={statusCount('new')}
              active={sameSet(filters.status, ['new'])}
              onClick={() => apply({ status: ['new'], mine: false, unassigned: false })}
            />
            <Kpi
              label="Em andamento"
              value={statusCount('in_progress')}
              active={sameSet(filters.status, ['in_progress'])}
              onClick={() => apply({ status: ['in_progress'], mine: false, unassigned: false })}
            />
            <Kpi
              label="Críticas sem responsável"
              value={count}
              tone={count > 0 ? 'danger' : undefined}
              active={filters.unassigned && sameSet(filters.severity, ['critical'])}
              onClick={() => setParams({ severity: 'critical', unassigned: '1' })}
              hint="Abertas, em toda a organização"
            />
            <Kpi label="Dispositivos afetados" value={facets.data?.devices_total} />
          </div>
          <Card className="histogram-card detection-trend">
            <div className="card-head">
              <h2>
                Tendência de detecções
                <span className="muted small">
                  {' '}
                  · por {histogram?.bucket === 'hour' ? 'hora' : 'dia'}
                  {filters.range.preset === 'any' ? ' · últimos 7 dias' : ` · ${PRESET_LABEL[filters.range.preset].toLowerCase()}`}
                </span>
              </h2>
              <ul className="legend legend-counts" aria-label="Detecções por severidade (filtra a fila)">
                {SEVERITIES.filter((sev) => sev !== 'unknown' && (sev !== 'informational' || !severityDefault || filters.informational)).map((sev) => (
                  <li key={sev}>
                    <Link to={`/alerts?${filtersToParams({ ...filters, severity: [sev] }).toString()}`}>
                      <span className={`swatch fill-${sev}`} aria-hidden="true" /> {SEVERITY_LABEL[sev]}{' '}
                      <strong>{formatNumber(f?.severity.find((v) => v.value === sev)?.count ?? 0)}</strong>
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
            {histogram ? (
              <SeverityHistogramChart
                data={histogram}
                onSelect={(b) => apply({ range: { preset: 'custom', ...bucketRange(b, histogram.bucket) } })}
              />
            ) : (
              <div className="histogram-placeholder" aria-hidden="true" />
            )}
          </Card>
        </section>
      ) : null}
      <div className="detection-toolbar">
        <div className="detection-views queue-views" role="group" aria-label="Vistas de detecções">
          {([['open', 'Abertas'], ['mine', 'Minhas'], ['unassigned', 'Sem responsável'], ['closed', 'Encerradas']] as const).map(([key, name]) => (
            <Button key={key} variant={view === key ? 'secondary' : 'ghost'} aria-pressed={view === key} onClick={() => chooseView(key)}>{name}</Button>
          ))}
        </div>
        <form
          className="queue-search detection-search"
          role="search"
          aria-label="Buscar nas detecções"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            apply({ q: text });
          }}
        >
          {!facetsShown ? (
            <Button
              icon="filter"
              onClick={() => {
                setShowFilters(true);
                if (preview && !roomy) closePreview();
              }}
              aria-expanded={false}
            >
              Filtros{facetCount ? ` (${facetCount})` : ''}
            </Button>
          ) : null}
          <SearchInput
            label="Texto"
            className="queue-search-box"
            placeholder="Título, executável, linha de comando, regra ou hostname"
            value={text}
            onChange={(e) => setText(e.target.value)}
            maxLength={200}
          />
          <Button type="submit" variant="primary">
            Buscar
          </Button>
        </form>
        <label className="detection-sort">
          <span>Ordenar</span>
          <select value={filters.sort} onChange={(e) => apply({ sort: e.target.value as DetectionFilters['sort'] })}>
            <option value="recent">Mais recentes</option><option value="priority">Mais críticas</option><option value="oldest">Mais antigas</option>
          </select>
        </label>
      </div>
      <div className="detection-workspace">
        <div className={`queue${facetsShown ? '' : ' facets-hidden'}`}>
          <FacetPanel
            label="Filtros de detecções"
            activeCount={facetCount}
            onClear={() => setParams(new URLSearchParams())}
            onHide={() => setShowFilters(false)}
            hidden={!facetsShown}
          >
            {facets.error ? <InlineError error={facets.error} /> : null}
            <FacetGroup
              title="Status"
              values={withSelected(f?.status, filters.status)}
              selected={filters.status}
              labelFor={(v) => label(ALERT_STATUS_LABEL, v.value)}
              onChange={(next) => apply({ status: next as AlertStatus[] })}
            />
            <FacetGroup
              title="Severidade"
              values={withSelected(f?.severity, filters.severity).filter((v) => v.value !== 'unknown' || v.count > 0)}
              selected={filters.severity}
              labelFor={(v) => label(SEVERITY_LABEL, v.value)}
              decorate={(v) => <span className={`swatch fill-${v.value}`} aria-hidden="true" />}
              onChange={(next) => apply({ severity: next as Severity[] })}
            />
            <FacetGroup
              title="Origem"
              values={withSelected(f?.source, filters.source)}
              selected={filters.source}
              labelFor={(v) => label(ALERT_SOURCE_LABEL, v.value)}
              onChange={(next) => apply({ source: next })}
            />
            <FacetGroup
              title="Categoria"
              values={withSelected(f?.category, filters.category)}
              selected={filters.category}
              labelFor={(v) => label(ALERT_CATEGORY_LABEL, v.value)}
              onChange={(next) => apply({ category: next })}
              emptyText="Nenhuma detecção de adulteração do agente."
            />
            <FacetGroup
              title="Fonte da detecção"
              values={withSelected(f?.threat_source, filters.threatSource)}
              selected={filters.threatSource}
              labelFor={(v) => label(THREAT_SOURCE_LABEL, v.value)}
              onChange={(next) => apply({ threatSource: next })}
              defaultOpen={false}
              emptyText="Nenhuma detecção com a origem informada pelo agente."
            />
            <FacetGroup
              title="MITRE ATT&CK"
              single
              values={withSelected(f?.mitre, [filters.mitre])}
              selected={filters.mitre ? [filters.mitre] : []}
              onChange={(next) => apply({ mitre: next[0] ?? '' })}
              emptyText="Nenhuma técnica nestas detecções."
            />
            <FacetGroup
              title="Dispositivo"
              single
              values={withSelected(f?.device, [filters.deviceId])}
              selected={filters.deviceId ? [filters.deviceId] : []}
              labelFor={(v) => v.label || shortId(v.value)}
              onChange={(next) => apply({ deviceId: next[0] ?? '' })}
            />
            <FacetGroup
              title="Detector (regra)"
              single
              values={withSelected(f?.policy, [filters.policyId])}
              selected={filters.policyId ? [filters.policyId] : []}
              onChange={(next) => apply({ policyId: next[0] ?? '' })}
              emptyText="Nenhuma regra nestas detecções."
            />
          </FacetPanel>

          <section className="queue-main" aria-label="Resultados">
            <FilterChips chips={chips} onClear={() => setParams(new URLSearchParams())} />

            {canTriage && visibleSelection.length > 0 ? (
              <BulkBar
                ids={visibleSelection}
                names={Object.fromEntries(items.map((a) => [a.id, a.title || '(sem título)']))}
                onDeleted={() => {
                  if (preview && selected.has(preview)) closePreview();
                  setSelected(new Set());
                  reloadAll();
                }}
                onDone={(message, options) => {
                  notify('success', message, options);
                  setSelected(new Set());
                  reloadAll();
                }}
              />
            ) : null}

            <Loadable
              state={list}
              skeleton="table"
              loadingText="Carregando as detecções…"
              isEmpty={(d) => d.items.length === 0 && cursors.length === 0}
              empty="Nenhuma detecção com estes filtros. Amplie o período ou remova filtros."
            >
              {(data) => (
                <>
                  <div className="table-scroll" tabIndex={0} role="region" aria-label="Resultados das detecções">
                    <table className="table table-dense table-spine clickable-rows detection-table table-cards">
                      <caption className="sr-only">Lista de detecções</caption>
                      <thead>
                        <tr>
                          {canTriage ? (
                            <th scope="col" className="col-check">
                              <input
                                type="checkbox"
                                aria-label="Selecionar todas desta página"
                                checked={allSelected}
                                onChange={(e) =>
                                  setSelected(e.target.checked ? new Set(data.items.map((a) => a.id)) : new Set())
                                }
                              />
                            </th>
                          ) : null}
                          <th scope="col">Severidade</th>
                          <th scope="col" className="detection-time">Detectada</th>
                          <th scope="col">Detecção</th>
                          <th scope="col">Dispositivo</th>
                          <th scope="col" className="detection-technical">MITRE</th>
                          <th scope="col">Status</th>
                          <th scope="col" className="detection-secondary">Responsável</th>
                          <th scope="col">
                            <span className="sr-only">Pré-visualizar</span>
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.items.map((a) => (
                          <tr
                            key={a.id}
                            data-alert-row={a.id}
                            className={`spine-${a.severity}${selected.has(a.id) ? ' row-selected' : ''}${
                              preview === a.id ? ' row-current' : ''
                            }`}
                            onClick={(e) => onRowClick(e, a.id)}
                          >
                            {canTriage ? (
                              <td className="col-check">
                                <input
                                  type="checkbox"
                                  aria-label={`Selecionar detecção ${a.title}`}
                                  checked={selected.has(a.id)}
                                  onChange={() => toggle(a.id)}
                                />
                              </td>
                            ) : null}
                            <td data-label="Severidade">
                              <SeverityBadge severity={a.severity} />
                              {hasConfidence(a.summary?.behavior?.confidence) ? (
                                <div className="cell-sub">
                                  <Confidence value={a.summary?.behavior?.confidence} whenKnown />
                                </div>
                              ) : null}
                            </td>
                            <td className="detection-time" data-label="Detectada">
                              <QueueTime value={a.last_seen ?? a.observed_at} />
                            </td>
                            <td className="cell-main">
                              {/* one line: the title gives way (ellipsis, full text on hover), the badges never do */}
                              <div className="detection-line">
                                <ContextLink
                                  className="detection-title"
                                  title={a.title || undefined}
                                  to={`/alerts/${a.id}`}
                                  onClick={() => rememberOpened(filterKey, a.id)}
                                >
                                  {a.title || '(sem título)'}
                                </ContextLink>
                                <CategoryBadge alert={a} />
                                <PolicyCategoryBadge alert={a} />
                                <AuthorizationBadge value={a.summary?.authorized} check={a.summary?.authorization_check} shutdown={a.summary?.host_shutdown} shutdownState={a.summary?.shutdown_state} />
                                {Number(a.summary?.occurrences ?? 1) > 1 ? (
                                  <span
                                    className="occurrences"
                                    title={repeatLabel(a.summary, a.first_seen, a.last_seen) ?? 'A mesma ação vista mais vezes na mesma janela'}
                                  >
                                    ×{a.summary?.occurrences}
                                  </span>
                                ) : null}
                                {a.summary?.update_authorized ? (
                                  <Badge tone="neutral" title={updateAuthorizedLabel(a.summary) ?? undefined}>
                                    atualização do agente
                                  </Badge>
                                ) : null}
                              </div>
                              {a.summary?.requested_by_user || a.summary?.requested_by_uid ? (
                                <div className="cell-sub">
                                  Pedido por{' '}
                                  <span className="mono">
                                    {a.summary.requested_by_user || `uid ${a.summary.requested_by_uid}`}
                                    {a.summary.component ? ` · ${a.summary.component}` : ''}
                                  </span>
                                </div>
                              ) : null}
                              {a.summary?.exe || a.summary?.path ? (
                                <div className="cell-sub mono truncate" title={a.summary.exe || a.summary.path || undefined}>
                                  {scanTargetText(
                                    { kind: a.summary.target_kind, path: a.summary.path, region: a.summary.region, pid: a.summary.pid },
                                    a.summary.scan_type,
                                  ) ||
                                    a.summary.exe ||
                                    a.summary.path}
                                </div>
                              ) : null}
                            </td>
                            <td data-label="Dispositivo" className="cell-host">
                              <DeviceRef
                                deviceId={a.device_id}
                                hostname={a.hostname}
                                deleted={a.device_deleted}
                                fallback={shortId(a.device_id)}
                              />
                            </td>
                            <td className="mono detection-technical">
                              <MitreCell mitre={a.mitre ?? []} />
                            </td>
                            <td data-label="Status">
                              {/* plain text: the view tab already says open or closed; colour stays with the severity */}
                              <span className={`status-text status-${a.status}`}>{label(ALERT_STATUS_LABEL, a.status)}</span>
                            </td>
                            <td className="detection-secondary" data-label="Responsável">
                              {a.assignee_id ? (
                                a.assignee_id === auth.user?.id ? 'Você' : a.assignee_name || shortId(a.assignee_id)
                              ) : (
                                <span className="muted" title="Sem responsável">
                                  —
                                </span>
                              )}
                            </td>
                            <td className="col-action">
                              <button
                                type="button"
                                className="btn-icon"
                                aria-label={`Pré-visualizar ${a.title || 'detecção'}`}
                                aria-pressed={preview === a.id}
                                onClick={() => setPreview(preview === a.id ? null : a.id)}
                              >
                                <Icon name="panel" />
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  {data.items.length === 0 ? <p className="muted">Não há mais detecções.</p> : null}
                  <CursorPager
                    page={cursors.length}
                    hasNext={!!data.next_cursor}
                    onPrevious={() => {
                      setCursors((c) => c.slice(0, -1));
                      setSelected(new Set());
                    }}
                    onNext={() => {
                      if (data.next_cursor) setCursors((c) => [...c, data.next_cursor as string]);
                      setSelected(new Set());
                    }}
                  />
                </>
              )}
            </Loadable>
          </section>
        </div>
        {preview ? <AlertPreview id={preview} onClose={closePreview} onChanged={reloadAll} onStep={onStep} /> : null}
      </div>
    </div>
  );
}

function BulkBar({
  ids,
  names,
  onDone,
  onDeleted,
}: {
  ids: string[];
  names: Record<string, string>;
  onDone: (message: string, options?: NoticeOptions) => void;
  onDeleted: () => void;
}) {
  const auth = useAuth();
  const navigate = useNavigate();
  const { pathname, search } = useLocation();
  const [status, setStatus] = useState<AlertStatus>('in_progress');
  const [resolution, setResolution] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [dialog, setDialog] = useState<'confirm' | 'assign' | 'link' | null>(null);
  const closing = CLOSING_STATUSES.includes(status);
  const valid = !closing || resolution.trim().length > 0;
  const n = ids.length;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!valid || busy) return;
    // Closing takes the detections out of the open queue for everyone: several at once ask first.
    if (closing && n > 1) setDialog('confirm');
    else void apply();
  };

  const apply = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await consoleApi.bulkTriage(ids, status, closing ? resolution.trim() : undefined);
      setResolution('');
      setDialog(null);
      onDone(`${plural(res?.updated ?? n, 'detecção atualizada', 'detecções atualizadas')}.`);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  // The dialogs stay outside the <form>: a portal still bubbles React events to its React parent, so
  // a submit inside a dialog (the case search) would otherwise apply the status form as well.
  return (
    <div className="bulk-bar" role="group" aria-label="Ações para as detecções selecionadas">
      <strong>{plural(n, 'selecionada', 'selecionadas')}</strong>
      <div className="button-row">
        <Button onClick={() => setDialog('assign')}>Atribuir…</Button>
        <Button onClick={() => setDialog('link')}>Vincular a caso</Button>
      </div>
      <span className="bulk-bar-end">
        <DeleteItem kind="alert" items={ids.map((id) => ({ id, name: names[id] ?? id }))} onDeleted={onDeleted} />
      </span>
      <form className="bulk-status" onSubmit={submit} aria-label="Alterar status das detecções selecionadas">
        <Field label="Novo status">
          <select value={status} onChange={(e) => setStatus(e.target.value as AlertStatus)}>
            {ALERT_STATUSES.map((s) => (
              <option key={s} value={s}>
                {ALERT_STATUS_LABEL[s]}
              </option>
            ))}
          </select>
        </Field>
        {closing ? (
          <>
            <Field label="Resolução (obrigatória para encerrar)" required>
              <input value={resolution} onChange={(e) => setResolution(e.target.value)} required maxLength={2000} />
            </Field>
            <ResolutionPresets status={status} onPick={setResolution} />
          </>
        ) : null}
        <Button type="submit" variant="primary" loading={busy && dialog !== 'confirm'} disabled={!valid}>
          Aplicar aos selecionados
        </Button>
        {dialog === 'confirm' ? null : <InlineError error={error} />}
      </form>
      {dialog === 'confirm' ? (
        <Modal title={`Encerrar ${n} detecções?`} onClose={() => { if (!busy) { setDialog(null); setError(null); } }}>
          <div className="stack">
            <p>
              As {n} detecções selecionadas passam para <strong>{ALERT_STATUS_LABEL[status]}</strong> e saem da fila
              de abertas. Cada uma pode ser reaberta depois, uma a uma.
            </p>
            <KeyValue items={[['Resolução', resolution.trim()]]} />
            <InlineError error={error} />
            <div className="modal-actions">
              <Button onClick={() => { setDialog(null); setError(null); }} disabled={busy}>
                Voltar
              </Button>
              <Button variant="primary" loading={busy} onClick={() => void apply()}>
                Encerrar {n} detecções
              </Button>
            </div>
          </div>
        </Modal>
      ) : null}
      {dialog === 'assign' ? (
        <AssignDialog
          title={n === 1 ? 'Atribuir detecção' : `Atribuir ${n} detecções`}
          canUnassign
          save={(change) => consoleApi.bulkAssign(ids, change)}
          onClose={() => setDialog(null)}
          onSaved={(person, result) => {
            const updated = (result as { updated?: number } | undefined)?.updated ?? n;
            setDialog(null);
            onDone(
              !person
                ? `Atribuição removida de ${plural(updated, 'detecção', 'detecções')}.`
                : `${plural(updated, 'detecção atribuída', 'detecções atribuídas')} a ${person.id === auth.user?.id ? 'você' : person.name}.`,
            );
          }}
        />
      ) : null}
      {dialog === 'link' ? (
        <LinkCaseDialog
          alertIds={ids}
          onClose={() => setDialog(null)}
          onLinked={(c) => {
            setDialog(null);
            onDone(`${plural(n, 'detecção vinculada', 'detecções vinculadas')} ao caso “${c.title}”.`, {
              action: { label: 'Abrir caso', onClick: () => navigate(caseHref(c.id), { state: { returnTo: pathname + search } }) },
            });
          }}
        />
      ) : null}
    </div>
  );
}
