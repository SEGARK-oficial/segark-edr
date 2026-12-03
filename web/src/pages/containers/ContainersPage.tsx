import { Fragment, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import {
  containersApi,
  UNKNOWN_IMAGE,
  type ContainerImage,
  type ContainerImages,
  type ContainerQuery,
  type ContainerSort,
  type ContainerStateFilter,
  type FleetContainer,
  type FleetContainers,
  type ImageQuery,
  type ImageSort,
} from '../../api/containers';
import type { FacetValue } from '../../api/console';
import { CardTable } from '../../components/CardTable';
import { FacetGroup, FacetPanel, FilterChips } from '../../components/facets';
import { Tabs, type TabDef } from '../../components/Tabs';
import {
  Badge,
  Button,
  EmptyState,
  ErrorBox,
  Loading,
  Mono,
  OffsetPager,
  PageHeader,
  SearchInput,
  Select,
  Time,
} from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { MIN_POLL_MS, usePolling } from '../../hooks/usePolling';
import { formatNumber, plural } from '../../lib/format';
import { CONTAINER_RUNTIME_LABEL, CONTAINER_STATE_FILTER_LABEL, label } from '../../lib/labels';
import { useTogglePref } from '../../lib/theme';
import { deviceContainersHref, imageContainersHref } from '../../lib/routes';
import { containerLabel, ContainerIsolationActions, ContainerIsolationFacts } from '../devices/ContainerIsolation';
import './containers.css';

/**
 * The fleet's containers (backend `GET /api/containers`) and their images (`GET /api/container-images`): what the
 * Linux agents saw in the window, with the network isolation of each container. Every filter lives in the URL, so a
 * view can be shared; a click on an image opens the containers of that image.
 */

const LIMIT = 50;
export const WINDOW_CHOICES = [
  { value: 1, label: 'Último dia' },
  { value: 7, label: 'Últimos 7 dias' },
  { value: 14, label: 'Últimos 14 dias' },
  { value: 30, label: 'Últimos 30 dias' },
];
const DEFAULT_DAYS = 7;
const SORTS: { value: ContainerSort; label: string }[] = [
  { value: 'last_seen', label: 'Visto por último' },
  { value: 'name', label: 'Nome' },
  { value: 'image', label: 'Imagem' },
  { value: 'host', label: 'Host' },
];
const IMAGE_SORTS: { value: ImageSort; label: string }[] = [
  { value: 'containers', label: 'Mais contêineres' },
  { value: 'hosts', label: 'Mais hosts' },
  { value: 'detections', label: 'Mais detecções' },
  { value: 'isolated', label: 'Mais isolados' },
  { value: 'last_seen', label: 'Visto por último' },
];
const STATES: ContainerStateFilter[] = ['isolated', 'pending', 'not_isolated'];
const RUNNING_LABEL: Record<string, string> = { true: 'Em execução', false: 'Parado' };
const PENDING = ['isolation_pending', 'release_pending'];

type TabKey = 'containers' | 'images';

function days(params: URLSearchParams): number {
  const n = Number(params.get('days'));
  return WINDOW_CHOICES.some((c) => c.value === n) ? n : DEFAULT_DAYS;
}

function windowText(n: number): string {
  return n === 1 ? 'no último dia' : `nos últimos ${n} dias`;
}

/** The API query of the containers tab for the current URL. */
export function containerQuery(params: URLSearchParams): ContainerQuery {
  const q: ContainerQuery = { days: days(params) };
  for (const k of ['q', 'image', 'runtime', 'namespace', 'device_id'] as const) {
    const v = params.get(k);
    if (v) q[k] = v;
  }
  const state = params.get('state');
  if (STATES.includes(state as ContainerStateFilter)) q.state = state as ContainerStateFilter;
  if (params.get('running') === 'true' || params.get('running') === 'false') q.running = params.get('running') === 'true';
  const sort = params.get('sort');
  if (SORTS.some((s) => s.value === sort)) q.sort = sort as ContainerSort;
  return q;
}

/** The API query of the images tab for the current URL. */
export function imageQuery(params: URLSearchParams): ImageQuery {
  const q: ImageQuery = { days: days(params) };
  if (params.get('q')) q.q = params.get('q') ?? undefined;
  if (params.get('runtime')) q.runtime = params.get('runtime') ?? undefined;
  const sort = params.get('sort');
  if (IMAGE_SORTS.some((s) => s.value === sort)) q.sort = sort as ImageSort;
  return q;
}

const runtimeLabel = (r: string | null | undefined) => (r ? label(CONTAINER_RUNTIME_LABEL, r) : '—');

function withSelected(values: FacetValue[] | undefined, selected: string[]): FacetValue[] {
  const all = values ?? [];
  return [...all, ...selected.filter((s) => s && !all.some((v) => v.value === s)).map((value) => ({ value, count: 0 }))];
}

export function ContainersPage() {
  usePageTitle('Contêineres');
  const [params, setParams] = useSearchParams();
  const tab: TabKey = params.get('tab') === 'images' ? 'images' : 'containers';
  const tabs: TabDef<TabKey>[] = [
    { key: 'containers', label: 'Contêineres' },
    { key: 'images', label: 'Imagens' },
  ];
  // Each tab has its own filters: switching keeps only the window.
  const setTab = (next: TabKey) => {
    const p = new URLSearchParams();
    if (next === 'images') p.set('tab', 'images');
    if (params.get('days')) p.set('days', params.get('days') as string);
    setParams(p);
  };
  return (
    <>
      <PageHeader
        title="Contêineres"
        icon="containers"
        subtitle="Os contêineres e as imagens que os agentes Linux viram na frota, com o isolamento de rede de cada contêiner."
      />
      <Tabs tabs={tabs} current={tab} onChange={setTab} label="Inventário de contêineres">
        {tab === 'images' ? <ImagesTab /> : <FleetContainersTab />}
      </Tabs>
    </>
  );
}

function useUrlFilters() {
  const [params, setParams] = useSearchParams();
  const update = (mutate: (p: URLSearchParams) => void) => {
    const next = new URLSearchParams(params);
    mutate(next);
    next.delete('offset');
    setParams(next, { flushSync: true });
  };
  const set = (k: string, value: string) => update((p) => (value ? p.set(k, value) : p.delete(k)));
  const offset = Math.max(0, Number(params.get('offset') ?? 0) || 0);
  const setOffset = (n: number) => {
    const next = new URLSearchParams(params);
    if (n) next.set('offset', String(n));
    else next.delete('offset');
    setParams(next);
  };
  return { params, setParams, update, set, offset, setOffset };
}

function WindowSelect({ value, onChange }: { value: number; onChange: (n: number) => void }) {
  return (
    <label className="inline-field">
      <span className="muted">Janela</span>
      <Select value={value} onChange={(e) => onChange(Number(e.target.value))}>
        {WINDOW_CHOICES.map((c) => (
          <option key={c.value} value={c.value}>
            {c.label}
          </option>
        ))}
      </Select>
    </label>
  );
}

function LakeNotices({ data }: { data: FleetContainers | ContainerImages }) {
  return (
    <>
      {data.data_incomplete ? (
        <p className="state state-warning" role="note">
          O data lake está indisponível: a lista mostra só os contêineres com isolamento registrado na plataforma. Tente
          de novo em instantes.
        </p>
      ) : null}
      {data.truncated ? (
        <p className="state state-info" role="note">
          A frota tem mais contêineres na janela do que o inventário lê de uma vez: valem os vistos mais recentemente.
          Diminua a janela ou filtre por host para ver o restante.
        </p>
      ) : null}
    </>
  );
}

// ------------------------------------------------------------------------------------------------ containers tab

function FleetContainersTab() {
  const { params, setParams, update, set, offset, setOffset } = useUrlFilters();
  const key = params.toString();
  const query = useMemo(() => containerQuery(new URLSearchParams(key)), [key]);
  const [text, setText] = useState(params.get('q') ?? '');
  const [grouped, setGrouped] = useTogglePref('openedr.containers.group', false);
  const [showFilters, setShowFilters] = useTogglePref('openedr.containers.filters', true);
  useEffect(() => setText(new URLSearchParams(key).get('q') ?? ''), [key]);

  const list = useAsync((signal) => containersApi.list({ ...query, limit: LIMIT, offset }, signal), [query, offset]);
  const pending = (list.data?.items ?? []).some((c) => PENDING.includes(c.state));
  usePolling(list.reload, MIN_POLL_MS, pending);
  const f = list.data?.facets;
  const windowDays = query.days ?? DEFAULT_DAYS;
  const clear = () => {
    const p = new URLSearchParams();
    if (params.get('days')) p.set('days', params.get('days') as string);
    if (params.get('sort')) p.set('sort', params.get('sort') as string);
    setParams(p);
  };
  const one = (k: string) => (params.get(k) ? [params.get(k) as string] : []);

  const chips = [
    ...(query.q ? [{ key: 'q', text: `Busca: “${query.q}”`, onRemove: () => set('q', '') }] : []),
    ...(query.image
      ? [
          {
            key: 'image',
            text: `Imagem: ${query.image === UNKNOWN_IMAGE ? '(imagem desconhecida)' : query.image}`,
            onRemove: () => set('image', ''),
          },
        ]
      : []),
    ...(query.device_id
      ? [
          {
            key: 'device',
            text: `Host: ${list.data?.items.find((i) => i.device_id === query.device_id)?.hostname ?? query.device_id}`,
            onRemove: () => set('device_id', ''),
          },
        ]
      : []),
    ...(query.runtime ? [{ key: 'runtime', text: `Runtime: ${runtimeLabel(query.runtime)}`, onRemove: () => set('runtime', '') }] : []),
    ...(query.namespace ? [{ key: 'ns', text: `Namespace: ${query.namespace}`, onRemove: () => set('namespace', '') }] : []),
    ...(query.state
      ? [{ key: 'state', text: `Isolamento: ${label(CONTAINER_STATE_FILTER_LABEL, query.state)}`, onRemove: () => set('state', '') }]
      : []),
    ...(query.running !== undefined
      ? [{ key: 'running', text: query.running ? 'Só em execução' : 'Só parados', onRemove: () => set('running', '') }]
      : []),
  ];
  const activeFacets = chips.filter((c) => c.key !== 'q').length;

  return (
    <div className={`queue${showFilters ? '' : ' facets-hidden'}`}>
      <FacetPanel
        label="Filtros de contêineres"
        activeCount={activeFacets}
        onClear={clear}
        onHide={() => setShowFilters(false)}
        hidden={!showFilters}
      >
        <FacetGroup
          title="Isolamento"
          single
          values={withSelected(f?.state, one('state'))}
          selected={one('state')}
          labelFor={(v) => label(CONTAINER_STATE_FILTER_LABEL, v.value)}
          onChange={(next) => set('state', next[0] ?? '')}
        />
        <FacetGroup
          title="Execução"
          single
          values={withSelected(f?.running, one('running'))}
          selected={one('running')}
          labelFor={(v) => RUNNING_LABEL[v.value] ?? v.value}
          onChange={(next) => set('running', next[0] ?? '')}
        />
        <FacetGroup
          title="Runtime"
          single
          values={withSelected(f?.runtime, one('runtime'))}
          selected={one('runtime')}
          labelFor={(v) => runtimeLabel(v.value)}
          onChange={(next) => set('runtime', next[0] ?? '')}
          emptyText="Nenhum runtime informado nestes contêineres."
        />
        <FacetGroup
          title="Namespace (Kubernetes)"
          single
          values={withSelected(f?.namespace, one('namespace'))}
          selected={one('namespace')}
          onChange={(next) => set('namespace', next[0] ?? '')}
          emptyText="Nenhum contêiner de pod nesta lista."
        />
      </FacetPanel>
      <section className="queue-main" aria-label="Contêineres">
        <form
          className="queue-search"
          role="search"
          aria-label="Buscar contêineres"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            set('q', text.trim());
          }}
        >
          {!showFilters ? (
            <Button icon="filter" onClick={() => setShowFilters(true)} aria-expanded={false}>
              Filtros{activeFacets ? ` (${activeFacets})` : ''}
            </Button>
          ) : null}
          <SearchInput
            label="Buscar contêineres"
            className="queue-search-box"
            value={text}
            onChange={(e) => setText(e.target.value)}
            maxLength={128}
            placeholder="Nome, imagem, id, host ou pod"
          />
          <Button type="submit" variant="primary">
            Buscar
          </Button>
          <WindowSelect value={windowDays} onChange={(n) => set('days', n === DEFAULT_DAYS ? '' : String(n))} />
          <label className="inline-field">
            <span className="muted">Ordenar por</span>
            <Select
              value={query.sort ?? 'last_seen'}
              onChange={(e) => update((p) => (e.target.value === 'last_seen' ? p.delete('sort') : p.set('sort', e.target.value)))}
            >
              {SORTS.map((s) => (
                <option key={s.value} value={s.value}>
                  {s.label}
                </option>
              ))}
            </Select>
          </label>
          <span className="toolbar-end">
            <label className="check">
              <input type="checkbox" checked={grouped} onChange={(e) => setGrouped(e.target.checked)} />
              Agrupar por namespace
            </label>
            <Button icon="refresh" onClick={list.reload}>
              Atualizar
            </Button>
          </span>
        </form>
        <FilterChips chips={chips} onClear={clear} />
        {list.error ? (
          <ErrorBox error={list.error} onRetry={list.reload} />
        ) : list.data === undefined ? (
          <Loading kind="table" text="Carregando os contêineres…" />
        ) : (
          <div className={list.loading ? 'is-refreshing' : undefined} aria-busy={list.loading}>
            <LakeNotices data={list.data} />
            {list.data.items.length === 0 ? (
              <EmptyState
                icon="containers"
                role="status"
                title={chips.length ? 'Nenhum contêiner com estes filtros' : `Nenhum contêiner visto na frota ${windowText(windowDays)}`}
                action={chips.length ? <Button onClick={clear}>Limpar os filtros</Button> : null}
              >
                {chips.length
                  ? 'Remova um filtro, aumente a janela ou busque por outra parte do nome.'
                  : 'O inventário vem dos eventos de ciclo de vida de contêiner que os agentes Linux enviam (telemetria de contêineres). Hosts sem Docker, containerd, Podman, CRI-O, LXC ou nspawn não aparecem aqui.'}
              </EmptyState>
            ) : (
              <>
                <p className="result-count muted small">
                  {plural(list.data.total, 'contêiner', 'contêineres')} {windowText(list.data.window_days)}
                </p>
                <FleetContainersTable items={list.data.items} grouped={grouped} onCreated={list.reload} />
                {list.data.total > LIMIT ? (
                  <OffsetPager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
                ) : null}
              </>
            )}
          </div>
        )}
      </section>
    </div>
  );
}

function groups(items: FleetContainer[], grouped: boolean): { key: string; title: string | null; items: FleetContainer[] }[] {
  if (!grouped) return [{ key: 'all', title: null, items }];
  const by = new Map<string, FleetContainer[]>();
  for (const c of items) {
    const ns = c.namespace ?? '';
    by.set(ns, [...(by.get(ns) ?? []), c]);
  }
  return [...by.entries()]
    .sort(([a], [b]) => (a === '' ? 1 : b === '' ? -1 : a.localeCompare(b)))
    .map(([ns, list]) => ({ key: ns || '~', title: ns || 'Fora do Kubernetes (sem namespace)', items: list }));
}

function FleetContainersTable({ items, grouped, onCreated }: { items: FleetContainer[]; grouped: boolean; onCreated: () => void }) {
  return (
    <div className="table-wrap">
      <CardTable className="table table-dense">
        <caption className="sr-only">Contêineres da frota</caption>
        <thead>
          <tr>
            <th scope="col">Contêiner</th>
            <th scope="col">Imagem</th>
            <th scope="col">Host</th>
            <th scope="col">Runtime</th>
            <th scope="col">Pod / namespace</th>
            <th scope="col">Estado</th>
            <th scope="col">Isolamento</th>
            <th scope="col">Visto por último</th>
            <th scope="col" className="num">
              Detecções
            </th>
            <th scope="col">
              <span className="sr-only">Ações</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {groups(items, grouped).map((g) => (
            <Fragment key={g.key}>
              {g.title ? (
                <tr className="container-group-row">
                  <th scope="rowgroup" colSpan={10}>
                    {g.title} <span className="muted small">({formatNumber(g.items.length)} nesta página)</span>
                  </th>
                </tr>
              ) : null}
              {g.items.map((c) => (
                <FleetContainerRow key={`${c.device_id}/${c.container_id}`} c={c} onCreated={onCreated} />
              ))}
            </Fragment>
          ))}
        </tbody>
      </CardTable>
    </div>
  );
}

function FleetContainerRow({ c, onCreated }: { c: FleetContainer; onCreated: () => void }) {
  const support = c.device.container_isolation;
  // Same rule as the device tab: offer when the agent announces it and the host supports it; a release always.
  const offer = !!support && ((support.capability && support.supported && !support.locked) || (c.state === 'isolated' && !support.locked));
  const host = c.hostname || c.device_id;
  return (
    <tr>
      <td className="cell-main">
        {c.name || <Mono>{c.short_id}</Mono>}
        {c.name ? (
          <div className="cell-sub mono" title={c.container_id}>
            {c.short_id}
          </div>
        ) : null}
      </td>
      <td className="mono truncate" title={c.image ?? undefined}>
        {c.image ? <Link to={imageContainersHref(c.image)}>{c.image}</Link> : '—'}
      </td>
      <td>
        <Link to={deviceContainersHref(c.device_id)} title="Abrir a aba Contêineres do dispositivo">
          {host}
        </Link>
      </td>
      <td>{runtimeLabel(c.runtime)}</td>
      <td>{c.pod ? `${c.namespace ? `${c.namespace}/` : ''}${c.pod}` : c.namespace || '—'}</td>
      <td>
        {c.running === true ? (
          <Badge tone="success">em execução</Badge>
        ) : c.running === false ? (
          <Badge tone="neutral">parado</Badge>
        ) : (
          <span className="muted" title="Nenhum evento de ciclo de vida na janela">
            —
          </span>
        )}
      </td>
      <td>
        <ContainerIsolationFacts container={c} />
      </td>
      <td>
        <Time value={c.last_seen} />
      </td>
      <td className="num">{c.detections ? formatNumber(c.detections) : <span className="muted">0</span>}</td>
      <td>
        {offer ? (
          <ContainerIsolationActions
            small
            target={{ deviceId: c.device_id, hostname: c.hostname ?? undefined, containerId: c.container_id, label: containerLabel(c) }}
            state={c.state}
            active={c.device.state === 'active'}
            onCreated={onCreated}
          />
        ) : null}
      </td>
    </tr>
  );
}

// ------------------------------------------------------------------------------------------------ images tab

function ImagesTab() {
  const { params, set, update, offset, setOffset, setParams } = useUrlFilters();
  const key = params.toString();
  const query = useMemo(() => imageQuery(new URLSearchParams(key)), [key]);
  const [text, setText] = useState(params.get('q') ?? '');
  useEffect(() => setText(new URLSearchParams(key).get('q') ?? ''), [key]);
  const list = useAsync((signal) => containersApi.images({ ...query, limit: LIMIT, offset }, signal), [query, offset]);
  const windowDays = query.days ?? DEFAULT_DAYS;
  const filtered = !!(query.q || query.runtime);
  const clear = () => {
    const p = new URLSearchParams({ tab: 'images' });
    if (params.get('days')) p.set('days', params.get('days') as string);
    setParams(p);
  };
  const chips = [
    ...(query.q ? [{ key: 'q', text: `Busca: “${query.q}”`, onRemove: () => set('q', '') }] : []),
    ...(query.runtime ? [{ key: 'runtime', text: `Runtime: ${runtimeLabel(query.runtime)}`, onRemove: () => set('runtime', '') }] : []),
  ];
  return (
    <section aria-label="Imagens" className="stack">
      <form
        className="queue-search"
        role="search"
        aria-label="Buscar imagens"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          set('q', text.trim());
        }}
      >
        <SearchInput
          label="Buscar imagens"
          className="queue-search-box"
          value={text}
          onChange={(e) => setText(e.target.value)}
          maxLength={128}
          placeholder="Repositório ou tag"
        />
        <Button type="submit" variant="primary">
          Buscar
        </Button>
        <label className="inline-field">
          <span className="muted">Runtime</span>
          <Select value={query.runtime ?? ''} onChange={(e) => set('runtime', e.target.value)}>
            <option value="">Todos</option>
            {Object.entries(CONTAINER_RUNTIME_LABEL).map(([value, text]) => (
              <option key={value} value={value}>
                {text}
              </option>
            ))}
          </Select>
        </label>
        <WindowSelect value={windowDays} onChange={(n) => set('days', n === DEFAULT_DAYS ? '' : String(n))} />
        <label className="inline-field">
          <span className="muted">Ordenar por</span>
          <Select
            value={query.sort ?? 'containers'}
            onChange={(e) => update((p) => (e.target.value === 'containers' ? p.delete('sort') : p.set('sort', e.target.value)))}
          >
            {IMAGE_SORTS.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </Select>
        </label>
        <span className="toolbar-end">
          <Button icon="refresh" onClick={list.reload}>
            Atualizar
          </Button>
        </span>
      </form>
      <FilterChips chips={chips} onClear={clear} />
      {list.error ? (
        <ErrorBox error={list.error} onRetry={list.reload} />
      ) : list.data === undefined ? (
        <Loading kind="table" text="Carregando as imagens…" />
      ) : (
        <div className={list.loading ? 'is-refreshing' : undefined} aria-busy={list.loading}>
          <LakeNotices data={list.data} />
          {list.data.items.length === 0 && !list.data.unknown ? (
            <EmptyState
              icon="containers"
              role="status"
              title={filtered ? 'Nenhuma imagem com estes filtros' : `Nenhuma imagem vista na frota ${windowText(windowDays)}`}
              action={filtered ? <Button onClick={clear}>Limpar os filtros</Button> : null}
            >
              {filtered
                ? 'Remova um filtro ou busque por outra parte do nome.'
                : 'As imagens vêm dos contêineres que os agentes Linux viram (telemetria de contêineres).'}
            </EmptyState>
          ) : (
            <>
              <p className="result-count muted small">
                {plural(list.data.total, 'imagem', 'imagens')} {windowText(list.data.window_days)}
              </p>
              {/* The unknown image comes apart, after the last page of the known ones. */}
              <ImagesTable data={list.data} windowDays={windowDays} showUnknown={offset + LIMIT >= list.data.total} />
              {list.data.total > LIMIT ? (
                <OffsetPager total={list.data.total} limit={LIMIT} offset={offset} onChange={setOffset} />
              ) : null}
            </>
          )}
        </div>
      )}
    </section>
  );
}

function ImageRow({ image: i, windowDays }: { image: ContainerImage; windowDays: number }) {
  const href = imageContainersHref(i.image, windowDays);
  return (
    <tr>
      <td className="cell-main mono truncate" title={i.image ?? undefined}>
        <Link to={href} title="Ver os contêineres desta imagem">
          {i.image ? i.repository : '(imagem desconhecida)'}
        </Link>
        {i.digest ? (
          <div className="cell-sub mono" title={i.digest}>
            {i.digest.slice(0, 19)}
          </div>
        ) : null}
      </td>
      <td className="mono">{i.tag ?? <span className="muted">—</span>}</td>
      <td className="num">{formatNumber(i.containers)}</td>
      <td className="num">{formatNumber(i.running)}</td>
      <td className="num">{formatNumber(i.hosts)}</td>
      <td className="num">
        {i.isolated ? (
          <Badge tone="critical" title="Contêineres desta imagem com a rede isolada agora">
            {formatNumber(i.isolated)}
          </Badge>
        ) : (
          <span className="muted">0</span>
        )}
      </td>
      <td className="num">{i.detections ? formatNumber(i.detections) : <span className="muted">0</span>}</td>
      <td>{i.runtimes.length ? i.runtimes.map(runtimeLabel).join(', ') : '—'}</td>
      <td>
        <Time value={i.last_seen} fallback="fora da janela" />
      </td>
    </tr>
  );
}

function ImagesTable({ data, windowDays, showUnknown }: { data: ContainerImages; windowDays: number; showUnknown: boolean }) {
  return (
    <div className="table-wrap">
      <CardTable className="table table-dense">
        <caption className="sr-only">Imagens de contêiner da frota</caption>
        <thead>
          <tr>
            <th scope="col">Repositório</th>
            <th scope="col">Tag</th>
            <th scope="col" className="num">
              Contêineres
            </th>
            <th scope="col" className="num">
              Em execução
            </th>
            <th scope="col" className="num">
              Hosts
            </th>
            <th scope="col" className="num">
              Isolados
            </th>
            <th scope="col" className="num">
              Detecções
            </th>
            <th scope="col">Runtimes</th>
            <th scope="col">Visto por último</th>
          </tr>
        </thead>
        <tbody>
          {data.items.map((i) => (
            <ImageRow key={i.image ?? '-'} image={i} windowDays={windowDays} />
          ))}
          {data.unknown && showUnknown ? <ImageRow image={data.unknown} windowDays={windowDays} /> : null}
        </tbody>
      </CardTable>
    </div>
  );
}
