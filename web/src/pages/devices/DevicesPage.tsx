import { ContextLink } from '../../components/ContextLink';
import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { consoleApi, ISOLATION_STATES, type DeviceListQuery, type FacetValue } from '../../api/console';
import { TARGET_LABEL } from '../../api/fleet';
import { neverChecked, UPDATE_STATE_LABEL } from '../../api/updates';
import { useAuth } from '../../auth/AuthContext';
import { ColumnPicker, useColumnVisibility } from '../../components/DataTable';
import { FacetGroup, FacetPanel, FilterChips } from '../../components/facets';
import { HEALTH_LABEL, HealthBadge, reasonText } from '../../components/health';
import {
  Button,
  DeviceStateBadge,
  EmptyState,
  ErrorBox,
  IsolationBadge,
  Loading,
  OffsetPager,
  OnlineBadge,
  PageHeader,
  SearchInput,
  Select,
  Time,
} from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { useTogglePref } from '../../lib/theme';
import { deviceOs, osLabel } from '../../lib/deviceOs';
import { OsIcon } from '../../components/icons';
import { formatNumber, plural } from '../../lib/format';
import { useFitViewport } from '../../hooks/useFitViewport';
import { DEVICE_STATES, DEVICE_STATE_LABEL, ISOLATION_LABEL, SEVERITY_LABEL, label } from '../../lib/labels';
import { BulkDeviceBar } from './BulkDeviceBar';
import { ContainersIsolatedBadge } from './ContainerIsolation';
import { LastUser } from './DeviceUsers';
import { SilencedBadge } from './SilencedNotice';

const LIMIT = 50;
// URL parameter → API parameter; multi-value ones are comma lists.
const MULTI = ['health', 'state', 'isolation', 'update'] as const;
const SINGLE = ['online', 'platform', 'os', 'group', 'agent_version', 'tag', 'ring', 'target', 'update_check'] as const;
type Multi = (typeof MULTI)[number];
type Single = (typeof SINGLE)[number];

/** Columns the viewer may hide (Hostname and Saúde always stay). */
const COLUMNS = [
  { key: 'alerts', label: 'Detecções abertas' },
  { key: 'online', label: 'Conexão' },
  { key: 'isolation', label: 'Isolamento' },
  { key: 'user', label: 'Último logon observado' },
  { key: 'group', label: 'Grupo' },
  { key: 'os', label: 'Sistema' },
  { key: 'agent', label: 'Agente' },
  { key: 'seen', label: 'Último contato' },
];

const SORTS: { value: string; label: string }[] = [
  { value: 'hostname', label: 'Hostname' },
  { value: 'health', label: 'Saúde (piores primeiro)' },
  { value: '-last_seen', label: 'Visto por último' },
];

function list(params: URLSearchParams, key: string): string[] {
  return (params.get(key) ?? '').split(',').filter(Boolean);
}

/** The API query of the current URL (filters are shareable and survive a reload). */
export function deviceQuery(params: URLSearchParams): DeviceListQuery {
  const q: DeviceListQuery = {};
  for (const k of MULTI) if (params.get(k)) q[k] = params.get(k) ?? undefined;
  for (const k of SINGLE) if (params.get(k)) q[k] = params.get(k) ?? undefined;
  if (params.get('q')) q.q = params.get('q') ?? undefined;
  if (params.get('user')) q.user = params.get('user') ?? undefined;
  if (params.get('superseded') === '1') q.include_superseded = true;
  return q;
}

function withSelected(values: FacetValue[] | undefined, selected: string[]): FacetValue[] {
  const all = values ?? [];
  return [...all, ...selected.filter((s) => s && !all.some((v) => v.value === s)).map((value) => ({ value, count: 0 }))];
}

const ONLINE_LABEL: Record<string, string> = { true: 'Online', false: 'Offline' };
const UPDATE_CHECK_LABEL: Record<string, string> = { bad: 'falhando', ok: 'sem falha' };

export function DevicesPage() {
  usePageTitle('Dispositivos');
  const auth = useAuth();
  const [params, setParams] = useSearchParams();
  const key = params.toString();
  const query = useMemo(() => deviceQuery(new URLSearchParams(key)), [key]);
  const offset = Math.max(0, Number(params.get('offset') ?? 0) || 0);
  const sort = SORTS.some((s) => s.value === params.get('sort')) ? (params.get('sort') as string) : 'hostname';
  const [text, setText] = useState(params.get('q') ?? '');
  const [selected, setSelected] = useState<Set<string>>(new Set());

  useEffect(() => {
    setText(new URLSearchParams(key).get('q') ?? '');
    setSelected(new Set());
  }, [key]);

  const devices = useAsync(
    (signal) => consoleApi.devices({ ...query, sort, limit: LIMIT, offset }, signal),
    [query, sort, offset],
  );
  const facets = useAsync((signal) => consoleApi.deviceFacets(query, signal), [query]);
  const f = facets.data?.facets;

  const update = (mutate: (p: URLSearchParams) => void) => {
    const next = new URLSearchParams(params);
    mutate(next);
    next.delete('offset');
    setParams(next, { flushSync: true });
  };
  const setMulti = (k: Multi, values: string[]) => update((p) => (values.length ? p.set(k, values.join(',')) : p.delete(k)));
  const setSingle = (k: Single | 'q', value: string) => update((p) => (value ? p.set(k, value) : p.delete(k)));
  const clear = () => setParams(new URLSearchParams(sort !== 'hostname' ? { sort } : {}));
  const reload = () => {
    devices.reload();
    facets.reload();
  };

  const chips = [
    ...list(params, 'health').map((v) => ({
      key: `h-${v}`,
      text: `Saúde: ${label(HEALTH_LABEL, v)}`,
      onRemove: () => setMulti('health', list(params, 'health').filter((x) => x !== v)),
    })),
    ...list(params, 'state').map((v) => ({
      key: `s-${v}`,
      text: `Estado: ${label(DEVICE_STATE_LABEL, v)}`,
      onRemove: () => setMulti('state', list(params, 'state').filter((x) => x !== v)),
    })),
    ...list(params, 'isolation').map((v) => ({
      key: `i-${v}`,
      text: `Isolamento: ${label(ISOLATION_LABEL, v)}`,
      onRemove: () => setMulti('isolation', list(params, 'isolation').filter((x) => x !== v)),
    })),
    ...list(params, 'update').map((v) => ({
      key: `u-${v}`,
      text: `Atualização: ${label(UPDATE_STATE_LABEL, v)}`,
      onRemove: () => setMulti('update', list(params, 'update').filter((x) => x !== v)),
    })),
    ...SINGLE.filter((k) => params.get(k)).map((k) => ({
      key: k,
      text: `${{ online: 'Conexão', platform: 'Plataforma', os: 'Sistema', group: 'Grupo', agent_version: 'Agente', tag: 'Tag', ring: 'Anel de atualização', target: 'Alvo de versão', update_check: 'Verificação de atualização' }[k]}: ${
        k === 'online'
          ? ONLINE_LABEL[params.get(k) ?? ''] ?? params.get(k)
          : k === 'platform'
            ? osLabel(params.get(k))
            : k === 'target'
              ? TARGET_LABEL[params.get(k) ?? ''] ?? params.get(k)
              : k === 'update_check'
                ? UPDATE_CHECK_LABEL[params.get(k) ?? ''] ?? params.get(k)
                : params.get(k)
      }`,
      onRemove: () => setSingle(k, ''),
    })),
    ...(params.get('user')
      ? [{ key: 'user', text: `Conta vista no dispositivo: ${params.get('user')}`, onRemove: () => update((p) => p.delete('user')) }]
      : []),
    ...(params.get('q') ? [{ key: 'q', text: `Busca: “${params.get('q')}”`, onRemove: () => setSingle('q', '') }] : []),
  ];
  const activeFacets = chips.filter((c) => c.key !== 'q').length;

  const items = devices.data?.items ?? [];
  const allSelected = items.length > 0 && items.every((d) => selected.has(d.id));
  const canBulk = auth.can('responder');
  const { hidden, toggle: toggleColumn } = useColumnVisibility('devices', COLUMNS);
  const show = (key: string) => !hidden.has(key);
  const page = useFitViewport<HTMLDivElement>();
  const [showFilters, setShowFilters] = useTogglePref('openedr.devices.filters', true);
  const toggle = (id: string) =>
    setSelected((s) => {
      const next = new Set(s);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const filtered = chips.length > 0;
  const emptyList = (
    <EmptyState
      icon="devices"
      role="status"
      title={filtered ? 'Nenhum dispositivo com estes filtros' : 'Nenhum dispositivo registrado ainda'}
      action={
        filtered ? (
          <Button onClick={clear}>Limpar os filtros</Button>
        ) : auth.can('admin') ? (
          <Link className="btn btn-primary" to="/install">
            Gerar o comando de instalação
          </Link>
        ) : null
      }
    >
      {filtered
        ? 'Remova um filtro ou procure por outra parte do hostname.'
        : 'Os hosts aparecem aqui assim que o agente é instalado e se registra neste tenant.'}
    </EmptyState>
  );

  return (
    <div ref={page.ref} className={`queue-page devices-page${page.fit ? ' page-fit' : ''}`}>
      <PageHeader
        title="Dispositivos"
        subtitle="Inventário e saúde da proteção em endpoints Windows e Linux."
        actions={
          <>
            <Button icon="refresh" onClick={reload}>Atualizar</Button>
            {auth.can('admin') ? <Link className="btn btn-primary" to="/install">Implantar agente</Link> : null}
          </>
        }
      />
      <div className="queue-views" role="group" aria-label="Vistas da frota">
        <Link className="btn" to="/devices">Todos</Link>
        <Link className="btn" to="/devices?state=active&health=bad,warning,unknown&sort=health">Requer atenção</Link>
        <Link className="btn" to="/devices?state=active&online=false">Ativos offline</Link>
      </div>
      <div className={`queue${showFilters ? '' : ' facets-hidden'}`}>
        <FacetPanel
          label="Filtros de dispositivos"
          activeCount={activeFacets}
          onClear={clear}
          onHide={() => setShowFilters(false)}
          hidden={!showFilters}
        >
          {facets.error ? <p className="inline-error">Não foi possível carregar as contagens dos filtros.</p> : null}
          <FacetGroup
            title="Saúde"
            values={withSelected(f?.health, list(params, 'health'))}
            selected={list(params, 'health')}
            labelFor={(v) => label(HEALTH_LABEL, v.value)}
            decorate={(v) => <span className={`swatch health-fill-${v.value}`} aria-hidden="true" />}
            onChange={(next) => setMulti('health', next)}
          />
          <FacetGroup
            title="Conexão"
            single
            values={withSelected(f?.online, params.get('online') ? [params.get('online') as string] : [])}
            selected={params.get('online') ? [params.get('online') as string] : []}
            labelFor={(v) => ONLINE_LABEL[v.value] ?? v.value}
            onChange={(next) => setSingle('online', next[0] ?? '')}
          />
          <FacetGroup
            title="Isolamento"
            values={withSelected(f?.isolation, list(params, 'isolation')).filter(
              (v) => v.count > 0 || list(params, 'isolation').includes(v.value) || v.value === 'isolated',
            )}
            selected={list(params, 'isolation')}
            labelFor={(v) => label(ISOLATION_LABEL, v.value)}
            onChange={(next) => setMulti('isolation', next.filter((v) => (ISOLATION_STATES as string[]).includes(v)))}
          />
          <FacetGroup
            title="Plataforma"
            single
            values={withSelected(f?.platform, params.get('platform') ? [params.get('platform') as string] : []).filter(
              (v) => v.count > 0 || params.get('platform') === v.value,
            )}
            selected={params.get('platform') ? [params.get('platform') as string] : []}
            labelFor={(v) => osLabel(v.value)}
            onChange={(next) => setSingle('platform', next[0] ?? '')}
          />
          <FacetGroup
            title="Sistema operacional"
            single
            values={withSelected(f?.os, params.get('os') ? [params.get('os') as string] : [])}
            selected={params.get('os') ? [params.get('os') as string] : []}
            onChange={(next) => setSingle('os', next[0] ?? '')}
          />
          <FacetGroup
            title="Grupo"
            single
            values={withSelected(f?.group, params.get('group') ? [params.get('group') as string] : [])}
            selected={params.get('group') ? [params.get('group') as string] : []}
            onChange={(next) => setSingle('group', next[0] ?? '')}
          />
          <FacetGroup
            title="Tags"
            single
            values={withSelected(f?.tag, params.get('tag') ? [params.get('tag') as string] : [])}
            selected={params.get('tag') ? [params.get('tag') as string] : []}
            onChange={(next) => setSingle('tag', next[0] ?? '')}
            emptyText="Nenhuma tag nestes dispositivos."
            defaultOpen={false}
          />
          <FacetGroup
            title="Atualização"
            values={withSelected(f?.update, list(params, 'update'))}
            selected={list(params, 'update')}
            labelFor={(v) => label(UPDATE_STATE_LABEL, v.value)}
            onChange={(next) => setMulti('update', next.filter((v) => v in UPDATE_STATE_LABEL))}
          />
          <FacetGroup
            title="Versão do agente"
            single
            values={withSelected(f?.agent_version, params.get('agent_version') ? [params.get('agent_version') as string] : [])}
            selected={params.get('agent_version') ? [params.get('agent_version') as string] : []}
            onChange={(next) => setSingle('agent_version', next[0] ?? '')}
            defaultOpen={false}
          />
          <FacetGroup
            title="Estado do registro"
            values={withSelected(f?.state, list(params, 'state')).filter(
              (v) => v.count > 0 || list(params, 'state').includes(v.value),
            )}
            selected={list(params, 'state')}
            labelFor={(v) => label(DEVICE_STATE_LABEL, v.value)}
            onChange={(next) => setMulti('state', next.filter((v) => (DEVICE_STATES as string[]).includes(v)))}
            defaultOpen={false}
          />
          <label className="check facet-extra">
            <input
              type="checkbox"
              checked={params.get('superseded') === '1'}
              onChange={(e) => update((p) => (e.target.checked ? p.set('superseded', '1') : p.delete('superseded')))}
            />
            Incluir registros substituídos (reinstalações)
          </label>
        </FacetPanel>

        <section className="queue-main" aria-label="Resultados">
          <form
            className="queue-search"
            role="search"
            aria-label="Buscar dispositivos"
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              setSingle('q', text.trim());
            }}
          >
            {!showFilters ? (
              <Button icon="filter" onClick={() => setShowFilters(true)} aria-expanded={false}>
                Filtros{activeFacets ? ` (${activeFacets})` : ''}
              </Button>
            ) : null}
            <SearchInput
              label="Hostname"
              className="queue-search-box"
              value={text}
              onChange={(e) => setText(e.target.value)}
              maxLength={64}
              placeholder="Buscar por hostname ou conta do último logon"
            />
            <Button type="submit" variant="primary">
              Buscar
            </Button>
            <label className="inline-field">
              <span className="muted">Ordenar por</span>
              <Select value={sort} onChange={(e) => update((p) => (e.target.value === 'hostname' ? p.delete('sort') : p.set('sort', e.target.value)))}>
                {SORTS.map((s) => (
                  <option key={s.value} value={s.value}>
                    {s.label}
                  </option>
                ))}
              </Select>
            </label>
            <span className="toolbar-end">
              <ColumnPicker columns={COLUMNS} hidden={hidden} onToggle={toggleColumn} />
            </span>
          </form>
          <FilterChips chips={chips} onClear={clear} />
          {canBulk && selected.size > 0 ? (
            <BulkDeviceBar
              ids={Array.from(selected)}
              names={Object.fromEntries((devices.data?.items ?? []).map((d) => [d.id, d.hostname || d.id]))}
              live={(devices.data?.items ?? []).some((d) => selected.has(d.id) && (d.state === 'active' || d.state === 'blocked'))}
              onDone={() => {
                setSelected(new Set());
                reload();
              }}
            />
          ) : null}
          {devices.error ? (
            <ErrorBox error={devices.error} onRetry={devices.reload} />
          ) : devices.data === undefined ? (
            <Loading kind="table" text="Carregando os dispositivos…" />
          ) : devices.data.items.length === 0 ? (
            emptyList
          ) : (
            ((data) => (
              <div className={devices.loading ? 'is-refreshing' : undefined} aria-busy={devices.loading}>
                <p className="result-count muted small">{plural(data.total, 'dispositivo', 'dispositivos')}</p>
                <div className="table-scroll">
                  <table className="table table-dense table-spine table-cards">
                    <caption className="sr-only">Lista de dispositivos</caption>
                    <thead>
                      <tr>
                        {canBulk ? (
                          <th scope="col" className="col-check">
                            <input
                              type="checkbox"
                              aria-label="Selecionar todos desta página"
                              checked={allSelected}
                              onChange={(e) => setSelected(e.target.checked ? new Set(data.items.map((d) => d.id)) : new Set())}
                            />
                          </th>
                        ) : null}
                        <th scope="col">Hostname</th>
                        <th scope="col">Saúde</th>
                        {show('alerts') ? (
                          <th scope="col" className="num">
                            Detecções abertas
                          </th>
                        ) : null}
                        {show('online') ? <th scope="col">Conexão</th> : null}
                        {show('isolation') ? <th scope="col">Isolamento</th> : null}
                        {show('user') ? <th scope="col">Último logon observado</th> : null}
                        {show('group') ? <th scope="col">Grupo</th> : null}
                        {show('os') ? <th scope="col">Sistema</th> : null}
                        {show('agent') ? <th scope="col">Agente</th> : null}
                        {show('seen') ? <th scope="col">Último contato</th> : null}
                      </tr>
                    </thead>
                    <tbody>
                      {data.items.map((d) => (
                        <tr key={d.id} className={`spine-health-${d.health?.state ?? 'unknown'}${selected.has(d.id) ? ' row-selected' : ''}`}>
                          {canBulk ? (
                            <td className="col-check">
                              <input
                                type="checkbox"
                                aria-label={`Selecionar ${d.hostname || d.id}`}
                                checked={selected.has(d.id)}
                                onChange={() => toggle(d.id)}
                              />
                            </td>
                          ) : null}
                          <td className="cell-main">
                            <ContextLink className="nowrap" to={`/devices/${d.id}`}>
                              {d.hostname || d.id}
                            </ContextLink>
                            {d.state !== 'active' ? (
                              <>
                                {' '}
                                <DeviceStateBadge state={d.state} />
                              </>
                            ) : null}
                            {d.silenced ? (
                              <>
                                {' '}
                                <SilencedBadge device={d} />
                              </>
                            ) : null}
                            {d.possible_clone_of ? (
                              <span className="badge badge-warning" title="Possível clone de outro dispositivo">
                                possível clone
                              </span>
                            ) : null}
                            {d.tags && Object.keys(d.tags).length ? (
                              <div className="cell-sub">
                                {Object.entries(d.tags)
                                  .slice(0, 3)
                                  .map(([k, v]) => `${k}=${v}`)
                                  .join(' · ')}
                              </div>
                            ) : null}
                          </td>
                          <td data-label="Saúde" className="cell-stack">
                            <HealthBadge health={d.health} compact os={deviceOs(d)} />
                            {d.health?.reasons?.length ? (
                              <div className="cell-sub cell-reason" title={d.health.reasons.map((r) => reasonText(r, deviceOs(d))).join('\n')}>
                                {reasonText(d.health.reasons[0], deviceOs(d))}
                                {d.health.reasons.length > 1 ? ` (+${d.health.reasons.length - 1})` : ''}
                              </div>
                            ) : null}
                          </td>
                          {show('alerts') ? (
                            <td className="num" data-label="Detecções abertas">
                              {d.open_alerts && d.open_alerts.count > 0 ? (
                                <Link
                                  className={`count-pill sev-text-${d.open_alerts.max_severity ?? 'unknown'}`}
                                  to={`/alerts?device_id=${encodeURIComponent(d.id)}`}
                                  title={`Mais grave: ${label(SEVERITY_LABEL, d.open_alerts.max_severity)}`}
                                  aria-label={`${formatNumber(d.open_alerts.count)} detecções abertas, a mais grave ${label(
                                    SEVERITY_LABEL,
                                    d.open_alerts.max_severity,
                                  )}`}
                                >
                                  {formatNumber(d.open_alerts.count)}
                                </Link>
                              ) : (
                                <span className="muted">0</span>
                              )}
                            </td>
                          ) : null}
                          {show('online') ? (
                            <td data-label="Conexão">
                              <OnlineBadge online={d.online} />
                            </td>
                          ) : null}
                          {show('isolation') ? (
                            <td data-label="Isolamento">
                              {d.isolation_state !== 'not_isolated' ? (
                                <IsolationBadge state={d.isolation_state} />
                              ) : !d.container_isolation?.isolated_count ? (
                                <span className="muted" title="Não isolado">
                                  —
                                </span>
                              ) : null}
                              <ContainersIsolatedBadge device={d} />
                            </td>
                          ) : null}
                          {show('user') ? (
                            <td data-label="Último logon observado" className="card-optional">
                              <LastUser user={d.last_user} compact />
                            </td>
                          ) : null}
                          {show('group') ? (
                            <td data-label="Grupo">{d.group ?? <span className="muted">—</span>}</td>
                          ) : null}
                          {show('os') ? (
                            <td data-label="Sistema" className="cell-stack card-optional">
                              <div className="nowrap truncate-sm device-os" title={d.os_name ?? undefined}>
                                <OsIcon os={deviceOs(d)} className="device-os-icon" />
                                <span>{d.os_name ?? '—'}</span>
                              </div>
                              {d.arch ? <div className="cell-sub">{d.arch}</div> : null}
                            </td>
                          ) : null}
                          {show('agent') ? (
                            <td className="nowrap cell-stack card-optional" data-label="Agente">
                              <span className="mono">{d.update?.installed_version ?? d.agent_version ?? '—'}</span>
                              {neverChecked(d.update) ? (
                                <div className="cell-sub">
                                  <span
                                    className="badge badge-danger"
                                    title="O atualizador do agente nunca verificou atualizações (mais de 2 h depois do registro)."
                                  >
                                    nunca verificou
                                  </span>
                                </div>
                              ) : d.update?.state === 'outdated' && d.update.health?.state === 'bad' ? (
                                <div className="cell-sub">
                                  <span
                                    className="badge badge-danger"
                                    title={d.update.health.codes.map((c) => reasonText(c, deviceOs(d))).join('\n')}
                                  >
                                    desatualizado
                                  </span>
                                </div>
                              ) : d.update?.state === 'outdated' ? (
                                <div className="cell-sub">
                                  <span
                                    className="badge badge-warning"
                                    title={`Instalada ${d.update.installed_version ?? '?'}; selecionada ${d.update.target_version ?? '?'}`}
                                  >
                                    desatualizado
                                  </span>
                                </div>
                              ) : d.update?.state === 'ahead' ? (
                                <div className="cell-sub">
                                  <span
                                    className="badge badge-info"
                                    title={`Instalada ${d.update.installed_version ?? '?'}; selecionada ${d.update.target_version ?? '?'}`}
                                  >
                                    à frente
                                  </span>
                                </div>
                              ) : null}
                            </td>
                          ) : null}
                          {show('seen') ? (
                            <td data-label="Último contato">
                              <Time value={d.last_seen_at} />
                            </td>
                          ) : null}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
                <OffsetPager
                  total={data.total}
                  limit={LIMIT}
                  offset={offset}
                  onChange={(next) => {
                    const p = new URLSearchParams(params);
                    if (next) p.set('offset', String(next));
                    else p.delete('offset');
                    setParams(p);
                  }}
                />
              </div>
            ))(devices.data)
          )}
        </section>
      </div>
    </div>
  );
}
