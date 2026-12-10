import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import {
  deviceControlApi,
  type Peripheral,
  type PeripheralResult,
} from '../../api/fleetControls';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { FilterTiles, type FilterTile } from '../../components/FilterTiles';
import { roleHint } from '../../components/RoleGate';
import { Tabs } from '../../components/Tabs';
import { Card, CursorPager, Loadable, PageHeader, SearchInput, Segmented, Time, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { useDebounced } from '../../hooks/useDebounced';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatNumber } from '../../lib/format';
import { deviceHref, policyListHref } from '../../lib/routes';
import { AccessDialog } from './AccessDialog';
import { CATEGORY_SHORT, NOT_ENFORCED_REASON, RESULT, categoryName, peripheralId } from './labels';
import { ResultBadge } from './ResultBadge';
import './deviceControl.css';

/**
 * "USB e periféricos": what the hosts saw (the agent's device control events, Windows and Linux) and the way to change
 * it. The rules live in the device_control policies; here the operator starts from the device that was blocked or
 * asked to be released and decides its access, which becomes an exception of the policy.
 */

type Tab = 'devices' | 'events';
type Days = '7' | '30';

/** The tiles count peripherals with at least one event of the kind in the window; the filter uses the same test. */
const TILE_RESULTS: PeripheralResult[] = ['blocked', 'requested', 'not_enforced', 'read_only', 'audit', 'allowed'];
const TILE_LABEL: Record<PeripheralResult, string> = {
  blocked: 'Bloqueados',
  requested: 'Pediram liberação',
  // The policy wanted a block the agent could not apply: the device stayed usable (worth a look).
  not_enforced: 'Não impostos',
  read_only: 'Somente leitura',
  audit: 'Seriam bloqueados',
  allowed: 'Liberados',
};
const TILE_TONE: Partial<Record<PeripheralResult, Tone>> = {
  blocked: 'danger',
  requested: 'warning',
  not_enforced: 'warning',
  allowed: 'success',
};

function isResult(value: string | null): value is PeripheralResult {
  return !!value && (TILE_RESULTS as string[]).includes(value);
}

const had = (p: Peripheral, r: PeripheralResult) => p[r] > 0;

export function DeviceControlPage() {
  usePageTitle('USB e periféricos');
  const auth = useAuth();
  const [params, setParams] = useSearchParams();
  const tab: Tab = params.get('tab') === 'events' ? 'events' : 'devices';
  const days: Days = params.get('days') === '7' ? '7' : '30';
  const set = (patch: Record<string, string | null>) => {
    const q = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v === null || v === '') q.delete(k);
      else q.set(k, v);
    }
    setParams(q, { replace: true });
  };
  if (!auth.can('analyst')) {
    return (
      <>
        <PageHeader title="USB e periféricos" icon="usb" />
        <Card title="USB e periféricos">
          <p className="muted">{roleHint('analyst')}</p>
        </Card>
      </>
    );
  }
  return (
    <>
      <PageHeader
        title="USB e periféricos"
        icon="usb"
        meta={<span className="muted">Vistos nos últimos {days} dias</span>}
        actions={
          <span className="button-row">
            <Segmented
              legend="Período"
              value={days}
              onChange={(v) => set({ days: v === '30' ? null : v })}
              options={[
                { value: '7', label: '7 dias' },
                { value: '30', label: '30 dias' },
              ]}
            />
            <Link className="btn btn-ghost" to={policyListHref('workstation', 'device_control')}>
              Regras das estações
            </Link>
            <Link className="btn btn-ghost" to={policyListHref('server', 'device_control')}>
              Regras dos servidores
            </Link>
          </span>
        }
      />
      <Tabs
        label="USB e periféricos"
        current={tab}
        onChange={(t) => set({ tab: t === 'devices' ? null : t })}
        tabs={[
          { key: 'devices', label: 'Dispositivos vistos' },
          { key: 'events', label: 'Eventos' },
        ]}
      >
        {tab === 'devices' ? (
          <InventoryView days={Number(days)} params={params} set={set} admin={auth.can('admin')} />
        ) : (
          <EventsView days={Number(days)} params={params} set={set} />
        )}
      </Tabs>
    </>
  );
}

function InventoryView({
  days,
  params,
  set,
  admin,
}: {
  days: number;
  params: URLSearchParams;
  set: (patch: Record<string, string | null>) => void;
  admin: boolean;
}) {
  const raw = params.get('result');
  const result = isResult(raw) ? raw : null;
  const category = params.get('category') ?? '';
  const [q, setQ] = useState(params.get('q') ?? '');
  const search = useDebounced(q.trim(), 300);
  const [editing, setEditing] = useState<Peripheral | null>(null);
  const inventory = useAsync(
    (signal) => deviceControlApi.devices({ days, q: search || undefined, category: category || undefined, limit: 500 }, signal),
    [days, search, category],
  );
  const all = inventory.data?.items ?? [];
  const tiles: FilterTile<PeripheralResult>[] = TILE_RESULTS.map((r) => ({
    key: r,
    label: TILE_LABEL[r],
    count: inventory.data ? all.filter((p) => had(p, r)).length : undefined,
    tone: TILE_TONE[r],
  }));
  const shown = result ? all.filter((p) => had(p, result)) : all;

  return (
    <div className="stack">
      <FilterTiles label="Dispositivos por resultado" tiles={tiles} value={result} onChange={(v) => set({ result: v })} />
      <div className="dc-filters">
        <SearchInput
          label="Buscar por nome, VID, PID ou série"
          placeholder="Nome, VID, PID ou série"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <label className="dc-select">
          <span className="sr-only">Categoria</span>
          <select value={category} onChange={(e) => set({ category: e.target.value || null })} aria-label="Categoria">
            <option value="">Todas as categorias</option>
            {Object.entries(CATEGORY_SHORT).map(([value, text]) => (
              <option key={value} value={value}>
                {text}
              </option>
            ))}
          </select>
        </label>
      </div>
      {inventory.data?.truncated ? (
        <p className="state state-warning" role="status">
          Mostrando os {formatNumber(all.length)} dispositivos vistos mais recentemente; os totais contam só esses. Refine
          a busca para ver os demais.
        </p>
      ) : null}
      <Loadable
        skeleton="table"
        state={inventory}
        loadingText="Carregando os dispositivos vistos…"
        isEmpty={() => shown.length === 0}
        empty={
          result || search || category
            ? 'Nenhum dispositivo com esses filtros no período.'
            : 'Nenhum dispositivo USB ou periférico visto no período. Os agentes relatam quando há uma política de USB e periféricos atribuída.'
        }
      >
        {() => (
          <div className="table-wrap">
            <CardTable className="table">
              <caption className="sr-only">
                Dispositivos vistos{result ? `: ${TILE_LABEL[result].toLowerCase()}` : ''}, do mais recente ao mais antigo
              </caption>
              <thead>
                <tr>
                  <th scope="col">Dispositivo</th>
                  <th scope="col">Último resultado</th>
                  <th scope="col">Hosts</th>
                  <th scope="col">Visto por último</th>
                  <th scope="col">
                    <span className="sr-only">Ações</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((p) => (
                  <tr key={p.key}>
                    <td className="cell-main">
                      <strong>{p.name || 'Sem nome'}</strong>
                      <div className="cell-sub">
                        {categoryName(p.category)} · <span className="mono">{peripheralId(p)}</span>
                      </div>
                    </td>
                    <td>
                      <ResultBadge result={p.last_result} />
                      {p.blocked > 0 && p.last_result !== 'blocked' ? (
                        <div className="muted small">{formatNumber(p.blocked)} bloqueios no período</div>
                      ) : null}
                    </td>
                    <td className="num">{formatNumber(p.hosts)}</td>
                    <td className="small">
                      <Time value={p.last_seen} />
                      {p.last_device_id ? (
                        <div>
                          <Link to={`${deviceHref(p.last_device_id)}?tab=controls`}>{p.last_hostname || p.last_device_id}</Link>
                          {p.last_user ? <span className="muted"> · {p.last_user}</span> : null}
                        </div>
                      ) : null}
                    </td>
                    <td>
                      <span className="button-row dc-actions">
                        <Link className="btn btn-small btn-ghost" to={`?tab=events&key=${encodeURIComponent(p.key)}`}>
                          Eventos
                        </Link>
                        {admin ? (
                          <button
                            type="button"
                            className="btn btn-small"
                            aria-label={`Definir acesso: ${p.name || peripheralId(p)}`}
                            onClick={() => setEditing(p)}
                          >
                            Definir acesso
                          </button>
                        ) : null}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
      {editing ? <AccessDialog peripheral={editing} onClose={() => setEditing(null)} onDone={inventory.reload} /> : null}
    </div>
  );
}

function EventsView({
  days,
  params,
  set,
}: {
  days: number;
  params: URLSearchParams;
  set: (patch: Record<string, string | null>) => void;
}) {
  const key = params.get('key') ?? '';
  const raw = params.get('result');
  const result = isResult(raw) ? raw : null;
  const [cursors, setCursors] = useState<string[]>([]);
  const cursor = cursors.at(-1);
  const events = useAsync(
    (signal) =>
      deviceControlApi.events({ days, key: key || undefined, result: result ?? undefined, limit: 100, cursor }, signal),
    [days, key, result, cursor],
  );
  const restart = (patch: Record<string, string | null>) => {
    setCursors([]);
    set(patch);
  };
  return (
    <div className="stack">
      <div className="dc-filters">
        <label className="dc-select">
          <span className="sr-only">Resultado</span>
          <select value={result ?? ''} aria-label="Resultado" onChange={(e) => restart({ result: e.target.value || null })}>
            <option value="">Todos os resultados</option>
            {TILE_RESULTS.map((r) => (
              <option key={r} value={r}>
                {RESULT[r][0]}
              </option>
            ))}
          </select>
        </label>
        {key ? (
          <span className="dc-chip">
            Um dispositivo: <span className="mono">{key.replace(/^(usb|inst):/, '')}</span>
            <button type="button" className="btn btn-small btn-ghost" onClick={() => restart({ key: null })}>
              Ver todos
            </button>
          </span>
        ) : null}
      </div>
      <Loadable
        skeleton="table"
        state={events}
        loadingText="Carregando os eventos…"
        isEmpty={(d) => d.items.length === 0}
        empty="Nenhum evento com esses filtros no período."
      >
        {(d) => (
          <>
            <div className="table-wrap">
              <CardTable className="table table-dense">
                <caption className="sr-only">Eventos de USB e periféricos, do mais recente ao mais antigo</caption>
                <thead>
                  <tr>
                    <th scope="col">Quando</th>
                    <th scope="col">Resultado</th>
                    <th scope="col">Dispositivo</th>
                    <th scope="col">Host e usuário</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((e, i) => (
                    <tr key={`${e.observed_at}-${i}`}>
                      <td className="small">
                        <Time value={e.observed_at} />
                      </td>
                      <td>
                        <ResultBadge result={e.result} />
                        {e.result === 'not_enforced' && (e.reason || e.layer) ? (
                          <div className="muted small">{NOT_ENFORCED_REASON[e.reason || e.layer || ''] ?? e.reason ?? e.layer}</div>
                        ) : null}
                        {e.exception_id ? <div className="muted small">pela exceção {e.exception_id}</div> : null}
                      </td>
                      <td className="cell-main">
                        {e.name || 'Sem nome'}
                        <div className="cell-sub">
                          {categoryName(e.category)} · <span className="mono">{peripheralId(e)}</span>
                        </div>
                      </td>
                      <td className="small">
                        <Link to={`${deviceHref(e.device_id)}?tab=controls`}>{e.hostname || e.device_id}</Link>
                        {e.user ? <div className="muted">{e.user}</div> : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            </div>
            {cursors.length > 0 || d.next_cursor ? (
              <CursorPager
                page={cursors.length}
                hasNext={!!d.next_cursor}
                onPrevious={() => setCursors((c) => c.slice(0, -1))}
                onNext={() => d.next_cursor && setCursors((c) => [...c, d.next_cursor as string])}
              />
            ) : null}
          </>
        )}
      </Loadable>
    </div>
  );
}
