/**
 * "Quarentena": every file that went through a device's vault in the period, across the tenant, with where it is
 * now (in the vault, restored, deleted from the vault), the device and the detection that reported it
 * (`GET /api/quarantine`). Filters live in the URL: `state`, `q` (path, threat, SHA-256, vault id or host),
 * `device_id`, `days`.
 */
import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { liveResponseApi, type QuarantineState } from '../../api/liveResponse';
import type { Action } from '../../api/types';
import { CardTable } from '../../components/CardTable';
import {
  Button,
  Field,
  Loadable,
  Mono,
  OffsetPager,
  PageHeader,
  SearchInput,
  Segmented,
  Time,
  Toolbar,
} from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatNumber } from '../../lib/format';
import { actionHref, deviceHref } from '../../lib/routes';
import { QuarantineActions, QuarantineStateBadge, QUARANTINE_STATE_LABEL, restoredByText } from './quarantineParts';

const LIMIT = 50;
const PERIODS = [7, 30, 90, 365];
const STATES: (QuarantineState | '')[] = ['', 'in_vault', 'restored', 'deleted'];

export function QuarantinePage() {
  usePageTitle('Quarentena');
  const [params, setParams] = useSearchParams();
  const state = (STATES as string[]).includes(params.get('state') ?? '')
    ? ((params.get('state') ?? '') as QuarantineState | '')
    : '';
  const q = params.get('q') ?? '';
  const deviceId = params.get('device_id') ?? '';
  const days = PERIODS.includes(Number(params.get('days'))) ? Number(params.get('days')) : 90;
  const offset = Math.max(0, Number(params.get('offset')) || 0);
  const [text, setText] = useState(q);
  const [requested, setRequested] = useState<Record<string, Action>>({});

  const list = useAsync(
    (signal) =>
      liveResponseApi.fleetQuarantine(
        { state, q, device_id: deviceId || undefined, days, limit: LIMIT, offset },
        signal,
      ),
    [state, q, deviceId, days, offset],
  );

  const set = (changes: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    if (!('offset' in changes)) next.delete('offset');
    setParams(next);
  };
  const search = (e: FormEvent) => {
    e.preventDefault();
    set({ q: text.trim() });
  };
  const counts = list.data?.counts;

  return (
    <>
      <PageHeader
        title="Quarentena"
        subtitle="Arquivos que o antimalware tirou do lugar e guardou cifrados no cofre de cada dispositivo: onde estão agora, quem os restaurou ou excluiu e a detecção de origem."
      />
      <div className="stack">
        <Toolbar label="Filtros da quarentena">
          <Segmented<QuarantineState | ''>
            legend="Situação"
            value={state}
            onChange={(v) => set({ state: v })}
            options={STATES.map((s) => ({
              value: s,
              label:
                s === ''
                  ? 'Todas'
                  : `${QUARANTINE_STATE_LABEL[s]}${counts ? ` (${formatNumber(counts[s] ?? 0)})` : ''}`,
            }))}
          />
          <form role="search" aria-label="Buscar na quarentena" onSubmit={search} className="filter-row">
            <SearchInput
              label="Buscar"
              placeholder="Caminho, ameaça, SHA-256, ID ou host"
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <Button type="submit">Buscar</Button>
          </form>
          <Field label="Período">
            <select value={days} onChange={(e) => set({ days: e.target.value === '90' ? '' : e.target.value })}>
              {PERIODS.map((d) => (
                <option key={d} value={d}>
                  Últimos {d} dias
                </option>
              ))}
            </select>
          </Field>
          {deviceId ? (
            <Button size="sm" variant="ghost" onClick={() => set({ device_id: '' })}>
              Todos os dispositivos
            </Button>
          ) : null}
        </Toolbar>
        <Loadable
          skeleton="table"
          state={list}
          isEmpty={(d) => d.items.length === 0}
          empty="Nenhum arquivo passou pela quarentena com esses filtros no período."
          loadingText="Carregando a quarentena…"
        >
          {(data) => (
            <>
              <div className="table-wrap">
                <CardTable className="table table-compact">
                  <caption className="sr-only">Arquivos em quarentena</caption>
                  <thead>
                    <tr>
                      <th scope="col">Situação</th>
                      <th scope="col">Ameaça</th>
                      <th scope="col">Caminho original</th>
                      <th scope="col">SHA-256</th>
                      <th scope="col">Dispositivo</th>
                      <th scope="col">Quarentena em</th>
                      <th scope="col">Ações</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((item) => {
                      const key = `${item.device_id}:${item.quarantine_id}`;
                      const done = requested[key];
                      return (
                        <tr key={key}>
                          <td data-label="Situação">
                            <QuarantineStateBadge state={item.state} />
                            {item.state_at ? (
                              <div
                                className="cell-sub"
                                title={item.state === 'restored' ? restoredByText(item.restored_by) : undefined}
                              >
                                <Time value={item.state_at} />
                              </div>
                            ) : null}
                          </td>
                          <td data-label="Ameaça">
                            {item.alert_id ? (
                              <Link to={`/alerts/${encodeURIComponent(item.alert_id)}`}>
                                {item.threat_name || 'ameaça'}
                              </Link>
                            ) : (
                              item.threat_name
                            )}{' '}
                            <span className="muted">{item.threat_type}</span>
                          </td>
                          <td data-label="Caminho original" className="lr-path">
                            <Mono title={item.path}>{item.path}</Mono>
                          </td>
                          <td data-label="SHA-256">
                            <Mono title={item.sha256}>{item.sha256 ? `${item.sha256.slice(0, 12)}…` : '—'}</Mono>
                          </td>
                          <td data-label="Dispositivo">
                            <Link to={deviceHref(item.device_id)}>{item.hostname || item.device_id}</Link>
                          </td>
                          <td data-label="Quarentena em">
                            <Time value={item.quarantined_at} />
                          </td>
                          <td data-label="Ações">
                            {done ? (
                              <span role="status">
                                Ação enviada. <Link to={actionHref(done.id)}>Acompanhar</Link>
                              </span>
                            ) : (
                              <QuarantineActions
                                item={item}
                                onRequested={(a) => setRequested((r) => ({ ...r, [key]: a }))}
                                onAllowed={() => list.reload()}
                              />
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </CardTable>
              </div>
              <OffsetPager
                total={data.total}
                limit={LIMIT}
                offset={offset}
                onChange={(o) => set({ offset: o ? String(o) : '' })}
              />
              {data.truncated ? (
                <p className="state state-warning" role="status">
                  Há mais arquivos no período do que o limite da consulta: só os mais recentes aparecem. Reduza o
                  período.
                </p>
              ) : null}
            </>
          )}
        </Loadable>
        <p className="field-hint">
          Derivado dos eventos do antimalware (quarentena e restauração) e das ações de restauração e exclusão
          confirmadas. O descarte automático do cofre (acima de 1 GiB ou 5.000 objetos) não gera evento: o arquivo some
          sem aviso. Restaurar e excluir exigem a aprovação de um segundo administrador só quando a empresa liga essa
          exigência (Políticas › Configurações).
        </p>
      </div>
    </>
  );
}
