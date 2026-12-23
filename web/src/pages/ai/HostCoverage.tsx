import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { aiOverviewApi, type HostCoverageState } from '../../api/aiOverview';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { Badge, Loadable, OffsetPager, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { deviceAiHref } from '../../lib/routes';
import { plural } from '../../lib/format';
import { LakeDown } from './LakeDown';

const STATE: Record<HostCoverageState, { label: string; tone: 'success' | 'warning' | 'neutral'; why: string }> = {
  governed: { label: 'Governado', tone: 'success', why: 'relata e aplica a política de ferramentas' },
  observed_only: { label: 'Só observado', tone: 'warning', why: 'relata, mas a política não bloqueia nada aqui' },
  not_reporting: { label: 'Sem cobertura', tone: 'neutral', why: 'não relata nada de IA' },
};
const LIMIT = 50;

/** Cada host por alcance da governança: a lista atrás dos números de cobertura da visão geral. */
export function HostCoverage() {
  const [params, setParams] = useSearchParams();
  const state = (Object.keys(STATE) as HostCoverageState[]).find((s) => s === params.get('state')) ?? null;
  const days = [1, 7, 30].includes(Number(params.get('days'))) ? Number(params.get('days')) : 7;
  const [offset, setOffset] = useState(0);
  const page = useAsync((signal) => aiOverviewApi.hosts({ days, state: state ?? undefined, limit: LIMIT, offset }, signal), [days, state, offset]);
  const pick = (next: string) => {
    const p = new URLSearchParams(params);
    if (next === 'all') p.delete('state');
    else p.set('state', next);
    setOffset(0);
    setParams(p, { replace: true });
  };
  return (
    <>
      <div className="toolbar ai-toolbar" role="group" aria-label="Filtros dos hosts">
        <Segmented
          showLegend
          legend="Situação"
          value={state ?? 'all'}
          onChange={pick}
          options={[{ value: 'all', label: 'Todos' }, ...(Object.keys(STATE) as HostCoverageState[]).map((s) => ({ value: s, label: STATE[s].label }))]}
        />
      </div>
      <Loadable state={page} skeleton="table">
        {(d) =>
          !d.available ? (
            <LakeDown what="a cobertura" />
          ) : d.items.length === 0 ? (
            <p className="muted">{state ? `Nenhum host na situação “${STATE[state].label}”.` : 'Nenhum host inscrito ainda.'}</p>
          ) : (
            <>
              <p className="ai-summary" role="status">
                {plural(d.total, 'host', 'hosts')}
                {state ? ` na situação “${STATE[state].label}”` : ''} · {days === 1 ? 'últimas 24 horas' : `últimos ${days} dias`}
              </p>
              <div className="table-scroll">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Cobertura da governança de IA por host</caption>
                  <thead>
                    <tr>
                      <th scope="col">Host</th>
                      <th scope="col">Sistema</th>
                      <th scope="col">Situação</th>
                      <th scope="col">IA no host</th>
                      <th scope="col">Último relato</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((h) => (
                      <tr key={h.device_id}>
                        <td className="cell-main">
                          <DeviceRef deviceId={h.device_id} hostname={h.hostname} />
                        </td>
                        <td>{h.os === 'windows' ? 'Windows' : h.os === 'linux' ? 'Linux' : h.os === 'macos' ? 'macOS' : h.os}</td>
                        <td className="cell-stack">
                          <Badge tone={STATE[h.state].tone}>{STATE[h.state].label}</Badge>
                          <div className="cell-sub">{STATE[h.state].why}</div>
                        </td>
                        <td className="cell-stack">
                          {h.with_ai ? <Link to={deviceAiHref(h.device_id)}>Ver no host</Link> : <span className="muted">{h.state === 'not_reporting' ? 'não medido' : 'nenhuma'}</span>}
                          {h.sources_incomplete ? <div className="cell-sub">{plural(h.sources_incomplete, 'fonte com leitura incompleta', 'fontes com leitura incompleta')}</div> : null}
                        </td>
                        <td>
                          <Time value={h.last_report_at} fallback={h.state === 'not_reporting' ? 'nada no período' : 'relata; nada de IA no período'} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </CardTable>
              </div>
              {d.total > d.limit ? <OffsetPager total={d.total} limit={d.limit} offset={d.offset} onChange={setOffset} /> : null}
            </>
          )
        }
      </Loadable>
    </>
  );
}
