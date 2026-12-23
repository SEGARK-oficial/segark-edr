import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { aiApi, type ContainmentState } from '../../api/ai';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { Badge, Button, Card, Loadable, Mono, OffsetPager, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { containmentHref } from '../../lib/routes';
import { STATE_LABEL, STATE_TONE } from './aiLabels';
import { ContainInstanceButton } from './ContainInstance';
import { LakeDown } from './LakeDown';
import './ai.css';

const LIMIT = 50;

export function ContainmentsTab() {
  const [params, setParams] = useSearchParams();
  const deviceId = params.get('device_id') ?? '';
  const state = (Object.keys(STATE_LABEL) as ContainmentState[]).find((s) => s === params.get('state')) ?? null;
  const [offset, setOffset] = useState(0);
  const instances = useAsync((signal) => aiApi.instances({ days: 7, device_id: deviceId || undefined }, signal), [deviceId]);
  const orders = useAsync(
    (signal) => aiApi.containments({ device_id: deviceId || undefined, state: state ?? undefined, limit: LIMIT, offset }, signal),
    [deviceId, state, offset],
  );
  const set = (key: string, value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setOffset(0);
    setParams(next, { replace: true });
  };
  return (
    <>
      {deviceId ? (
        <p className="ai-summary">
          <span className="ai-chip">
            Só um host
            <Button size="sm" variant="ghost" onClick={() => set('device_id', null)}>
              Ver todos os hosts
            </Button>
          </span>
        </p>
      ) : null}
      <Card
        title="Instâncias de agente de IA com detecção"
        subtitle="Últimos 7 dias. Cada linha é a raiz de uma instância que as regras de origem de marca apontaram."
        flush
      >
        <Loadable state={instances} skeleton="table">
          {(d) =>
            !d.available ? (
              <div className="ai-card-pad">
                <LakeDown what="o inventário" />
              </div>
            ) : d.items.length === 0 ? (
              <p className="ai-card-pad muted">Nenhuma instância de agente de IA apontada por uma detecção nos últimos 7 dias.</p>
            ) : (
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Instâncias de agente de IA com detecção</caption>
                  <thead>
                    <tr>
                      <th scope="col">Host e raiz</th>
                      <th scope="col">Última detecção</th>
                      <th scope="col" className="num">Detecções</th>
                      <th scope="col">Contenção</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((i) => (
                      <tr key={`${i.device_id}:${i.instance}`}>
                        <td className="cell-main">
                          <DeviceRef deviceId={i.device_id} hostname={i.hostname} />
                          <div className="cell-sub">
                            PID {i.pid}
                            {i.path ? <> · <span className="mono">{i.path}</span></> : null}
                          </div>
                        </td>
                        <td>
                          {i.last_rule_title || i.last_rule_id}
                          <div className="cell-sub">
                            <Mono>{i.last_rule_id}</Mono> · <Time value={i.last_seen} />
                          </div>
                        </td>
                        <td className="num">{formatNumber(i.detections)}</td>
                        <td>
                          {i.order ? (
                            <Link to={containmentHref(i.order.id)}>
                              <Badge tone={STATE_TONE[i.order.state]}>{STATE_LABEL[i.order.state]}</Badge>
                            </Link>
                          ) : i.containment && !i.containment.supported ? (
                            <span className="muted small">{i.containment.text}</span>
                          ) : (
                            <ContainInstanceButton
                              small
                              deviceId={i.device_id}
                              detectionId={i.last_detection_id}
                              instance={i.instance}
                              hostname={i.hostname}
                              ruleTitle={i.last_rule_title}
                            />
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </CardTable>
              </div>
            )
          }
        </Loadable>
      </Card>
      <Card
        title="Ordens de contenção"
        actions={
          <label className="ai-inline-field">
            Situação
            <select value={state ?? ''} onChange={(e) => set('state', e.target.value || null)}>
              <option value="">Todas</option>
              {(Object.keys(STATE_LABEL) as ContainmentState[]).map((s) => (
                <option key={s} value={s}>
                  {STATE_LABEL[s]}
                </option>
              ))}
            </select>
          </label>
        }
        flush
      >
        <Loadable state={orders} skeleton="table">
          {(d) =>
            d.items.length === 0 ? (
              <p className="ai-card-pad muted">{state || deviceId ? 'Nenhuma ordem com este filtro.' : 'Nenhuma ordem de contenção ainda.'} Ela começa em “Conter a instância…”, a partir de uma detecção.</p>
            ) : (
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Ordens de contenção, da mais recente</caption>
                  <thead>
                    <tr>
                      <th scope="col">Situação</th>
                      <th scope="col">Alvo</th>
                      <th scope="col">Regra</th>
                      <th scope="col">Pedida e autorizada por</th>
                      <th scope="col">Quando</th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((o) => (
                      <tr key={o.id}>
                        <td>
                          <Link to={containmentHref(o.id)} className="ai-order-link">
                            <Badge tone={STATE_TONE[o.state]}>{STATE_LABEL[o.state]}</Badge>
                            <span className="sr-only">: abrir a ordem</span>
                          </Link>
                        </td>
                        <td className="cell-main">
                          {o.hostname ?? o.device_id}
                          <div className="cell-sub">
                            {o.app?.name ? `${o.app.name} · ` : ''}
                            {plural(o.processes, 'processo', 'processos')}
                            {o.confirmed !== null ? ` · ${formatNumber(o.confirmed)} confirmados` : ''}
                          </div>
                        </td>
                        <td>
                          {o.rule_title || o.rule_id}
                          <div className="cell-sub mono">{o.rule_id}</div>
                        </td>
                        <td>
                          {o.requested_by?.name ?? '—'}
                          <div className="cell-sub">{o.approved_by ? `autorizada por ${o.approved_by.name ?? 'outro operador'}` : 'sem autorização'}</div>
                        </td>
                        <td>
                          <Time value={o.created_at} />
                          {o.attempts > 1 ? <div className="cell-sub">{formatNumber(o.attempts)} tentativas</div> : null}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </CardTable>
                {d.total > LIMIT ? <OffsetPager total={d.total} limit={LIMIT} offset={offset} onChange={setOffset} /> : null}
              </div>
            )
          }
        </Loadable>
      </Card>
    </>
  );
}
