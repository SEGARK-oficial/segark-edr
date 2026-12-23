import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { aiResponseApi, type ResponseMetrics } from '../../api/aiResponse';
import { CardTable } from '../../components/CardTable';
import { ContextLink } from '../../components/ContextLink';
import { Badge, Card, EmptyState, Loadable, Mono, OffsetPager, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber } from '../../lib/format';
import { aiHref, responseOrderHref } from '../../lib/routes';
import { LAYER_LABEL, LAYER_ORDER, LAYER_STATE_LABEL, LAYER_STATE_TONE, ORDER_STATE_LABEL, ORDER_STATE_TONE, formatMs } from './responseLabels';
import './ai.css';

const LIMIT = 50;

/**
 * As ordens da resposta coordenada (fase 3C) da organização, com a latência da ordem ao efeito confirmado (meta p95
 * ≤ 5 s) e o estado da automação (desligada). Uma ordem nasce da detecção (alerta ou contenção da instância) ou da
 * identidade; esta página não cria ordens soltas.
 */
export function ResponseOrdersTab() {
  const [params, setParams] = useSearchParams();
  const open = params.get('open') === '1';
  const [offset, setOffset] = useState(0);
  const list = useAsync((signal) => aiResponseApi.list({ open: open || undefined, limit: LIMIT, offset }, signal), [open, offset]);
  const pick = (next: 'all' | 'open') => {
    const p = new URLSearchParams(params);
    if (next === 'open') p.set('open', '1');
    else p.delete('open');
    setOffset(0);
    setParams(p, { replace: true });
  };
  const metrics = useAsync((signal) => aiResponseApi.metrics(30, signal), []);
  return (
    <div className="ai-response">
      <p className="ai-lead">
        Uma ordem só, autorizada por dois operadores, contém o agente de IA nas ferramentas, no endpoint e na identidade.
      </p>
      <div className="toolbar ai-toolbar">
        <Segmented
          legend="Ordens"
          value={open ? 'open' : 'all'}
          onChange={pick}
          options={[
            { value: 'all', label: 'Todas' },
            { value: 'open', label: 'Em aberto' },
          ]}
        />
      </div>
      <Loadable state={list} skeleton="table" loadingText="Carregando as ordens…">
        {(l) =>
          l.items.length === 0 ? (
            <EmptyState title={open ? 'Nenhuma ordem em aberto' : 'Nenhuma ordem ainda'}>
              Comece pela detecção (“Resposta coordenada” no alerta ou na contenção da instância) ou pela identidade do agente.
            </EmptyState>
          ) : (
            <Card title="Ordens" subtitle={`${formatNumber(l.total)} no total`} flush>
              <div className="table-wrap">
                <CardTable className="table table-dense">
                  <caption className="sr-only">Ordens da resposta coordenada, da mais recente para a mais antiga</caption>
                  <thead>
                    <tr>
                      <th scope="col">Ordem</th>
                      <th scope="col">Estado</th>
                      <th scope="col">Alvo</th>
                      <th scope="col">Camadas</th>
                      <th scope="col">Pedida</th>
                    </tr>
                  </thead>
                  <tbody>
                    {l.items.map((o) => (
                      <tr key={o.id}>
                        <td>
                          <Link to={responseOrderHref(o.id)}>
                            {o.kind === 'release' ? 'Liberação' : 'Contenção'} #{o.sequence}
                          </Link>
                          <span className="cell-sub">
                            <Mono>{o.order_id}</Mono>
                          </span>
                        </td>
                        <td>
                          <Badge tone={ORDER_STATE_TONE[o.state]}>{ORDER_STATE_LABEL[o.state]}</Badge>
                        </td>
                        <td>
                          {[o.hostname, o.identity].filter(Boolean).join(' · ') || '—'}
                          <span className="cell-sub">{o.reason}</span>
                        </td>
                        <td>
                          <ul className="ai-layer-chips" aria-label={`Camadas da ordem #${o.sequence}`}>
                            {o.layers.map((ly) => (
                              <li key={ly.layer}>
                                <Badge tone={LAYER_STATE_TONE[ly.state]}>
                                  {LAYER_LABEL[ly.layer]}: {LAYER_STATE_LABEL[ly.state]}
                                </Badge>
                              </li>
                            ))}
                          </ul>
                        </td>
                        <td>
                          <Time value={o.created_at} />
                          <span className="cell-sub">{o.requested_by?.name ?? '—'}</span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </CardTable>
              </div>
              {l.total > LIMIT ? <OffsetPager total={l.total} limit={LIMIT} offset={offset} onChange={setOffset} /> : null}
            </Card>
          )
        }
      </Loadable>
      <div className="ai-order-grid">
        <Loadable state={metrics} skeleton="card" loadingText="Calculando a latência…">
          {(m) => <MetricsCard metrics={m} />}
        </Loadable>
        <Loadable state={list} skeleton="card">
          {(l) => (
            <Card title="Resposta automática: desligada">
              <p>{l.automation.text}</p>
              <p className="small">Para ligar no futuro, será preciso:</p>
              <ul className="ai-guard-list">
                {l.automation.requirements.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
              <p className="muted small">
                Esta trava protege contra automação indevida e é separada da ordem de contenção. Ver{' '}
                <ContextLink to={aiHref('contencoes')}>contenções de instância</ContextLink>.
              </p>
            </Card>
          )}
        </Loadable>
      </div>
    </div>
  );
}

function MetricsCard({ metrics: m }: { metrics: ResponseMetrics }) {
  const o = m.order_to_effect;
  return (
    <Card
      title="Da ordem ao efeito confirmado"
      subtitle={`Últimos ${m.days} dias · meta p95 ≤ ${formatMs(m.target_ms)}`}
      flush
    >
      <p className="ai-card-pad">
        {o.n === 0 ? (
          'Nenhuma ordem confirmada em todas as camadas no período.'
        ) : (
          <>
            Ordem inteira (a camada mais lenta), {formatNumber(o.n)} {o.n === 1 ? 'ordem' : 'ordens'}: p95 <strong>{formatMs(o.p95_ms)}</strong>{' '}
            {o.within_target ? <Badge tone="success">dentro da meta</Badge> : <Badge tone="warning">acima da meta</Badge>}
          </>
        )}
      </p>
      <div className="table-wrap">
        <CardTable className="table table-dense">
          <caption className="sr-only">Latência e resultados por camada</caption>
          <thead>
            <tr>
              <th scope="col">Camada</th>
              <th scope="col" className="num">p50</th>
              <th scope="col" className="num">p95</th>
              <th scope="col" className="num">p99</th>
              <th scope="col" className="num">Confirmadas</th>
              <th scope="col" className="num">Pendentes</th>
              <th scope="col" className="num">Falha</th>
            </tr>
          </thead>
          <tbody>
            {LAYER_ORDER.map((name) => {
              const l = m.layers[name];
              return (
                <tr key={name}>
                  <th scope="row">{l.label}</th>
                  <td className="num">{formatMs(l.p50_ms)}</td>
                  <td className="num">{formatMs(l.p95_ms)}</td>
                  <td className="num">{formatMs(l.p99_ms)}</td>
                  <td className="num">{formatNumber(l.n)}</td>
                  <td className="num">{formatNumber(l.pending)}</td>
                  <td className="num">{l.failure_rate === null ? '—' : `${(l.failure_rate * 100).toLocaleString('pt-BR', { maximumFractionDigits: 1 })}%`}</td>
                </tr>
              );
            })}
          </tbody>
        </CardTable>
      </div>
      <p className="ai-card-pad muted small">{m.note}</p>
    </Card>
  );
}
