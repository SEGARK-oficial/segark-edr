import { useState } from 'react';
import { useSearchParams } from 'react-router';
import { govApi, type CallsPage, type ToolCall } from '../../api/aiGovernance';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { Badge, Button, Loadable, Mono, OffsetPager, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import {
  ACTION_CLASS_LABEL,
  AUTO_LOCK_CAUSE,
  CHANNEL_LABEL,
  EFFECTIVE_LABEL,
  EFFECTIVE_TONE,
  FORWARD_LABEL,
  FORWARD_NOTE,
  FORWARD_TONE,
  reasonText,
} from './governanceLabels';
import { LakeDown } from './LakeDown';
import { ArgNames, ToolName } from './toolParts';
import './ai.css';

const DAYS = [1, 7, 30, 90];
const EFFECTIVE_FILTER = ['allow', 'ask', 'deny', 'audit', 'would_ask', 'would_deny', 'invalidated'] as const;
const FORWARD_FILTER = ['refused', 'pending', 'released', 'forwarded', 'completed', 'failed', 'unknown', 'audited', 'invalidated'] as const;

export function CallsTab() {
  const [params, setParams] = useSearchParams();
  const days = DAYS.includes(Number(params.get('days'))) ? Number(params.get('days')) : 7;
  const effective = (EFFECTIVE_FILTER as readonly string[]).includes(params.get('effective') ?? '') ? params.get('effective')! : '';
  const forward = (FORWARD_FILTER as readonly string[]).includes(params.get('forward') ?? '') ? params.get('forward')! : '';
  const channel = ['hook', 'mcp_gateway'].includes(params.get('channel') ?? '') ? params.get('channel')! : '';
  const [offset, setOffset] = useState(0);
  const set = (key: string, value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setOffset(0);
    setParams(next, { replace: true });
  };
  const page = useAsync(
    (signal) =>
      govApi.calls(
        { days, effective: effective || undefined, forward_state: forward || undefined, channel: channel || undefined, limit: 50, offset },
        signal,
      ),
    [days, effective, forward, channel, offset],
  );
  const active = [
    effective ? EFFECTIVE_LABEL[effective as keyof typeof EFFECTIVE_LABEL].toLowerCase() : null,
    forward ? FORWARD_LABEL[forward as keyof typeof FORWARD_LABEL].toLowerCase() : null,
    channel ? CHANNEL_LABEL[channel] : null,
  ].filter(Boolean);
  return (
    <>
      <div className="toolbar ai-toolbar" role="group" aria-label="Filtros das chamadas">
        <label className="ai-inline-field">
          Período
          <select value={days} onChange={(e) => set('days', e.target.value === '7' ? null : e.target.value)}>
            {DAYS.map((d) => (
              <option key={d} value={d}>
                {d === 1 ? 'Último dia' : `Últimos ${d} dias`}
              </option>
            ))}
          </select>
        </label>
        <label className="ai-inline-field">
          Decisão
          <select value={effective} onChange={(e) => set('effective', e.target.value || null)}>
            <option value="">Todas</option>
            {EFFECTIVE_FILTER.map((v) => (
              <option key={v} value={v}>
                {EFFECTIVE_LABEL[v]}
              </option>
            ))}
          </select>
        </label>
        <label className="ai-inline-field">
          Desfecho
          <select value={forward} onChange={(e) => set('forward', e.target.value || null)}>
            <option value="">Todos</option>
            {FORWARD_FILTER.map((v) => (
              <option key={v} value={v}>
                {FORWARD_LABEL[v]}
              </option>
            ))}
          </select>
        </label>
        <Segmented
          legend="Canal"
          value={(channel || 'all') as 'all' | 'hook' | 'mcp_gateway'}
          onChange={(v) => set('channel', v === 'all' ? null : v)}
          options={[
            { value: 'all', label: 'Todos' },
            { value: 'hook', label: 'Cliente de IA' },
            { value: 'mcp_gateway', label: 'Gateway MCP' },
          ]}
        />
      </div>
      <Loadable state={page} skeleton="table">
        {(d) =>
          !d.available ? (
            <LakeDown what="o registro das chamadas" />
          ) : (
            <>
              <p className="ai-summary" role="status">
                {grouped(d) ? plural(d.total, 'linha', 'linhas') : plural(d.total, 'chamada', 'chamadas')} nos últimos {d.days === 1 ? 'dia' : `${d.days} dias`}
                {active.length ? <> · filtros: {active.join(', ')}</> : null}
                {grouped(d) ? <> · valem por {plural(sumCalls(d), 'chamada', 'chamadas')} no período, porque há linhas agrupadas</> : null}
                {d.counts && (d.counts.forward_state.unknown ?? 0) > 0 && forward !== 'unknown' ? (
                  <>
                    {' · '}
                    <button type="button" className="btn-link" onClick={() => set('forward', 'unknown')}>
                      {plural(d.counts.forward_state.unknown, 'sem desfecho conhecido', 'sem desfecho conhecido')}
                    </button>
                  </>
                ) : null}
              </p>
              {d.truncated ? (
                <p className="state state-warning" role="status">
                  Há mais chamadas do que a página lê de uma vez: reduza o período ou filtre.
                </p>
              ) : null}
              {d.items.length === 0 ? (
                <div className="empty-state compact state-empty">
                  <div className="state-body">
                    {active.length ? (
                      <>
                        Nenhuma chamada com estes filtros.{' '}
                        <Button size="sm" onClick={() => setParams({ tab: 'chamadas' }, { replace: true })}>
                          Limpar os filtros
                        </Button>
                      </>
                    ) : (
                      'Nenhuma chamada registrada. Só hosts Linux com a política de ferramentas ativa registram chamadas.'
                    )}
                  </div>
                </div>
              ) : (
                <>
                  <div className="table-wrap">
                    <CardTable className="table table-dense">
                      <caption className="sr-only">Chamadas de ferramenta decididas pela política, da mais recente</caption>
                      <thead>
                        <tr>
                          <th scope="col">Quando</th>
                          <th scope="col">Ferramenta</th>
                          <th scope="col">Decisão</th>
                          <th scope="col">Desfecho</th>
                          <th scope="col">Host</th>
                        </tr>
                      </thead>
                      <tbody>
                        {d.items.map((c) => (
                          <CallRow key={`${c.device_id}:${c.call_id || c.seq}`} c={c} />
                        ))}
                      </tbody>
                    </CardTable>
                  </div>
                  {d.total > d.limit ? <OffsetPager total={d.total} limit={d.limit} offset={offset} onChange={setOffset} /> : null}
                </>
              )}
            </>
          )
        }
      </Loadable>
    </>
  );
}

/** `calls_by_effective` soma o período inteiro, sem os filtros de decisão. */
const sumCalls = (d: CallsPage) => Object.values(d.calls_by_effective ?? {}).reduce((a, b) => a + b, 0);
const grouped = (d: CallsPage) => {
  const lines = Object.values(d.counts?.effective ?? {}).reduce((a, b) => a + b, 0);
  return sumCalls(d) > lines && lines > 0;
};

/** Travou, ou por que não travou: auditoria, teto por usuário ou disjuntor do host. */
function autoLockText(a: NonNullable<ToolCall['auto_lock']>): string {
  const why = AUTO_LOCK_CAUSE[a.cause] ?? a.cause;
  if (a.kind === 'auto_lock') return `travou a sessão: ${why}`;
  if (a.stopped_by === 'limit') return `não travou, pelo limite de travas por hora: ${why}`;
  if (a.stopped_by === 'breaker') return `não travou, porque o host já teve travas demais: ${why}`;
  return `travaria a sessão (auditoria): ${why}`;
}

function CallRow({ c }: { c: ToolCall }) {
  const fs = c.forward_state as keyof typeof FORWARD_LABEL;
  const eff = c.effective as keyof typeof EFFECTIVE_LABEL;
  return (
    <tr>
      <td className="cell-stack">
        <Time value={c.at} />
        {c.latency_ms ? <div className="cell-sub">{formatNumber(c.latency_ms)} ms</div> : null}
      </td>
      <td className="cell-main cell-stack">
        <ToolName s={{ ...c, server_version: c.server_version || null }} />
        {c.forward_state !== 'invalidated' ? (
          <div className="cell-sub">
            Ação {ACTION_CLASS_LABEL[c.action] ?? c.action} · argumentos: <ArgNames keys={c.arg_keys} />
          </div>
        ) : null}
      </td>
      <td className="cell-stack">
        <Badge tone={EFFECTIVE_TONE[c.effective] ?? 'neutral'}>{EFFECTIVE_LABEL[eff] ?? c.effective}</Badge>
        <div className="cell-sub">
          {reasonText(c.reason)}
          {c.rule_id ? (
            <>
              {' · '}
              <Mono>{c.rule_id}</Mono>
            </>
          ) : null}
        </div>
        {c.auto_lock ? <div className="cell-sub">{autoLockText(c.auto_lock)}</div> : null}
        {c.contingency ? <div className="cell-sub">contingência: o agente não conseguiu decidir a tempo</div> : null}
        {(c.represents ?? 1) > 1 ? <div className="cell-sub">Esta linha vale por {formatNumber(c.represents)} chamadas iguais, juntadas pelo agente saturado</div> : null}
        {c.unknown_fields.length ? <div className="cell-sub">desconhecido: {c.unknown_fields.join(', ')}</div> : null}
      </td>
      <td className="cell-stack">
        {FORWARD_TONE[c.forward_state] ? (
          <Badge tone={FORWARD_TONE[c.forward_state]}>{FORWARD_LABEL[fs] ?? c.forward_state}</Badge>
        ) : (
          <span>{FORWARD_LABEL[fs] ?? c.forward_state}</span>
        )}
        {FORWARD_NOTE[fs] ? <div className="cell-sub">{FORWARD_NOTE[fs]}</div> : null}
        {c.approval_id ? (
          <div className="cell-sub">
            aprovação <Mono>{c.approval_id}</Mono>
          </div>
        ) : null}
        {c.states && c.states.length > 1 ? <div className="cell-sub">{c.states.map((s) => FORWARD_LABEL[s as keyof typeof FORWARD_LABEL] ?? s).join(' → ')}</div> : null}
      </td>
      <td className="cell-stack">
        <DeviceRef deviceId={c.device_id} hostname={c.hostname} />
      </td>
    </tr>
  );
}
