import { Link, useLocation, useSearchParams } from 'react-router';
import { caseHref } from '../../api/cases';
import { actionsApi } from '../../api/endpoints';
import { useAuth } from '../../auth/AuthContext';
import type { Action } from '../../api/types';
import { DataTable, type Column } from '../../components/DataTable';
import { ContextLink } from '../../components/ContextLink';
import { Icon } from '../../components/icons';
import { ActionStateBadge, Button, Field, OffsetPager, Select, Time } from '../../components/ui';
import { usePolling } from '../../hooks/usePolling';
import { useAsync } from '../../hooks/useAsync';
import { personLabel, shortId } from '../../lib/format';
import { ACTION_STATES, ACTION_STATE_LABEL, actionLabel } from '../../lib/labels';
import { actionHref, deviceHref } from '../../lib/routes';

const LIMIT = 50;

/** "Ações remotas" in Auditoria e histórico: every action sent to the agents (isolation, scans, LiveQuery, file
 * collection, Live Response…), filtered by state and device; the filters live in the address. */
export function ActionsLog() {
  const auth = useAuth();
  const location = useLocation();
  const [params, setParams] = useSearchParams();
  const state = params.get('state') ?? '';
  const queue = params.get('queue') ?? '';
  const caseId = params.get('case_id') ?? '';
  const deviceId = params.get('device_id') ?? '';
  const offset = Math.max(0, Number(params.get('offset') ?? 0) || 0);
  const list = useAsync(
    (signal) => actionsApi.list({ state: state || undefined, queue: queue || undefined, case_id: caseId || undefined, device_id: deviceId || undefined, limit: LIMIT, offset }, signal),
    [state, queue, caseId, deviceId, offset],
  );

  usePolling(list.reload, 30_000);

  const update = (patch: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    if (!('offset' in patch)) next.delete('offset');
    setParams(next, { state: location.state });
  };

  const columns: Column<Action>[] = [
    {
      key: 'created',
      header: 'Criada em',
      cell: (a) => (
        <ContextLink to={actionHref(a.id)}>
          <Time value={a.created_at} />
        </ContextLink>
      ),
      sort: (a, b) => (a.created_at ?? '').localeCompare(b.created_at ?? ''),
    },
    {
      key: 'action',
      header: 'Ação',
      cell: (a) => <ContextLink to={actionHref(a.id)}>{actionLabel(a.app_id, a.kind, a.payload)}</ContextLink>,
    },
    { key: 'state', header: 'Estado', cell: (a) => <ActionStateBadge state={a.state} />, sort: (a, b) => a.state.localeCompare(b.state) },
    {
      key: 'device',
      header: 'Dispositivo',
      cell: (a) => <ContextLink to={deviceHref(a.device_id)}>{a.hostname || shortId(a.device_id)}</ContextLink>,
    },
    {
      key: 'reason',
      header: 'Motivo',
      cell: (a) => (
        <span className="truncate" title={a.reason}>
          {a.reason}
        </span>
      ),
    },
    { key: 'requester', header: 'Solicitante', cell: (a) => <span title={a.requested_by ?? undefined}>{personLabel(a.requested_by, a.requested_by_name, auth.user?.id)}</span> },
    { key: 'expires', header: 'Expira em', cell: (a) => <Time value={a.expires_at} /> },
  ];
  const filtered = !!(state || queue || caseId || deviceId);

  return (
    <>
      <p className="muted">
        Acompanhe o envio, o aceite e o resultado informado por cada agente.
      </p>
      <DataTable
        caption="Fila de ações"
        maxHeight="none"
        columns={columns}
        rows={list.data?.items}
        rowKey={(a) => a.id}
        loading={list.loading}
        error={list.error}
        onRetry={list.reload}
        storageKey="actions"
        emptyTitle={filtered ? 'Nenhuma ação com estes filtros' : 'Nenhuma ação enviada ainda'}
        empty={
          filtered
            ? 'Escolha outro estado ou remova o filtro de dispositivo.'
            : 'As ações aparecem aqui quando alguém isola um host, pede uma varredura ou roda uma consulta ao vivo.'
        }
        rowClassName={(a) => (a.state === 'requested' ? 'row-highlight' : undefined)}
        toolbar={
          <>
            <div className="queue-views" role="group" aria-label="Fila de resposta">
              {/* the outcome first; the exact state (failed, rejected, expired, cancelled…) is on each row */}
              {([
                ['', 'Todas', undefined],
                ['pending', 'Em andamento', 'Pedidas, na fila, entregues ou aceitas pelo agente'],
                ['failed', 'Sem sucesso', 'Falharam, foram recusadas, expiraram ou foram canceladas'],
                ['confirmed', 'Concluídas', 'O agente confirmou a execução'],
              ] as const).map(([key, name, hint]) => (
                <Button key={key} size="sm" variant={queue === key && !state ? 'secondary' : 'ghost'} aria-pressed={queue === key && !state}
                  title={hint} onClick={() => update({ queue: key, state: '' })}>{name}</Button>
              ))}
              {/* Four eyes: the requests waiting for another administrator are one of the views. */}
              <Button size="sm" variant={state === 'requested' ? 'secondary' : 'ghost'} aria-pressed={state === 'requested'}
                onClick={() => update({ state: state === 'requested' ? '' : 'requested', queue: '' })}>Aguardando aprovação</Button>
            </div>
            {caseId ? <span className="chip">
              {auth.can('analyst') ? <Link to={caseHref(caseId)}>Caso vinculado</Link> : 'Caso vinculado'}
              <button type="button" className="chip-remove" aria-label="Remover filtro de caso" onClick={() => update({ case_id: '' })}><Icon name="close" size={12} /></button>
            </span> : null}
            <Field label="Estado exato">
              <Select value={state} onChange={(e) => update({ state: e.target.value, queue: '' })}>
                <option value="">Todos</option>
                {ACTION_STATES.map((s) => (
                  <option key={s} value={s}>
                    {ACTION_STATE_LABEL[s]}
                  </option>
                ))}
              </Select>
            </Field>
            {deviceId ? (
              <span className="chip">
                Dispositivo: <Link to={deviceHref(deviceId)}>{shortId(deviceId)}</Link>
                <button type="button" className="chip-remove" aria-label="Remover o filtro de dispositivo" onClick={() => update({ device_id: '' })}>
                  <Icon name="close" size={12} />
                </button>
              </span>
            ) : null}
            <Button icon="refresh" onClick={list.reload}>
              Atualizar
            </Button>
          </>
        }
        footer={
          list.data && list.data.total > 0 ? (
            <>
              <span />
              <OffsetPager total={list.data.total} limit={LIMIT} offset={offset} onChange={(o) => update({ offset: o ? String(o) : '' })} />
            </>
          ) : null
        }
      />
    </>
  );
}
