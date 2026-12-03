import { caseHref } from '../../api/cases';
import { Link, useParams } from 'react-router';
import { actionsApi, devicesApi } from '../../api/endpoints';
import type { Action } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { roleHint } from '../../components/RoleGate';
import { ActionStateBadge, Badge, Breadcrumbs, Card, JsonBlock, KeyValue, Loadable, Mono, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { MIN_POLL_MS, usePolling } from '../../hooks/usePolling';
import { shortId, stringify } from '../../lib/format';
import { ACTION_STATE_LABEL, TERMINAL_ACTION_STATES, actionLabel, label } from '../../lib/labels';
import { FOUR_EYES_NOTE } from '../devices/ActionLauncher';
import { ActionResultView } from './ActionResultView';
import { MAX_COMMENT, routineReason } from '../../lib/actionReason';
import { AUDIT_PATH, LOGS_LABEL, RESPONSE_PATH, deviceHref, logsHref } from '../../lib/routes';

function actor(value: string | null | undefined, me: string | undefined): string {
  if (!value) return '—';
  if (me && (value === me || value === `user:${me}`)) return 'você';
  return value.length > 24 ? shortId(value.replace(/^user:/, '')) : value;
}

export function ActionDetailPage() {
  const { id = '' } = useParams();
  const { can } = useAuth();
  const action = useAsync((signal) => actionsApi.get(id, signal), [id]);
  usePageTitle('Ação');
  // Until the action reaches a final state the page follows it: the result appears without "Atualizar".
  usePolling(action.reload, MIN_POLL_MS, !!action.data && !TERMINAL_ACTION_STATES.includes(action.data.state));

  return (
    <>
      <Breadcrumbs
        items={[
          { label: LOGS_LABEL, to: can('admin') ? AUDIT_PATH : RESPONSE_PATH },
          { label: 'Ações remotas', to: logsHref('actions') },
          { label: action.data ? actionLabel(action.data.app_id, action.data.kind, action.data.payload) : 'Ação' },
        ]}
      />
      <Loadable state={action} loadingText="Carregando a ação…" skeleton="page">
        {(a) => <ActionDetail action={a} reload={action.reload} />}
      </Loadable>
    </>
  );
}

function ActionDetail({ action: a, reload }: { action: Action; reload: () => void }) {
  const auth = useAuth();
  const notify = useNotify();
  const me = auth.user?.id;
  const isRequester = !!me && a.requested_by === me;
  const terminal = TERMINAL_ACTION_STATES.includes(a.state);
  const hasResult = ['succeeded', 'failed', 'rejected'].includes(a.state) || Object.keys(a.result ?? {}).length > 0;

  return (
    <>
      <PageHeader
        title={actionLabel(a.app_id, a.kind, a.payload)}
        subtitle={
          <span className="badge-row">
            <ActionStateBadge state={a.state} />
            {a.case_id && auth.can('analyst') ? <Link to={caseHref(a.case_id)}>Caso vinculado</Link> : null}
            <span>
              no dispositivo <Link to={deviceHref(a.device_id)}>{shortId(a.device_id)}</Link>
            </span>
            {a.signed ? <Badge tone="success">envelope assinado</Badge> : <Badge tone="neutral">ainda não assinado</Badge>}
          </span>
        }
        actions={
          <button type="button" className="btn" onClick={reload}>
            Atualizar
          </button>
        }
      />

      {a.state === 'requested' ? (
        <Card title="Aprovação (quatro olhos)">
          <p>{FOUR_EYES_NOTE}</p>
          <div className="button-row">
            {auth.can('admin') ? (
              <ConfirmButton
                label="Aprovar"
                tone="primary"
                title="Aprovar esta ação?"
                description={
                  <>
                    <p>
                      A ação <strong>{actionLabel(a.app_id, a.kind, a.payload)}</strong> será assinada e entregue ao agente.
                    </p>
                    <p className="muted">Motivo informado: {a.reason}</p>
                  </>
                }
                confirmLabel="Aprovar"
                disabled={isRequester}
                disabledReason="Você criou este pedido: outro administrador precisa aprová-lo."
                onConfirm={() => actionsApi.approve(a.id)}
                onDone={() => {
                  notify('success', 'Ação aprovada e enviada à fila.');
                  reload();
                }}
              />
            ) : (
              <span className="muted">{roleHint('admin')}</span>
            )}
            {isRequester ? <span className="muted">Você criou este pedido; a aprovação precisa ser de outro administrador.</span> : null}
          </div>
        </Card>
      ) : null}

      <div className="grid grid-2">
        <Card title="Detalhes">
          <KeyValue
            items={[
              ['ID', <Mono key="id">{a.id}</Mono>],
              ['Tipo', <Mono key="k">{`${a.app_id}/${a.kind}`}</Mono>],
              ['Estado', label(ACTION_STATE_LABEL, a.state)],
              ['Motivo', a.reason],
              ['Solicitante', a.requested_by_name && a.requested_by !== me ? a.requested_by_name : actor(a.requested_by, me)],
              [
                'Aprovada por',
                a.approved_by ? (a.approved_by_name && a.approved_by !== me ? a.approved_by_name : actor(a.approved_by, me)) : null,
              ],
              ['Criada em', <Time key="c" value={a.created_at} />],
              ['Expira em', <Time key="e" value={a.expires_at} />],
              ['Entregue em', <Time key="d" value={a.delivered_at} />],
              ['Aceita em', <Time key="ac" value={a.accepted_at} />],
              ['Concluída em', <Time key="co" value={a.completed_at} />],
              ['Entregas', String(a.delivery_count ?? 0)],
            ]}
          />
          <h3 className="h3">Parâmetros (payload)</h3>
          <JsonBlock value={a.payload} label="Parâmetros da ação" />
          {a.state === 'cancelled' && a.result?.agent_status === 'skipped' ? (
            <p className="state state-info" role="note">
              Cancelada no host pelo agente antes de concluir (por uma ação Cancelar assinada ou pelo encerramento do
              agente): não foi rejeitada.
            </p>
          ) : null}
          {Object.keys(a.result ?? {}).length > 0 ? (
            <>
              <h3 className="h3">Resumo informado pelo agente</h3>
              <JsonBlock value={a.result} label="Resumo do resultado" />
            </>
          ) : null}
          <div className="button-row">
            {a.state === 'requested' || a.state === 'queued' ? (
              <ConfirmButton
                label="Cancelar ação"
                tone="danger"
                title="Cancelar esta ação?"
                description="A ação ainda não chegou ao agente e não será entregue."
                confirmLabel="Cancelar ação"
                disabled={!auth.can('responder')}
                disabledReason={roleHint('responder')}
                onConfirm={() => actionsApi.cancel(a.id)}
                onDone={() => {
                  notify('success', 'Ação cancelada.');
                  reload();
                }}
              />
            ) : null}
            {a.state === 'delivered' || a.state === 'accepted' ? (
              <ConfirmButton
                label="Pedir cancelamento ao agente"
                tone="danger"
                title="Pedir ao agente que cancele esta ação?"
                description="A ação já foi entregue: é enviada uma nova ação CORE/Cancel. O agente decide se ainda é possível interromper."
                confirmLabel="Enviar cancelamento"
                reason={{ label: 'Comentário (opcional, fica na auditoria)', maxLength: MAX_COMMENT }}
                disabled={!auth.can('responder')}
                disabledReason={roleHint('responder')}
                onConfirm={(comment) =>
                  devicesApi.createAction(a.device_id, {
                    app_id: 'CORE',
                    kind: 'Cancel',
                    payload: { actionId: a.id },
                    reason: routineReason('Cancel', comment),
                  })
                }
                onDone={() => {
                  notify('success', 'Pedido de cancelamento criado.');
                  reload();
                }}
              />
            ) : null}
          </div>
        </Card>
        <Card title="Eventos">
          {(a.events ?? []).length === 0 ? (
            <p className="muted">Sem eventos registrados.</p>
          ) : (
            <ol className="history">
              {(a.events ?? []).map((e, i) => (
                <li key={i}>
                  <Time value={e.at} /> · {e.from ? label(ACTION_STATE_LABEL, e.from) : 'criada'} →{' '}
                  <strong>{label(ACTION_STATE_LABEL, e.to)}</strong> · <span className="muted">{actor(e.actor, me)}</span>
                  {e.detail && Object.keys(e.detail).length ? <span className="mono muted"> {stringify(e.detail)}</span> : null}
                </li>
              ))}
            </ol>
          )}
        </Card>
      </div>
      {hasResult ? (
        <ActionResultView actionId={a.id} version={`${a.state}-${a.completed_at ?? ''}`} />
      ) : !terminal ? (
        <Card title="Resultado">
          <p className="muted">O resultado aparece aqui quando o agente concluir a ação.</p>
        </Card>
      ) : null}
    </>
  );
}
