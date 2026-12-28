import { useState, type FormEvent } from 'react';
import { govApi, type AutoLock, type LockReceipt, type LockScope, type LockView } from '../../api/aiGovernance';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { DeviceRef } from '../../components/DeviceRef';
import { roleHint } from '../../components/RoleGate';
import { Badge, Card, Field, InlineError, Loadable, Mono, OffsetPager, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { MIN_POLL_MS, usePolling } from '../../hooks/usePolling';
import { plural } from '../../lib/format';
import { LiveAnnouncer, useChangeAnnouncement } from './LiveAnnouncer';
import { AUTO_LOCK_CAUSE, LOCK_STATE_LABEL, LOCK_STATE_TONE, SCOPE_LABEL, reasonText } from './governanceLabels';
import { LakeDown } from './LakeDown';
import { ToolName } from './toolParts';
import './ai.css';

export function LocksTab() {
  const auth = useAuth();
  const [offset, setOffset] = useState(0);
  const locks = useAsync((signal) => govApi.locks({ limit: 25, offset }, signal), [offset]);
  usePolling(locks.reload, MIN_POLL_MS, (locks.data?.items ?? []).some((l) => l.state === 'locking' || l.state === 'unlocking'));
  // Travar e liberar terminam pela atualização automática (o recibo do agente): a mudança é anunciada.
  const items = locks.data?.items ?? [];
  const announced = useChangeAnnouncement(
    locks.data ? items.map((l) => `${l.id}:${l.state}:${l.lock_action?.receipt ? 1 : 0}`).join('|') : null,
    items
      .slice(0, 5)
      .map((l) => `Trava (${SCOPE_LABEL[l.scope]}) em ${l.hostname ?? 'host'}: ${LOCK_STATE_LABEL[l.state]}${l.lock_action?.receipt ? ', recibo do agente recebido' : ''}.`)
      .join(' '),
  );
  return (
    <>
      <LiveAnnouncer text={announced} label="Mudanças das travas" />
      <p className="state state-info" role="note">
        A trava nega toda chamada nova de ferramenta no escopo, em qualquer canal mediado e em qualquer modo, e invalida as aprovações
        pendentes. A trava de um operador não expira; a automática acaba sozinha. Liberar antes exige dois operadores. Chamadas fora do gateway (sem mediação) não são alcançadas.
      </p>
      <AutoLocks onRequested={locks.reload} />
      <Card title="Travas" flush>
        <Loadable state={locks} skeleton="table">
          {(d) =>
            d.items.length === 0 ? (
              <p className="ai-card-pad muted">Nenhuma trava.</p>
            ) : (
              <>
                <div className="table-wrap">
                  <CardTable className="table table-dense">
                    <caption className="sr-only">Travas do gateway de ferramentas, da mais recente</caption>
                    <thead>
                      <tr>
                        <th scope="col">Situação</th>
                        <th scope="col">Escopo</th>
                        <th scope="col">Motivo</th>
                        <th scope="col">Recibo do agente</th>
                        <th scope="col">Ações</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.items.map((l) => (
                        <LockRow key={l.id} l={l} onChange={locks.reload} />
                      ))}
                    </tbody>
                  </CardTable>
                </div>
                {d.total > d.limit ? <OffsetPager total={d.total} limit={d.limit} offset={offset} onChange={setOffset} /> : null}
              </>
            )
          }
        </Loadable>
      </Card>
      {auth.can('responder') ? <LockForm onDone={locks.reload} /> : <p className="muted small">{roleHint('responder', 'para travar')}</p>}
    </>
  );
}

/** As travas que o agente aplicou sozinho e ainda valem. Sem nenhuma, a seção não aparece. */
function AutoLocks({ onRequested }: { onRequested: () => void }) {
  const auth = useAuth();
  const locks = useAsync((signal) => govApi.autoLocks(signal), []);
  usePolling(locks.reload, MIN_POLL_MS, (locks.data?.items.length ?? 0) > 0);
  if (locks.data?.available && locks.data.items.length === 0) return null;
  return (
    <Card title="Travas automáticas em vigor" subtitle="O agente travou sozinho, pela reação a risco da política. Cada uma acaba no prazo." flush>
      <Loadable state={locks} skeleton="table">
        {(d) =>
          !d.available ? (
            <div className="ai-card-pad">
              <LakeDown what="a lista de travas automáticas" />
            </div>
          ) : (
            <div className="table-wrap">
              <CardTable className="table table-dense">
                <caption className="sr-only">Travas automáticas em vigor, da mais recente</caption>
                <thead>
                  <tr>
                    <th scope="col">Acaba</th>
                    <th scope="col">Por quê</th>
                    <th scope="col">Host</th>
                    <th scope="col">Ações</th>
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((l) => (
                    <AutoLockRow
                      key={l.lock_id}
                      l={l}
                      responder={auth.can('responder')}
                      onDone={() => {
                        locks.reload();
                        onRequested();
                      }}
                    />
                  ))}
                </tbody>
              </CardTable>
            </div>
          )
        }
      </Loadable>
    </Card>
  );
}

function AutoLockRow({ l, responder, onDone }: { l: AutoLock; responder: boolean; onDone: () => void }) {
  const why = `A chamada ${AUTO_LOCK_CAUSE[l.cause] ?? l.cause}`;
  return (
    <tr>
      <td className="cell-stack">
        <Time value={l.until} />
        <div className="cell-sub">
          travou <Time value={l.at} />
        </div>
      </td>
      <td className="cell-main cell-stack">
        {why}
        <div className="cell-sub">
          <ToolName s={{ tool: l.tool, server: l.server, server_version: null, client: l.client, channel: l.server === 'builtin' ? 'hook' : 'mcp_gateway' }} />
        </div>
      </td>
      <td className="cell-stack">
        <DeviceRef deviceId={l.device_id} hostname={l.hostname} />
      </td>
      <td className="cell-stack">
        {l.scope === null ? (
          <span className="muted small">Não dá para liberar antes: a chamada não trouxe a sessão.</span>
        ) : responder ? (
          <ConfirmButton
            small
            label="Pedir liberação…"
            title="Liberar a trava automática antes do prazo"
            confirmLabel="Pedir liberação"
            description={
              <>
                <p>{why}. Confira a sessão antes: se houve injeção, o agente volta a usar ferramentas.</p>
                <p>Outro operador precisa confirmar: só então a liberação vai ao host.</p>
                <ul className="ai-confirm-target">
                  <li>
                    Host: <strong>{l.hostname ?? l.device_id}</strong>
                  </li>
                  <li>
                    Escopo: <strong>{SCOPE_LABEL[l.scope]}</strong> <Mono>{l.target}</Mono>
                  </li>
                </ul>
              </>
            }
            reason={{ label: 'Motivo da liberação', minLength: 4, maxLength: 256 }}
            onConfirm={(reason) => govApi.requestAutoUnlock({ device_id: l.device_id, lock_id: l.lock_id, reason })}
            onDone={onDone}
          />
        ) : (
          <span className="muted small">{roleHint('responder', 'para liberar')}</span>
        )}
      </td>
    </tr>
  );
}

function LockForm({ onDone }: { onDone: () => void }) {
  const hosts = useAsync((signal) => govApi.hosts(signal), []);
  const [device, setDevice] = useState('');
  const [scope, setScope] = useState<LockScope>('ai_instance');
  const [target, setTarget] = useState('');
  const [order, setOrder] = useState('');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<LockView | null>(null);
  const capable = (hosts.data?.items ?? []).filter((h) => h.lock.supported);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await govApi.lock({ device_id: device, scope, target: scope === 'host' ? null : target.trim(), order_id: order.trim() || null, reason: reason.trim() });
      setDone(r);
      setTarget('');
      setReason('');
      setOrder('');
      onDone();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Travar o gateway de ferramentas">
      <form className="ai-lock-form" onSubmit={submit}>
        <Field label="Host" required hint={hosts.data && capable.length === 0 ? 'Nenhum host tem um agente que aplica a trava (só Linux, por enquanto).' : undefined}>
          <select value={device} onChange={(e) => setDevice(e.target.value)} required>
            <option value="">Escolha o host</option>
            {capable.map((h) => (
              <option key={h.device_id} value={h.device_id}>
                {h.hostname ?? h.device_id}
              </option>
            ))}
          </select>
        </Field>
        <Segmented
          legend="Escopo"
          value={scope}
          onChange={setScope}
          options={[
            { value: 'ai_instance', label: SCOPE_LABEL.ai_instance },
            { value: 'ai_session', label: SCOPE_LABEL.ai_session },
            { value: 'host', label: SCOPE_LABEL.host },
          ]}
        />
        {scope !== 'host' ? (
          <Field
            label={scope === 'ai_instance' ? 'Identificador da instância' : 'Identificador da sessão'}
            required
            hint={scope === 'ai_instance' ? 'Como na contenção da instância, ex.: 1a2b3c4d:4242:99001.' : 'A sessão do registro de chamadas.'}
          >
            <input value={target} onChange={(e) => setTarget(e.target.value)} required className="mono" autoComplete="off" />
          </Field>
        ) : null}
        <Field label="Ordem de resposta (opcional)">
          <input value={order} onChange={(e) => setOrder(e.target.value)} className="mono" autoComplete="off" maxLength={64} />
        </Field>
        <Field label="Motivo" required hint="Vai ao host junto com a trava (até 256 caracteres).">
          <textarea value={reason} onChange={(e) => setReason(e.target.value)} rows={2} minLength={4} maxLength={256} required />
        </Field>
        <InlineError error={error} />
        {done ? (
          <p className="state state-success" role="status">
            {done.created === false ? 'Já havia uma trava viva neste alvo: ' : 'Trava enviada: '}
            {LOCK_STATE_LABEL[done.state].toLowerCase()} ({SCOPE_LABEL[done.scope].toLowerCase()} em {done.hostname ?? 'host'}).
          </p>
        ) : null}
        <div className="button-row">
          <button type="submit" className="btn btn-danger" disabled={busy || !device || reason.trim().length < 4 || (scope !== 'host' && !target.trim())}>
            {busy ? 'Aguarde…' : 'Travar agora'}
          </button>
        </div>
      </form>
    </Card>
  );
}

function ReceiptText({ r }: { r: LockReceipt | null | undefined }) {
  if (!r) return <span className="muted">sem recibo ainda</span>;
  return (
    <>
      {r.applied === false ? <span>não aplicada no host</span> : <span>aplicada · {plural(r.active_locks ?? 0, 'trava ativa', 'travas ativas')}</span>}
      {r.probe?.decision ? (
        <div className="cell-sub">
          teste: {r.probe.decision === 'deny' ? 'negou' : r.probe.decision}
          {r.probe.reason ? ` (${reasonText(r.probe.reason)})` : ''}
          {r.probe.forwarded === false ? ', nada encaminhado' : ''}
        </div>
      ) : null}
      {r.invalidated_approvals || r.refused_pending ? (
        <div className="cell-sub">
          {plural(r.invalidated_approvals ?? 0, 'aprovação invalidada', 'aprovações invalidadas')}, {plural(r.refused_pending ?? 0, 'pendência recusada', 'pendências recusadas')}
        </div>
      ) : null}
      {r.in_flight_unknown?.length ? (
        <div className="cell-sub">
          {plural(r.in_flight_unknown_total ?? r.in_flight_unknown.length, 'chamada em voo sem desfecho', 'chamadas em voo sem desfecho')}:{' '}
          {r.in_flight_unknown.slice(0, 3).map((c) => (
            <Mono key={c}>{c}</Mono>
          ))}
        </div>
      ) : null}
    </>
  );
}

function LockRow({ l, onChange }: { l: LockView; onChange: () => void }) {
  const auth = useAuth();
  const responder = auth.can('responder');
  const unlockReceipt = l.unlock?.action?.receipt;
  const target = (
    <ul className="ai-confirm-target">
      <li>
        Host: <strong>{l.hostname ?? l.device_id}</strong>
      </li>
      <li>
        Escopo: <strong>{SCOPE_LABEL[l.scope]}</strong>
        {l.target ? (
          <>
            {' '}
            <Mono>{l.target}</Mono>
          </>
        ) : null}
      </li>
    </ul>
  );
  return (
    <tr>
      <td className="cell-stack">
        <Badge tone={LOCK_STATE_TONE[l.state]}>{LOCK_STATE_LABEL[l.state]}</Badge>
        <div className="cell-sub">
          <Time value={l.created_at} /> {l.automatic ? 'pelo próprio agente' : `por ${l.requested_by?.name ?? '—'}`}
        </div>
        {l.automatic && l.state !== 'expired' && l.state !== 'released' ? (
          <div className="cell-sub">
            acaba sozinha <Time value={l.automatic.until} />
          </div>
        ) : null}
        {l.lock_action?.error && l.state === 'lock_failed' ? <div className="cell-sub">{l.lock_action.error}</div> : null}
      </td>
      <td className="cell-main cell-stack">
        {SCOPE_LABEL[l.scope]}
        {l.target ? (
          <div className="cell-sub">
            <Mono>{l.target}</Mono>
          </div>
        ) : null}
        <div className="cell-sub">
          <DeviceRef deviceId={l.device_id} hostname={l.hostname} />
        </div>
      </td>
      <td className="cell-stack">
        {l.automatic ? `A chamada ${AUTO_LOCK_CAUSE[l.automatic.cause] ?? l.automatic.cause}` : l.reason}
        {l.order_id ? (
          <div className="cell-sub">
            ordem <Mono>{l.order_id}</Mono>
          </div>
        ) : null}
        {l.unlock ? (
          <div className="cell-sub">
            liberação pedida por {l.unlock.requested_by?.name ?? '—'}: {l.unlock.reason}
            {l.unlock.approved_by ? ` · confirmada por ${l.unlock.approved_by.name ?? 'outro operador'}` : ''}
          </div>
        ) : null}
      </td>
      <td className="cell-stack">
        {l.automatic ? <span className="muted">aplicada pelo agente</span> : <ReceiptText r={l.lock_action?.receipt} />}
        {unlockReceipt ? (
          <div className="cell-sub">
            liberação: <ReceiptText r={unlockReceipt} />
          </div>
        ) : null}
      </td>
      <td className="cell-stack">
        {!responder ? null : (
          <div className="button-row">
            {l.can_request_unlock ? (
              <ConfirmButton
                small
                label="Pedir liberação…"
                title="Pedir a liberação da trava"
                confirmLabel="Pedir liberação"
                description={
                  <>
                    <p>Outro operador precisa confirmar: só então a liberação vai ao host.</p>
                    {target}
                  </>
                }
                reason={{ label: 'Motivo da liberação', minLength: 4, maxLength: 256 }}
                onConfirm={(reason) => govApi.requestUnlock(l.id, reason)}
                onDone={onChange}
              />
            ) : null}
            {l.state === 'unlock_requested' ? (
              l.can_approve_unlock ? (
                <ConfirmButton
                  small
                  tone="primary"
                  label="Confirmar a liberação…"
                  title="Liberar a trava (segundo operador)"
                  confirmLabel="Liberar"
                  description={
                    <>
                      <p>
                        As chamadas no escopo voltam a seguir a política. Pedido de {l.unlock?.requested_by?.name ?? 'outro operador'}: “
                        {l.unlock?.reason}”.
                      </p>
                      {target}
                    </>
                  }
                  onConfirm={() => govApi.approveUnlock(l.id)}
                  onDone={onChange}
                />
              ) : (
                <>
                  <span className="muted small">Falta outro operador confirmar.</span>
                  <ConfirmButton
                    small
                    quietTrigger
                    label="Desistir do pedido"
                    title="Desistir do pedido de liberação"
                    confirmLabel="Desistir"
                    description="A trava continua aplicada."
                    onConfirm={() => govApi.cancelUnlock(l.id)}
                    onDone={onChange}
                  />
                </>
              )
            ) : null}
          </div>
        )}
      </td>
    </tr>
  );
}
