import { useState, type FormEvent } from 'react';
import { devicesApi } from '../../api/endpoints';
import type { Action } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Button, Field, InlineError, Mono } from '../../components/ui';
import { actionReason, MAX_REASON, MIN_REASON } from '../../lib/actionReason';
import {
  buildNetworkBlockPayload,
  checkNetworkBlockIps,
  NETWORK_BLOCK_DEFAULT_TTL,
  NETWORK_BLOCK_MAX_IPS,
  NETWORK_BLOCK_TTL_CHOICES,
  networkBlockUnavailable,
  type NetworkBlockGate,
  type NetworkBlockOp,
} from '../../lib/networkBlock';

/**
 * "Bloquear IP" / "Desbloquear IP" pela console (ação `NetworkBlock`, papel responder). O botão só existe quando o
 * agente do host diz que executa a operação e a política de bloqueio está em auditoria ou imposição (o servidor
 * aplica a mesma regra: 409 `network_block_unavailable`). O que muda no host só aparece depois que o agente
 * confirmar; em auditoria o IP entra na lista e só é contado.
 */

export const NETWORK_BLOCK_AUDIT_NOTE =
  'A política está em auditoria: o IP entra na lista e só é contado, nada é bloqueado.';
export const NETWORK_BLOCK_ENFORCE_NOTE =
  'A política está em imposição: o tráfego de e para o IP é bloqueado no host até a validade vencer ou o desbloqueio. ' +
  'Endereços protegidos (gerência, never_block, DNS/DHCP e o próprio host) são recusados pelo agente.';

/** Contrato do agente §2.2: o desbloqueio vale para todos os bloqueios temporários, não só os da console. */
export const NETWORK_UNBLOCK_NOTE =
  'Tira o IP de todos os bloqueios temporários do host: os da console, os pedidos por detecção e os IPs resolvidos de ' +
  'domínios bloqueados. As entradas da política assinada continuam valendo: elas saem só com uma nova versão da política.';

export function NetworkBlockButton({
  deviceId,
  hostname,
  op,
  status,
  ips,
  active = true,
  defaultReason = '',
  caseId,
  label,
  small,
  onCreated,
}: {
  deviceId: string;
  hostname?: string | null;
  op: NetworkBlockOp;
  /** O estado `networkBlock` do host: sem ele (ou sem a operação anunciada) o botão não aparece. */
  status: NetworkBlockGate | null | undefined;
  /** Os IPs já escolhidos (uma linha da lista); sem eles o operador digita a lista. */
  ips?: string[];
  active?: boolean;
  defaultReason?: string;
  caseId?: string;
  label?: string;
  small?: boolean;
  onCreated?: (action: Action) => void;
}) {
  const auth = useAuth();
  const notify = useNotify();
  const [open, setOpen] = useState(false);
  const [text, setText] = useState((ips ?? []).join('\n'));
  const [ttl, setTtl] = useState(NETWORK_BLOCK_DEFAULT_TTL);
  const [reason, setReason] = useState(defaultReason);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState<string | null>(null);

  if (!auth.can('responder') || networkBlockUnavailable(status, op) !== null) return null;
  const audit = status?.mode === 'audit';
  const fixed = !!ips?.length;
  const text0 = label ?? (op === 'block' ? 'Bloquear IP' : 'Desbloquear IP');

  const reset = () => {
    setText((ips ?? []).join('\n'));
    setTtl(NETWORK_BLOCK_DEFAULT_TTL);
    setReason(defaultReason);
    setError(null);
    setLocalError(null);
  };
  const close = () => {
    if (busy) return;
    setOpen(false);
    reset();
  };
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    const checked = checkNetworkBlockIps(text, op);
    if ('error' in checked) {
      setLocalError(checked.error);
      return;
    }
    if (reason.trim().length < MIN_REASON) {
      setLocalError(`Informe o motivo (mínimo de ${MIN_REASON} caracteres): ele fica na auditoria.`);
      return;
    }
    setBusy(true);
    setError(null);
    setLocalError(null);
    try {
      const action = await devicesApi.createAction(deviceId, {
        app_id: 'ISOLATION',
        kind: 'NetworkBlock',
        payload: buildNetworkBlockPayload(op, checked.ips, ttl),
        reason: actionReason('NetworkBlock', reason),
        case_id: caseId,
      });
      setOpen(false);
      reset();
      notify(
        'success',
        op === 'block'
          ? audit
            ? 'Pedido enviado. Em auditoria o IP só é contado; o resultado aparece quando o agente confirmar.'
            : 'Bloqueio pedido. Ele vale no host quando o agente confirmar.'
          : 'Desbloqueio pedido. Ele vale no host quando o agente confirmar.',
      );
      onCreated?.(action);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <Button
        variant={op === 'block' ? 'danger' : 'default'}
        size={small ? 'sm' : 'md'}
        disabled={!active}
        title={active ? undefined : 'Ações só podem ser enviadas a dispositivos ativos.'}
        onClick={() => setOpen(true)}
      >
        {text0}
      </Button>
      {open ? (
        <Modal title={op === 'block' ? `Bloquear IP em ${hostname || 'este host'}?` : `Desbloquear IP em ${hostname || 'este host'}?`} onClose={close}>
          <form className="stack" onSubmit={(event) => void submit(event)} aria-label={op === 'block' ? 'Bloquear IP' : 'Desbloquear IP'}>
            <p className="small">
              Modo efetivo: <strong>{audit ? 'Auditoria' : 'Imposição'}</strong>.
            </p>
            {op === 'unblock' ? (
              <div className="state state-info" role="note">
                {NETWORK_UNBLOCK_NOTE}
              </div>
            ) : audit ? (
              <div className="state state-warning" role="note">
                {NETWORK_BLOCK_AUDIT_NOTE}
              </div>
            ) : (
              <div className="state state-warning" role="note">
                {NETWORK_BLOCK_ENFORCE_NOTE}
              </div>
            )}
            {fixed ? (
              <div>
                <span className="field-label">{(ips?.length ?? 0) === 1 ? 'Endereço' : 'Endereços'}</span>
                <ul className="small">
                  {(ips ?? []).map((ip) => (
                    <li key={ip}>
                      <Mono>{ip}</Mono>
                    </li>
                  ))}
                </ul>
              </div>
            ) : (
              <Field
                label="Endereços IP"
                hint={`Um por linha (ou separados por vírgula), de 1 a ${NETWORK_BLOCK_MAX_IPS}. Só endereços, sem rede (CIDR).`}
              >
                <textarea className="mono" rows={3} value={text} onChange={(event) => setText(event.target.value)} placeholder="203.0.113.7" required />
              </Field>
            )}
            {op === 'block' ? (
              <Field label="Validade do bloqueio" hint="Depois disso o agente remove o IP da lista sozinho.">
                <select value={ttl} onChange={(event) => setTtl(event.target.value)}>
                  {NETWORK_BLOCK_TTL_CHOICES.map((c) => (
                    <option key={c.value} value={c.value}>
                      {c.label}
                    </option>
                  ))}
                </select>
              </Field>
            ) : null}
            <Field label="Motivo (fica na auditoria)" hint={`Mínimo de ${MIN_REASON} caracteres.`}>
              <textarea
                required
                minLength={MIN_REASON}
                maxLength={MAX_REASON}
                rows={3}
                value={reason}
                onChange={(event) => setReason(event.target.value)}
              />
            </Field>
            {localError ? (
              <div className="inline-error" role="alert">
                {localError}
              </div>
            ) : null}
            <InlineError error={error} />
            <div className="modal-actions">
              <Button onClick={close} disabled={busy}>
                Voltar
              </Button>
              <Button type="submit" variant={op === 'block' ? 'danger' : 'primary'} loading={busy}>
                {op === 'block' ? (audit ? 'Incluir em auditoria' : 'Bloquear') : 'Desbloquear'}
              </Button>
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
