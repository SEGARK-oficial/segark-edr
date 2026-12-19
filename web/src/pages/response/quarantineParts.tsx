/**
 * What the detection's card and the "Quarentena" page share: the state of a quarantined file and the three signed
 * actions on it. Restoring and deleting are AV actions of the responder role; a second administrator approves them
 * only when the company asks for one (Políticas › Configurações, `policy_settings.require_second_approval`);
 * "Coletar amostra" is the agent's `UploadSafestoreFile` (CORE, responder, explicit export with a justification).
 *
 * The restore dialog offers "Restaurar e permitir este arquivo" (a false positive): the file's SHA-256 goes to the
 * Reputação allow list and to the signed exclusions of the chosen scope; the agent brings the file back from its
 * vault by itself when that policy arrives, so no restore action is sent (docs/features/quarentena.md).
 *
 * Every value comes from the agent: rendered as text only (React escapes it), never as HTML.
 */
import { useId, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { devicesApi } from '../../api/endpoints';
import {
  liveResponseApi,
  type FleetQuarantineItem,
  type QuarantineAllow,
  type QuarantineAllowScope,
  type QuarantineState,
} from '../../api/liveResponse';
import type { HashEntryChange } from '../../api/reputation';
import type { Action } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { ActionStateBadge, Badge, Field, InlineError, Mono, type Tone } from '../../components/ui';
import { MAX_REASON, MIN_REASON } from '../../lib/actionReason';
import { actionHref } from '../../lib/routes';

export const QUARANTINE_STATE_LABEL: Record<QuarantineState, string> = {
  in_vault: 'No cofre',
  restored: 'Restaurado',
  deleted: 'Excluído do cofre',
};

const STATE_TONE: Record<QuarantineState, Tone> = { in_vault: 'warning', restored: 'info', deleted: 'neutral' };

/** Restore and delete wait for another administrator only in companies that require a second approval. */
export const SECOND_APPROVAL_NOTE =
  'Se a empresa exige um segundo administrador, a ação aguarda a aprovação dele antes de seguir para o agente.';

const KIND_LABEL: Record<string, string> = { QuarantineRestore: 'Restauração', QuarantineDelete: 'Exclusão' };

export function QuarantineStateBadge({ state }: { state: QuarantineState }) {
  return <Badge tone={STATE_TONE[state]}>{QUARANTINE_STATE_LABEL[state]}</Badge>;
}

/** Who brought the file back: an operator's action or the agent's own rescan (it no longer flags the file). */
export function restoredByText(by: string): string {
  if (by === 'action') return 'por uma ação de restauração';
  if (by === 'rescan_allowlist') return 'pela revarredura do agente, depois que o arquivo foi permitido';
  if (by.startsWith('rescan')) return 'pela revarredura do agente, que deixou de considerá-lo ameaça';
  return by ? `pelo agente (${by})` : '';
}

/**
 * The agent keeps these in the vault object but does not send them (segark-edr-agent `QuarantineVault`): said so,
 * instead of leaving the analyst to look for them.
 */
export const VAULT_ONLY_METADATA =
  'O agente guarda no cofre, junto do conteúdo cifrado, dono (uid/gid), permissões, data de modificação e de ' +
  'acesso, tamanho e rótulo SELinux do arquivo, mas ainda não os envia à plataforma. Para vê-los, colete a ' +
  'amostra ou use o sensor-quarantine show no host.';

export const SAMPLE_WARNING =
  'A amostra é o arquivo malicioso em si. Ela chega à plataforma e fica entre os arquivos coletados do ' +
  'dispositivo; abra-a só em ambiente de análise isolado. O agente só exporta se o cofre de exportação ' +
  '(safestore) estiver configurado no agentd.json; sem ele, a ação volta recusada como indisponível.';

/** The Reputação page filtered on one hash of the allow list: where a "Restaurar e permitir" is seen and undone. */
export const allowHref = (sha256: string) => `/reputation?${new URLSearchParams({ list: 'allow', q: sha256 }).toString()}`;

const SCOPE_TEXT: Record<QuarantineAllowScope, string> = {
  device: 'neste dispositivo',
  group: 'no grupo do dispositivo',
  tenant: 'em toda a organização',
};

/** Validity choices of a "Restaurar e permitir" (days; 0 = no expiry). */
const ALLOW_VALIDITY = [
  { days: 0, label: 'Sem prazo (até alguém remover)' },
  { days: 7, label: '7 dias' },
  { days: 30, label: '30 dias' },
  { days: 90, label: '90 dias' },
  { days: 365, label: '1 ano' },
];

const ALLOW_REASON_MAX = 256;

/** What a "Restaurar e permitir" of this file is doing now: waiting for a second administrator, or for the agent. */
export function AllowStatus({ allow, sha256 }: { allow: QuarantineAllow; sha256: string }) {
  const where = SCOPE_TEXT[allow.scope] + (allow.scope === 'group' && allow.scope_target ? ` (${allow.scope_target})` : '');
  return (
    <span role="status">
      {allow.state === 'pending_approval'
        ? `Permissão ${where} aguardando a aprovação de outro administrador.`
        : `Permitido ${where}: o agente devolve o arquivo ao receber a política.`}{' '}
      <Link to={allowHref(sha256)}>Ver na Reputação</Link>
    </span>
  );
}

type RestoreItem = Pick<FleetQuarantineItem, 'device_id' | 'quarantine_id' | 'path' | 'sha256'> & { hostname?: string };

/**
 * "Restaurar" with the option "Restaurar e permitir este arquivo". Restoring alone queues `QuarantineRestore`
 * (`onRequested`); allowing creates the allow entry instead (`onAllowed`): the agent's vault rescan releases the
 * file once the policy that allows it is applied, so it never comes back before it.
 */
export function RestoreButton({
  item,
  onRequested,
  onAllowed,
}: {
  item: RestoreItem;
  onRequested: (action: Action) => void;
  onAllowed: (entry: HashEntryChange) => void;
}) {
  const notify = useNotify();
  const auth = useAuth();
  const hintId = useId();
  const [open, setOpen] = useState(false);
  const [allow, setAllow] = useState(false);
  const [scope, setScope] = useState<QuarantineAllowScope>('device');
  const [days, setDays] = useState(0);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const hasHash = /^[0-9a-f]{64}$/.test(item.sha256 ?? '');
  const max = allow ? ALLOW_REASON_MAX : MAX_REASON;
  const ready = reason.trim().length >= MIN_REASON && reason.trim().length <= max;

  const close = () => {
    if (busy) return;
    setOpen(false);
    setAllow(false);
    setScope('device');
    setDays(0);
    setReason('');
    setError(null);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      const text = reason.trim();
      if (allow) {
        const expires = days ? new Date(Date.now() + days * 86_400_000).toISOString() : null;
        const entry = await liveResponseApi.allowQuarantined(item.device_id, item.quarantine_id, {
          scope,
          expires_at: expires,
          reason: text,
        });
        notify(
          'success',
          entry.approval_required
            ? 'Permissão criada: aguarda a aprovação de outro administrador na página Reputação.'
            : 'Permissão publicada: o agente devolve o arquivo ao receber a política.',
        );
        setBusy(false);
        close();
        onAllowed(entry);
      } else {
        const action = await devicesApi.createAction(item.device_id, {
          app_id: 'AV',
          kind: 'QuarantineRestore',
          payload: { quarantineId: item.quarantine_id },
          reason: text,
        });
        setBusy(false);
        close();
        onRequested(action);
      }
    } catch (err) {
      setBusy(false);
      setError(err);
    }
  };

  return (
    <>
      <button type="button" className="btn btn-small" onClick={() => setOpen(true)}>
        Restaurar
      </button>
      {open ? (
        <Modal title="Restaurar arquivo da quarentena" onClose={close}>
          <form onSubmit={(e) => void submit(e)} className="stack">
            <div className="modal-text">
              Devolve <Mono>{item.path}</Mono> ao local original, com o dono e as permissões que tinha.{' '}
              {SECOND_APPROVAL_NOTE}
            </div>
            <label className="check-inline">
              <input
                type="checkbox"
                checked={allow}
                disabled={!hasHash}
                onChange={(e) => setAllow(e.target.checked)}
                aria-describedby={hintId}
              />{' '}
              Restaurar e permitir este arquivo
            </label>
            <p id={hintId} className="field-hint">
              {hasHash
                ? 'Para um falso positivo: sem a permissão, o arquivo restaurado volta para a quarentena no próximo acesso.'
                : 'O agente não informou o SHA-256 deste arquivo: só é possível restaurá-lo.'}
            </p>
            {allow ? (
              <>
                <Field label="SHA-256 que será permitido">
                  <Mono>{item.sha256}</Mono>
                </Field>
                <Field label="Onde vale">
                  <select value={scope} onChange={(e) => setScope(e.target.value as QuarantineAllowScope)}>
                    <option value="device">{`Só este dispositivo${item.hostname ? ` (${item.hostname})` : ''}`}</option>
                    <option value="group">O grupo do dispositivo (grupo estático)</option>
                    {/* The whole organization is an administrator's decision (the API refuses a responder). */}
                    {auth.can('admin') && <option value="tenant">Toda a organização</option>}
                  </select>
                </Field>
                <Field label="Validade">
                  <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
                    {ALLOW_VALIDITY.map((v) => (
                      <option key={v.days} value={v.days}>
                        {v.label}
                      </option>
                    ))}
                  </select>
                </Field>
                <p className="state state-info small">
                  O arquivo volta e deixa de ser detectado {SCOPE_TEXT[scope]}: o SHA-256 entra na lista de permissão
                  da Reputação e na política de exclusões assinada dos dispositivos do escopo, que vale acima das
                  assinaturas, da reputação na nuvem e da lista de bloqueio. O agente devolve o arquivo do cofre sozinho
                  quando aplica a política. Para desfazer, remova a entrada em Reputação › lista de permissão. Só
                  agentes Linux: o agente Windows ainda não aplica a permissão por hash nas varreduras.
                </p>
              </>
            ) : null}
            <Field
              label={allow ? 'Motivo (fica na auditoria e vira o comentário da permissão)' : 'Motivo (fica na auditoria)'}
              hint={`Mínimo de ${MIN_REASON} caracteres.`}
            >
              <textarea
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                minLength={MIN_REASON}
                maxLength={max}
                rows={3}
                required
              />
            </Field>
            <InlineError error={error} />
            <div className="modal-actions">
              <button type="button" className="btn" onClick={close} disabled={busy}>
                Voltar
              </button>
              <button type="submit" className="btn btn-primary" disabled={busy || !ready}>
                {busy ? 'Aguarde…' : allow ? 'Restaurar e permitir' : 'Solicitar restauração'}
              </button>
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

/**
 * Restore, delete and collect the sample, for responders, while the file is in the vault (a restore takes the
 * object out of it, a delete erases it). `onRequested` gets the created
 * action (restore and delete wait for a second operator); `onAllowed` the "Restaurar e permitir" entry.
 */
export function QuarantineActions({
  item,
  onRequested,
  onAllowed,
}: {
  item: Pick<FleetQuarantineItem, 'device_id' | 'quarantine_id' | 'path' | 'sha256' | 'state' | 'pending_action'> & {
    hostname?: string;
    allow?: QuarantineAllow | null;
  };
  onRequested: (action: Action) => void;
  onAllowed: (entry: HashEntryChange) => void;
}) {
  const auth = useAuth();
  if (item.state === 'in_vault' && item.allow) return <AllowStatus allow={item.allow} sha256={item.sha256} />;
  if (!auth.can('responder')) return null;
  if (item.pending_action) {
    return (
      <span>
        {KIND_LABEL[item.pending_action.kind] ?? item.pending_action.kind}{' '}
        <ActionStateBadge state={item.pending_action.state} />{' '}
        <Link to={actionHref(item.pending_action.id)}>Ver ação</Link>
      </span>
    );
  }
  if (item.state !== 'in_vault') return null;
  const reason = { label: 'Motivo (fica na auditoria)', minLength: MIN_REASON, maxLength: MAX_REASON };
  const av = (kind: 'QuarantineRestore' | 'QuarantineDelete') => (text: string) =>
    devicesApi.createAction(item.device_id, {
      app_id: 'AV',
      kind,
      payload: { quarantineId: item.quarantine_id },
      reason: text,
    });
  return (
    <span className="button-row">
      <RestoreButton item={item} onRequested={onRequested} onAllowed={onAllowed} />
      <ConfirmButton
        small
        tone="danger"
        quietTrigger
        label="Excluir"
        title="Excluir arquivo da quarentena"
        description={
          <>
            Apaga definitivamente <Mono>{item.path}</Mono> do cofre: não há mais como restaurá-lo nem coletar a amostra.{' '}
            {SECOND_APPROVAL_NOTE}
          </>
        }
        confirmLabel="Solicitar exclusão"
        reason={reason}
        onConfirm={av('QuarantineDelete')}
        onDone={(a) => onRequested(a as Action)}
      />
      <ConfirmButton
        small
        quietTrigger
        label="Coletar amostra"
        title="Coletar a amostra da quarentena"
        description={<>{SAMPLE_WARNING}</>}
        confirmLabel="Coletar amostra"
        reason={{ ...reason, label: 'Justificativa da exportação (vai ao agente e à auditoria)' }}
        onConfirm={(text) =>
          devicesApi.createAction(item.device_id, {
            app_id: 'CORE',
            kind: 'UploadSafestoreFile',
            payload: { guid: item.quarantine_id, authorizeExport: true, justification: text },
            reason: text,
          })
        }
        onDone={(a) => onRequested(a as Action)}
      />
    </span>
  );
}
