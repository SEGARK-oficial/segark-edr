/**
 * What the detection's card and the "Quarentena" page share: the state of a quarantined file and the three signed
 * actions on it. Restoring and deleting are AV actions of the responder role; a second administrator approves them
 * only when the company asks for one (Políticas › Configurações, `policy_settings.require_second_approval`);
 * "Coletar amostra" is the agent's `UploadSafestoreFile` (CORE, responder, explicit export with a justification).
 *
 * Every value comes from the agent: rendered as text only (React escapes it), never as HTML.
 */
import { Link } from 'react-router';
import { devicesApi } from '../../api/endpoints';
import type { FleetQuarantineItem, QuarantineState } from '../../api/liveResponse';
import type { Action } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { ActionStateBadge, Badge, Mono, type Tone } from '../../components/ui';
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

/**
 * Restore, delete and collect the sample, for responders, while the file is in the vault (a restore takes the
 * object out of it, a delete erases it). `onRequested` gets the created
 * action (restore and delete wait for a second operator).
 */
export function QuarantineActions({
  item,
  onRequested,
}: {
  item: Pick<FleetQuarantineItem, 'device_id' | 'quarantine_id' | 'path' | 'state' | 'pending_action'>;
  onRequested: (action: Action) => void;
}) {
  const auth = useAuth();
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
      <ConfirmButton
        small
        label="Restaurar"
        title="Restaurar arquivo da quarentena"
        description={
          <>
            Devolve <Mono>{item.path}</Mono> ao local original, com o dono e as permissões que tinha.{' '}
            {SECOND_APPROVAL_NOTE}
          </>
        }
        confirmLabel="Solicitar restauração"
        reason={reason}
        onConfirm={av('QuarantineRestore')}
        onDone={(a) => onRequested(a as Action)}
      />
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
