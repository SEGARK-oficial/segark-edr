import { useNavigate } from 'react-router';
import {
  BULK_DELETE_MAX,
  DELETED_TEXT,
  deletionApi,
  MAX_DELETE_REASON,
  MIN_DELETE_REASON,
  type BulkDeleteResult,
  type DeleteResult,
  type DeletionKind,
} from '../api/deletion';
import { useAuth } from '../auth/AuthContext';
import { useAsync } from '../hooks/useAsync';
import { plural } from '../lib/format';
import { TRASH_PATH } from '../lib/routes';
import { ConfirmButton } from './ConfirmButton';
import { Icon } from './icons';
import { useNotify } from './Notices';

const DEFAULT_DAYS = 90;

/** Where the operator lands after a delete from a detail page: the list the item was in. */
const LIST_PATH: Record<DeletionKind, string> = { alert: '/alerts', case: '/cases', device: '/devices' };

const QUESTION: Record<DeletionKind, string> = {
  alert: 'Excluir esta detecção?',
  case: 'Excluir este caso?',
  device: 'Excluir este dispositivo?',
};

const NOUN: Record<DeletionKind, [string, string]> = {
  alert: ['detecção', 'detecções'],
  case: ['caso', 'casos'],
  device: ['dispositivo', 'dispositivos'],
};

const BULK_DONE: Record<DeletionKind, [string, string]> = {
  alert: ['detecção excluída', 'detecções excluídas'],
  case: ['caso excluído', 'casos excluídos'],
  device: ['dispositivo excluído', 'dispositivos excluídos'],
};

/** What happens, per kind, before the operator confirms (docs/features/exclusao.md). */
export function deletionEffects(kind: DeletionKind, days: number, deviceLive = false): string[] {
  const lines: string[] = [];
  if (kind === 'alert') {
    lines.push('A detecção some das filas, contagens, painéis e da API de integração (SIEM) para todos.');
    lines.push('Ela sai do caso em que estiver; se for a última detecção do caso, o caso é excluído junto.');
  } else if (kind === 'case') {
    lines.push('O caso some da lista e das contagens. As detecções dele voltam à fila, sem caso.');
    lines.push('Restaurar o caso traz de volta as detecções que não tiverem entrado em outro caso.');
  } else {
    if (deviceLive) {
      lines.push(
        'A plataforma deixa de aceitar o agente. Ele não é desativado no host: a proteção continua offline, sem enviar nada.',
      );
    }
    lines.push('O dispositivo some da lista, dos painéis e dos alvos de políticas e do Live Discover.');
    lines.push('As detecções dele continuam na fila, com o nome do host, até a remoção definitiva (que leva as detecções junto).');
    lines.push(
      `Para desinstalar o agente que ficou no host, gere o token contra adulteração em até ${days} dias (em Excluídos ou na página do dispositivo).`,
    );
    lines.push('Restaurar devolve o registro, não reconecta o agente: o host precisa de uma nova inscrição para voltar a reportar.');
  }
  lines.push(`Dá para restaurar em Excluídos por ${days} dias; depois disso a remoção é definitiva.`);
  return lines;
}

/** How many names the bulk dialog lists before "e mais N". */
const NAMES_SHOWN = 5;

interface Props {
  kind: DeletionKind;
  /** One item: its id and its title or hostname (shown in the dialog). */
  id?: string;
  name?: string;
  /** Several items (the queue's selection): deleted in one request, up to `BULK_DELETE_MAX`. */
  items?: { id: string; name: string }[];
  /** Device only: whether a device being deleted is `active` or `blocked` (the delete revokes it). */
  deviceLive?: boolean;
  /** Instead of going back to the list (detail page): what the caller does after the delete (close a panel, reload). */
  onDeleted?: () => void;
  small?: boolean;
}

/**
 * "Excluir" for administrators (the server refuses anyone else): asks the reason, says what happens, deletes at once
 * and says so with a way to the trash. One item from its page or panel, or a selection of a queue.
 */
export function DeleteItem({ kind, id, name = '', items, deviceLive = false, onDeleted, small }: Props) {
  const auth = useAuth();
  const notify = useNotify();
  const navigate = useNavigate();
  const settings = useAsync((signal) => deletionApi.settings(signal), [], { enabled: auth.can('admin') });
  if (!auth.can('admin')) return null;
  const days = settings.data?.retention_days ?? DEFAULT_DAYS;
  const bulk = items !== undefined;
  const targets = bulk ? items : id ? [{ id, name }] : [];
  if (targets.length === 0) return null;
  const n = targets.length;
  const tooMany = n > BULK_DELETE_MAX;
  const [one, many] = NOUN[kind];
  const toTrash = { action: { label: 'Abrir Excluídos', onClick: () => navigate(TRASH_PATH) } };

  const done = (message: string) => {
    notify('success', `${message} Dá para restaurar em Excluídos por ${days} dias.`, toTrash);
    if (onDeleted) onDeleted();
    else navigate(LIST_PATH[kind]);
  };

  return (
    <ConfirmButton
      label={
        <>
          <Icon name="trash" size={14} />
          {bulk ? `Excluir ${n}` : 'Excluir'}
        </>
      }
      title={bulk ? `Excluir ${plural(n, one, many)}?` : QUESTION[kind]}
      tone="danger"
      triggerClassName="btn-danger-outline"
      small={small}
      disabled={tooMany}
      disabledReason={tooMany ? `No máximo ${BULK_DELETE_MAX} de uma vez.` : undefined}
      confirmLabel={bulk ? `Excluir ${plural(n, one, many)}` : 'Excluir'}
      description={
        <>
          {bulk ? (
            <ul className="delete-names">
              {targets.slice(0, NAMES_SHOWN).map((t) => (
                <li key={t.id}>
                  <strong>{t.name || one}</strong>
                </li>
              ))}
              {n > NAMES_SHOWN ? <li className="muted">e mais {plural(n - NAMES_SHOWN, one, many)}</li> : null}
            </ul>
          ) : (
            <p>
              <strong>{name}</strong>
            </p>
          )}
          <ul>
            {deletionEffects(kind, days, kind === 'device' && deviceLive).map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </>
      }
      reason={{
        label: 'Motivo da exclusão (fica na auditoria)',
        minLength: MIN_DELETE_REASON,
        maxLength: MAX_DELETE_REASON,
      }}
      onConfirm={(reason) =>
        bulk
          ? deletionApi.bulkRemove(
              kind,
              targets.map((t) => t.id),
              reason,
            )
          : deletionApi.remove(kind, targets[0].id, reason)
      }
      onDone={(result) => {
        if (bulk) {
          const r = result as BulkDeleteResult;
          const parts = [`${plural(r.deleted, ...BULK_DONE[kind])}.`];
          if (r.not_found.length) parts.push(`${plural(r.not_found.length, `${one} já não existia`, `${many} já não existiam`)}.`);
          if (r.revoked) parts.push(`A plataforma deixou de aceitar ${plural(r.revoked, 'agente', 'agentes')}.`);
          if (r.cases_deleted) parts.push(`${plural(r.cases_deleted, 'caso ficou vazio e foi excluído', 'casos ficaram vazios e foram excluídos')} junto.`);
          done(parts.join(' '));
          return;
        }
        const r = result as DeleteResult;
        const revoked = r.revoked ? ' A plataforma deixou de aceitar o agente.' : '';
        const withCase = r.case_deleted ? ' Era a última detecção do caso: o caso foi excluído junto.' : '';
        done(`${DELETED_TEXT[kind]}${revoked}${withCase}`);
      }}
    />
  );
}
