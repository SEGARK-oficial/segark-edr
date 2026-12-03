import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { consoleApi, type BulkActionResult } from '../../api/console';
import type { ActionCreate } from '../../api/types';
import { UPDATE_NOW_HELP } from '../../api/updates';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { DeleteItem } from '../../components/DeleteItem';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Field, InlineError } from '../../components/ui';
import { actionReason, MAX_COMMENT } from '../../lib/actionReason';
import { lines, parseTags, plural } from '../../lib/format';
import { logsHref } from '../../lib/routes';

/** Isolation asks for a reason; scan and update only offer a comment (lib/actionReason.ts). */
const REASON = { label: 'Motivo (fica na auditoria)', minLength: 4, maxLength: 500 };
const COMMENT = { label: 'Comentário (opcional, fica na auditoria)', maxLength: MAX_COMMENT };

function TagsDialog({ ids, onClose, onDone }: { ids: string[]; onClose: () => void; onDone: () => void }) {
  const notify = useNotify();
  const [group, setGroup] = useState('');
  const [add, setAdd] = useState('');
  const [remove, setRemove] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [local, setLocal] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setLocal(null);
    setError(null);
    const parsed = parseTags(add);
    if ('error' in parsed) {
      setLocal(parsed.error);
      return;
    }
    const removeKeys = lines(remove.replace(/,/g, '\n'));
    if (removeKeys.some((k) => !/^[A-Za-z0-9_.-]{1,64}$/.test(k))) {
      setLocal('Chaves a remover: letras, dígitos, _ . - (até 64 caracteres).');
      return;
    }
    const body = {
      device_ids: ids,
      ...(group.trim() ? { group: group.trim() } : {}),
      ...(Object.keys(parsed.tags).length ? { add_tags: parsed.tags } : {}),
      ...(removeKeys.length ? { remove_tags: removeKeys } : {}),
    };
    if (!body.group && !body.add_tags && !body.remove_tags) {
      setLocal('Informe um grupo, tags para adicionar ou tags para remover.');
      return;
    }
    setBusy(true);
    try {
      const r = await consoleApi.bulkUpdate(body);
      notify('success', `${plural(r.updated, 'dispositivo atualizado', 'dispositivos atualizados')}.`);
      onDone();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`Grupo e tags de ${plural(ids.length, 'dispositivo', 'dispositivos')}`} onClose={onClose}>
      <form className="stack" onSubmit={submit} aria-label="Grupo e tags em lote">
        <Field label="Mover para o grupo" hint="Vazio mantém o grupo de cada dispositivo. Mudar o grupo recalcula a política efetiva.">
          <input value={group} onChange={(e) => setGroup(e.target.value)} maxLength={128} />
        </Field>
        <Field label="Adicionar tags (chave=valor, uma por linha)" hint="Uma chave que já existe tem o valor substituído.">
          <textarea className="mono" rows={3} value={add} onChange={(e) => setAdd(e.target.value)} />
        </Field>
        <Field label="Remover tags (chaves, uma por linha)">
          <textarea className="mono" rows={2} value={remove} onChange={(e) => setRemove(e.target.value)} />
        </Field>
        {local ? (
          <div className="inline-error" role="alert">
            {local}
          </div>
        ) : null}
        <InlineError error={error} />
        <div className="modal-actions">
          <button type="button" className="btn" onClick={onClose} disabled={busy}>
            Cancelar
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Aplicando…' : 'Aplicar'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function summary(r: BulkActionResult, verb: string): string {
  const skipped = r.skipped.length ? ` ${plural(r.skipped.length, 'ignorado (dispositivo não ativo)', 'ignorados (dispositivos não ativos)')}.` : '';
  return `${verb} enviada a ${plural(r.created.length, 'dispositivo', 'dispositivos')}.${skipped} Acompanhe em Resposta › Ações remotas.`;
}

/**
 * Bulk actions the platform and the agent really have: isolate / release (responder), antivirus
 * scan (responder), update now (responder), group and tags (admin). Each one is confirmed and audited.
 */
export function BulkDeviceBar({
  ids,
  onDone,
  names = {},
  live = false,
}: {
  ids: string[];
  onDone: () => void;
  /** Hostname of each selected id (the delete dialog lists them). */
  names?: Record<string, string>;
  /** Some selected device is active or blocked: the delete revokes it. */
  live?: boolean;
}) {
  const auth = useAuth();
  const notify = useNotify();
  const [tags, setTags] = useState(false);
  const responder = auth.can('responder');
  const admin = auth.can('admin');
  const run = (action: Omit<ActionCreate, 'reason'>, verb: string) => async (text: string) => {
    const r = await consoleApi.bulkAction(ids, { ...action, reason: actionReason(action.kind, text) });
    notify('success', summary(r, verb));
    onDone();
    return r;
  };

  return (
    <div className="bulk-bar" role="region" aria-label="Ações em lote">
      <strong>{plural(ids.length, 'selecionado', 'selecionados')}</strong>
      {responder ? (
        <>
          <ConfirmButton
            label="Isolar"
            tone="danger"
            title={`Isolar ${plural(ids.length, 'dispositivo', 'dispositivos')} da rede?`}
            description="O agente corta o tráfego de rede, exceto o canal com a plataforma e as exceções da política. O host só aparece como isolado depois que o agente confirmar."
            confirmLabel="Isolar"
            reason={REASON}
            onConfirm={run({ app_id: 'ISOLATION', kind: 'Isolation', payload: { enabled: true } }, 'Ordem de isolamento')}
          />
          <ConfirmButton
            label="Liberar isolamento"
            title={`Liberar o isolamento de ${plural(ids.length, 'dispositivo', 'dispositivos')}?`}
            description="Devolve a conectividade normal depois que o agente confirmar."
            confirmLabel="Liberar"
            reason={REASON}
            onConfirm={run({ app_id: 'ISOLATION', kind: 'Isolation', payload: { enabled: false } }, 'Liberação')}
          />
          <ConfirmButton
            label="Varredura antivírus"
            title={`Varredura antivírus em ${plural(ids.length, 'dispositivo', 'dispositivos')}?`}
            description="Inicia uma varredura sob demanda nos caminhos padrão do agente."
            confirmLabel="Iniciar varredura"
            reason={COMMENT}
            onConfirm={run({ app_id: 'AV', kind: 'ScanNow', payload: {} }, 'Varredura')}
          />
          <ConfirmButton
            label="Atualizar agora"
            title={`Atualizar agora ${plural(ids.length, 'dispositivo', 'dispositivos')}?`}
            description={UPDATE_NOW_HELP}
            confirmLabel="Atualizar agora"
            reason={COMMENT}
            onConfirm={run({ app_id: 'CORE', kind: 'UpdateNow', payload: {} }, 'Atualização')}
          />
        </>
      ) : (
        <span className="muted small">Isolar, varrer e atualizar exigem o papel respondedor.</span>
      )}
      {admin ? (
        <button type="button" className="btn" onClick={() => setTags(true)}>
          Grupo e tags
        </button>
      ) : null}
      <Link className="btn-link" to={logsHref('actions')}>
        Ver ações
      </Link>
      <span className="bulk-bar-end">
        <DeleteItem kind="device" items={ids.map((id) => ({ id, name: names[id] || id }))} deviceLive={live} onDeleted={onDone} />
      </span>
      {tags ? (
        <TagsDialog
          ids={ids}
          onClose={() => setTags(false)}
          onDone={() => {
            setTags(false);
            onDone();
          }}
        />
      ) : null}
    </div>
  );
}
