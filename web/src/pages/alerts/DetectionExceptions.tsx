import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import {
  detectionExceptionsApi,
  validPathPattern,
  type DetectionException,
  type ExceptionScope,
  type ExceptionState,
} from '../../api/detectionExceptions';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Badge, Breadcrumbs, Button, Card, Field, InlineError, Loadable, Mono, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { formatNumber } from '../../lib/format';

/**
 * Detecções › Exceções: the known-benign detections an administrator scoped. Each one names a rule, narrows it to a
 * process and/or a file on a device, a group or the organisation, expires and says why. Matching detections still
 * arrive (search, timeline, audit), already closed as false positives: the sensor is never blinded.
 */

const VALIDITY = [
  { days: 7, label: '7 dias' },
  { days: 30, label: '30 dias' },
  { days: 90, label: '90 dias' },
  { days: 180, label: '180 dias' },
  { days: 365, label: '1 ano (máximo)' },
];

const SCOPE_LABEL: Record<ExceptionScope, string> = {
  device: 'Este dispositivo',
  group: 'Grupo',
  tenant: 'Toda a organização',
};

const STATE: Record<ExceptionState, { label: string; tone: 'success' | 'neutral' | 'warning' }> = {
  active: { label: 'ativa', tone: 'success' },
  expired: { label: 'vencida', tone: 'warning' },
  removed: { label: 'removida', tone: 'neutral' },
};

export interface ExceptionDraft {
  policy_id: string;
  title?: string;
  process_path?: string | null;
  file_path?: string | null;
  device_id?: string | null;
  hostname?: string | null;
  group_name?: string | null;
  source_alert_id?: string | null;
}

/**
 * Creating an exception from a detection: the rule is fixed, the process and the file come prefilled (each can be
 * turned into a prefix with `*` or left out), the scope defaults to the detection's device. Nothing is broader than
 * what the administrator explicitly chooses.
 */
export function CreateExceptionDialog({
  draft,
  onClose,
  onCreated,
}: {
  draft: ExceptionDraft;
  onClose: () => void;
  onCreated: (e: DetectionException) => void;
}) {
  const [name, setName] = useState(draft.title ? `${draft.title.slice(0, 80)} (conhecido)` : '');
  const [reason, setReason] = useState('');
  const [useProcess, setUseProcess] = useState(!!draft.process_path);
  const [processPath, setProcessPath] = useState(draft.process_path ?? '');
  const [useFile, setUseFile] = useState(!!draft.file_path && !draft.process_path);
  const [filePath, setFilePath] = useState(draft.file_path ?? '');
  const [scope, setScope] = useState<ExceptionScope>(draft.device_id ? 'device' : draft.group_name ? 'group' : 'tenant');
  const [group, setGroup] = useState(draft.group_name ?? '');
  const [days, setDays] = useState(30);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const badPath =
    (useProcess && !validPathPattern(processPath.trim())) || (useFile && !validPathPattern(filePath.trim()));
  const tooBroad = !useProcess && !useFile && scope === 'tenant';
  const ready = name.trim().length >= 3 && reason.trim().length >= 10 && !badPath && !tooBroad && (scope !== 'group' || !!group.trim());

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    setError(null);
    try {
      const expires = new Date(Date.now() + days * 86_400_000).toISOString();
      onCreated(
        await detectionExceptionsApi.create({
          name: name.trim(),
          reason: reason.trim(),
          policy_id: draft.policy_id,
          process_path: useProcess ? processPath.trim() : null,
          file_path: useFile ? filePath.trim() : null,
          device_id: scope === 'device' ? draft.device_id ?? null : null,
          group_name: scope === 'group' ? group.trim() : null,
          expires_at: expires,
          source_alert_id: draft.source_alert_id ?? null,
        }),
      );
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title="Criar exceção de detecção" onClose={() => (busy ? undefined : onClose())}>
      <form className="stack" onSubmit={(e) => void submit(e)}>
        <p className="muted small">
          As próximas detecções que casarem chegam já encerradas como falso positivo conhecido: continuam na busca, na
          linha do tempo e na auditoria, e o agente segue detectando. Alertas de adulteração do agente nunca entram.
        </p>
        <Field label="Regra">
          <Mono>{draft.policy_id}</Mono>
        </Field>
        <fieldset className="stack-tight">
          <legend>Restringir a</legend>
          <label className="check-inline">
            <input type="checkbox" checked={useProcess} onChange={(e) => setUseProcess(e.target.checked)} /> Processo
          </label>
          {useProcess ? (
            <Field label="Caminho do processo" hint="Exato, ou termine com * para um prefixo (ex.: /usr/bin/runc*)">
              <input className="mono" value={processPath} onChange={(e) => setProcessPath(e.target.value)} maxLength={1024} />
            </Field>
          ) : null}
          <label className="check-inline">
            <input type="checkbox" checked={useFile} onChange={(e) => setUseFile(e.target.checked)} /> Arquivo
          </label>
          {useFile ? (
            <Field label="Caminho do arquivo" hint="Exato, ou termine com * para um prefixo (ex.: /var/log/*)">
              <input className="mono" value={filePath} onChange={(e) => setFilePath(e.target.value)} maxLength={1024} />
            </Field>
          ) : null}
        </fieldset>
        <Field label="Onde vale">
          <select value={scope} onChange={(e) => setScope(e.target.value as ExceptionScope)}>
            {draft.device_id ? <option value="device">{`Este dispositivo (${draft.hostname || draft.device_id})`}</option> : null}
            <option value="group">Grupo</option>
            <option value="tenant">Toda a organização</option>
          </select>
        </Field>
        {scope === 'group' ? (
          <Field label="Grupo">
            <input value={group} onChange={(e) => setGroup(e.target.value)} maxLength={128} />
          </Field>
        ) : null}
        <Field label="Validade">
          <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
            {VALIDITY.map((v) => (
              <option key={v.days} value={v.days}>
                {v.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Nome">
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} required />
        </Field>
        <Field label="Motivo (registrado na auditoria)" hint="Por que esta detecção é benigna aqui (mín. 10 caracteres)">
          <textarea value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} rows={3} required />
        </Field>
        {badPath ? <p className="state state-warning small">Caminho inválido: use o caminho exato ou um prefixo terminado em *.</p> : null}
        {tooBroad ? (
          <p className="state state-warning small">Para toda a organização, restrinja a um processo ou arquivo: nunca a regra inteira.</p>
        ) : null}
        <InlineError error={error} />
        <div className="modal-actions">
          <Button onClick={onClose} disabled={busy}>
            Cancelar
          </Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!ready}>
            Criar exceção
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function where(e: DetectionException) {
  if (e.scope === 'device') return e.device_id ? <Link to={`/devices/${e.device_id}`}>{e.hostname || e.device_id}</Link> : '—';
  if (e.scope === 'group') return `Grupo ${e.group_name}`;
  return SCOPE_LABEL.tenant;
}

export function DetectionExceptionsPage() {
  usePageTitle('Exceções de detecção');
  const auth = useAuth();
  const notify = useNotify();
  const [showRemoved, setShowRemoved] = useState(false);
  const list = useAsync((signal) => detectionExceptionsApi.list(showRemoved, signal), [showRemoved]);
  return (
    <>
      <Breadcrumbs items={[{ label: 'Detecções', to: '/alerts' }, { label: 'Exceções' }]} />
      <PageHeader
        title="Exceções de detecção"
        subtitle="Detecções benignas conhecidas, por regra, processo ou arquivo e escopo: chegam já encerradas, nunca são descartadas."
        actions={
          <label className="check-inline">
            <input type="checkbox" checked={showRemoved} onChange={(e) => setShowRemoved(e.target.checked)} /> Mostrar removidas
          </label>
        }
      />
      <Card>
        {auth.can('admin') ? (
          <p className="muted small">Para criar uma exceção, abra a detecção benigna e use Mais › Criar exceção.</p>
        ) : null}
        <Loadable
          state={list}
          skeleton="table"
          isEmpty={(d) => d.items.length === 0}
          empty={showRemoved ? 'Nenhuma exceção ainda.' : 'Nenhuma exceção ativa.'}
        >
          {(d) => (
            <div className="table-wrap">
              <table className="table table-dense" aria-label="Exceções de detecção">
                <thead>
                  <tr>
                    <th scope="col">Exceção</th>
                    <th scope="col">Regra e condição</th>
                    <th scope="col">Onde</th>
                    <th scope="col">Validade</th>
                    <th scope="col">Encerradas</th>
                    {auth.can('admin') ? <th scope="col" className="sr-only">Ações</th> : null}
                  </tr>
                </thead>
                <tbody>
                  {d.items.map((e) => (
                    <tr key={e.id}>
                      <td className="cell-main">
                        <strong>{e.name}</strong> <Badge tone={STATE[e.state].tone}>{STATE[e.state].label}</Badge>
                        <div className="cell-sub">{e.reason}</div>
                      </td>
                      <td>
                        <Mono>{e.policy_id}</Mono>
                        {e.process_path ? (
                          <div className="cell-sub">
                            processo <Mono>{e.process_path}</Mono>
                          </div>
                        ) : null}
                        {e.file_path ? (
                          <div className="cell-sub">
                            arquivo <Mono>{e.file_path}</Mono>
                          </div>
                        ) : null}
                      </td>
                      <td>{where(e)}</td>
                      <td>
                        até <Time value={e.expires_at} />
                      </td>
                      <td>
                        {formatNumber(e.hits)}
                        {e.last_hit_at ? (
                          <div className="cell-sub">
                            última <Time value={e.last_hit_at} />
                          </div>
                        ) : null}
                      </td>
                      {auth.can('admin') ? (
                        <td>
                          {e.state !== 'removed' ? (
                            <ConfirmButton
                              label="Remover"
                              title={`Remover a exceção “${e.name}”?`}
                              description="As próximas detecções desta regra voltam a chegar abertas. As já encerradas por ela continuam como estão."
                              confirmLabel="Remover exceção"
                              tone="danger"
                              small
                              onConfirm={async () => {
                                await detectionExceptionsApi.remove(e.id);
                              }}
                              onDone={() => {
                                notify('success', 'Exceção removida.');
                                list.reload();
                              }}
                            />
                          ) : null}
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Loadable>
      </Card>
    </>
  );
}
