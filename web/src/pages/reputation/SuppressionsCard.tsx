import { useState, type FormEvent } from 'react';
import { contentApi, type Suppression, type SuppressionKind } from '../../api/content';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { Modal } from '../../components/Modal';
import { Badge, Card, Field, InlineError, KeyValue, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { CardTable } from '../../components/CardTable';

const RULE_RE = /^[A-Za-z0-9_.:-]{1,160}$/;
const SHA_RE = /^[0-9a-fA-F]{64}$/;
const MIN_REASON = 4;

function RemoveButton({ entry, onDone }: { entry: Suppression; onDone: () => void }) {
  const notify = useNotify();
  return (
    <ConfirmButton
      small
      label="Remover"
      title={`Voltar a detectar ${entry.kind === 'rule' ? 'a regra' : 'o hash'} ${entry.value}?`}
      description={<p>Os agentes recebem a lista nova na próxima verificação de política e voltam a alertar e bloquear.</p>}
      confirmLabel="Remover supressão"
      onConfirm={() => contentApi.removeSuppression(entry.id)}
      onDone={() => {
        notify('success', `Supressão de ${entry.value} removida.`);
        onDone();
      }}
    />
  );
}

/**
 * The AV kill-switch (K3): rule ids and file hashes whose detections the agents drop without a new content pack. A
 * tenant administrator sees and manages the tenant's entries only (the API does not list the platform-wide ones to
 * him); a platform administrator also the platform-wide ones, including those a confirmed content rollback added.
 */
export function SuppressionsCard({ isAdmin }: { isAdmin: boolean }) {
  const auth = useAuth();
  const notify = useNotify();
  const list = useAsync((signal) => contentApi.suppressions(signal), []);
  const [kind, setKind] = useState<SuppressionKind>('rule');
  const [value, setValue] = useState('');
  const [reason, setReason] = useState('');
  const [global, setGlobal] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [confirming, setConfirming] = useState(false);
  const trimmed = value.trim();
  // A suppression blinds the agents to a detection: the audit must say why.
  const valid = (kind === 'rule' ? RULE_RE.test(trimmed) : SHA_RE.test(trimmed)) && reason.trim().length >= MIN_REASON;
  const what = kind === 'rule' ? 'a regra' : 'o hash';

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!valid || busy) return;
    setError(null);
    setConfirming(true);
  };

  const apply = async () => {
    setBusy(true);
    setError(null);
    try {
      await contentApi.addSuppression({ kind, value: trimmed, reason: reason.trim(), scope: global ? 'global' : 'tenant' });
      notify('success', `${kind === 'rule' ? 'Regra' : 'Hash'} ${trimmed} suprimido(a).`);
      setConfirming(false);
      setValue('');
      setReason('');
      setGlobal(false);
      list.reload();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title="Supressões de regras e hashes">
      <p className="muted small">Suspenda uma detecção enquanto corrige um falso positivo.</p>
      {isAdmin ? (
        <form className="inline-form" onSubmit={submit} aria-label="Nova supressão">
          <Field label="Tipo">
            <select value={kind} onChange={(e) => setKind(e.target.value as SuppressionKind)}>
              <option value="rule">Regra</option>
              <option value="hash">SHA-256</option>
            </select>
          </Field>
          <Field label={kind === 'rule' ? 'ID da regra' : 'SHA-256'}>
            <input value={value} onChange={(e) => setValue(e.target.value)} maxLength={160} required />
          </Field>
          <Field label="Motivo (fica na auditoria)">
            <input value={reason} onChange={(e) => setReason(e.target.value)} minLength={MIN_REASON} maxLength={256} required />
          </Field>
          {auth.isPlatformAdmin ? (
            <label className="checkbox">
              <input type="checkbox" checked={global} onChange={(e) => setGlobal(e.target.checked)} /> Todos os tenants
            </label>
          ) : null}
          <button type="submit" className="btn btn-small" disabled={!valid || busy}>
            Suprimir
          </button>
          {confirming ? null : <InlineError error={error} />}
        </form>
      ) : null}
      {confirming ? (
        <Modal title={`Suprimir ${what} ${kind === 'hash' ? `${trimmed.slice(0, 12)}…` : trimmed}?`} onClose={() => { if (!busy) setConfirming(false); }}>
          <div className="stack">
            <p>
              Os agentes deixam de detectar {what} em minutos, sem pacote novo, até a supressão ser removida.{' '}
              {global ? (
                <strong>Vale para todos os tenants da plataforma.</strong>
              ) : (
                'Vale só para esta organização.'
              )}
            </p>
            <KeyValue
              items={[
                [kind === 'rule' ? 'Regra' : 'SHA-256', <Mono key="v">{trimmed}</Mono>],
                ['Alcance', global ? 'Todos os tenants' : 'Esta organização'],
                ['Motivo', reason.trim()],
              ]}
            />
            <InlineError error={error} />
            <div className="modal-actions">
              <button type="button" className="btn" disabled={busy} onClick={() => setConfirming(false)}>
                Voltar
              </button>
              <button type="button" className="btn btn-danger" disabled={busy} onClick={() => void apply()}>
                {busy ? 'Aguarde…' : 'Suprimir'}
              </button>
            </div>
          </div>
        </Modal>
      ) : null}
      <Loadable
        skeleton="table"
        state={list}
        isEmpty={(d) => d.items.length === 0}
        empty="Nenhuma regra ou hash suprimido."
      >
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-compact">
              <caption className="sr-only">Supressões ativas</caption>
              <thead>
                <tr>
                  <th scope="col">Tipo</th>
                  <th scope="col">Valor</th>
                  <th scope="col">Alcance</th>
                  <th scope="col">Origem</th>
                  <th scope="col">Motivo</th>
                  <th scope="col">Desde</th>
                  <th scope="col">
                    <span className="sr-only">Ações</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((s) => (
                  <tr key={s.id}>
                    <td>{s.kind === 'rule' ? 'Regra' : 'Hash'}</td>
                    <td className="mono">{s.value}</td>
                    <td>{s.scope === 'global' ? <Badge tone="info">Todos os tenants</Badge> : 'Este tenant'}</td>
                    <td>{s.source === 'auto_rollback' ? <Badge tone="warning">Rollback automático</Badge> : 'Manual'}</td>
                    <td>{s.reason || <span className="muted">—</span>}</td>
                    <td>
                      <Time value={s.created_at} />
                    </td>
                    <td>
                      {isAdmin && (s.scope === 'tenant' || auth.isPlatformAdmin) ? (
                        <RemoveButton entry={s} onDone={list.reload} />
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
    </Card>
  );
}
