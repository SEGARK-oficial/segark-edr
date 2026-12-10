import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import type { Peripheral } from '../../api/fleetControls';
import { policiesApi, type PolicySummary } from '../../api/policies';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Button, Field, InlineError, Loadable } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { plural } from '../../lib/format';
import { policyHref } from '../../lib/routes';
import { READ_ONLY_CATEGORIES } from '../policies/policyLabels';
import { scopesFor, withException, type AccessLevel, type AccessScope } from './exceptionFor';
import { categoryName, peripheralId } from './labels';
import '../../components/choiceCards.css';

const ACCESS: { value: AccessLevel; label: string; hint: string }[] = [
  { value: 'allow', label: 'Liberar', hint: 'Uso normal.' },
  { value: 'read_only', label: 'Somente leitura', hint: 'Lê arquivos, não grava.' },
  { value: 'block', label: 'Bloquear', hint: 'O sistema não monta o dispositivo.' },
];

const VALIDITY: { value: string; label: string; days: number | null }[] = [
  { value: 'none', label: 'Sem prazo', days: null },
  { value: '1', label: '1 dia', days: 1 },
  { value: '7', label: '7 dias', days: 7 },
  { value: '30', label: '30 dias', days: 30 },
];

const ACCESS_PAST: Record<AccessLevel, string> = { allow: 'liberado', read_only: 'em somente leitura', block: 'bloqueado' };

/**
 * "Definir acesso" for one peripheral seen on the hosts: the exception goes into a device_control policy as a new
 * version, published like any edit (with the second administrator's approval when the tenant requires it). The
 * policy in force on the host that last saw the peripheral comes first.
 */
export function AccessDialog({ peripheral, onClose, onDone }: { peripheral: Peripheral; onClose: () => void; onDone: () => void }) {
  const notify = useNotify();
  const scopes = scopesFor(peripheral);
  const storage = !peripheral.category || READ_ONLY_CATEGORIES.includes(peripheral.category);
  const [scope, setScope] = useState<AccessScope>(scopes[0] ?? 'model');
  const [access, setAccess] = useState<AccessLevel>(peripheral.last_result === 'blocked' || peripheral.last_result === 'requested' ? 'allow' : 'block');
  const [validity, setValidity] = useState('none');
  const [label, setLabel] = useState((peripheral.name ?? '').slice(0, 128));
  const [policyId, setPolicyId] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [problems, setProblems] = useState<string[]>([]);

  const policies = useAsync(async (signal) => {
    const [ws, sv] = await Promise.all([
      policiesApi.list({ type: 'device_control', device_type: 'workstation' }, signal),
      policiesApi.list({ type: 'device_control', device_type: 'server' }, signal),
    ]);
    const effective = peripheral.last_device_id
      ? await policiesApi.effective(peripheral.last_device_id, signal).catch(() => null)
      : null;
    const inForce = effective?.types.find((t) => t.type === 'device_control')?.policy?.id ?? null;
    const items = [...ws.items, ...sv.items].filter((p) => !p.archived);
    return { items, inForce };
  }, [peripheral.last_device_id]);
  const chosenId = policyId || policies.data?.inForce || policies.data?.items[0]?.id || '';
  const chosen = policies.data?.items.find((p) => p.id === chosenId);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!chosen) return;
    setBusy(true);
    setError(null);
    setProblems([]);
    try {
      const detail = await policiesApi.get(chosen.id);
      const latest = detail.versions[detail.versions.length - 1];
      // Publishing the new version would also publish whatever is pending on top of the version in force.
      if (detail.pending_approval !== null) {
        setProblems([`A versão ${detail.pending_approval} desta política aguarda aprovação: decida-a no histórico da política antes.`]);
        return;
      }
      if (latest && detail.published_version !== latest.version) {
        setProblems([`Esta política tem a versão ${latest.version} em rascunho, não publicada: publique-a ou descarte-a no histórico antes.`]);
        return;
      }
      const days = VALIDITY.find((v) => v.value === validity)?.days ?? null;
      const change = withException(latest?.content ?? {}, {
        peripheral,
        scope,
        access,
        label,
        expiresAt: days ? Math.floor(Date.now() / 1000) + days * 86400 : undefined,
      });
      if (change.problems.length) {
        setProblems(change.problems);
        return;
      }
      const what = label.trim() || peripheral.name || peripheralId(peripheral);
      const note = `${change.replaced ? 'Exceção alterada' : 'Exceção adicionada'}: ${what} ${ACCESS_PAST[access]} (USB e periféricos).`;
      const version = await policiesApi.createVersion(detail.id, change.content, note.slice(0, 500));
      const res = await policiesApi.publish(detail.id, version.version);
      if (res.approval_required) {
        notify('warning', `Versão ${version.version} de ${detail.name} aguarda a aprovação de outro administrador.`);
      } else {
        notify('success', `${what}: ${ACCESS_PAST[access]} em ${detail.name}; ${plural(res.devices_changed, 'dispositivo atualizado', 'dispositivos atualizados')}.`);
      }
      onDone();
      onClose();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal title={`Definir acesso: ${peripheral.name || peripheralId(peripheral)}`} onClose={() => (busy ? undefined : onClose())}>
      <form className="stack" onSubmit={submit} aria-label="Definir acesso ao dispositivo">
        <p className="muted small">
          {categoryName(peripheral.category)} · <span className="mono">{peripheralId(peripheral)}</span>
        </p>
        <fieldset className="choice-cards">
          <legend>Acesso</legend>
          {ACCESS.map((a) => {
            const off = a.value === 'read_only' && !storage;
            return (
              <label key={a.value} className={off ? 'is-disabled' : undefined}>
                <input type="radio" name="dc-access" value={a.value} checked={access === a.value} disabled={off} onChange={() => setAccess(a.value)} />
                <span>
                  <strong>{a.label}</strong> <span className="muted small">{off ? 'Só para armazenamento.' : a.hint}</span>
                </span>
              </label>
            );
          })}
        </fieldset>
        {scopes.length > 1 ? (
          <fieldset className="choice-cards">
            <legend>Vale para</legend>
            {scopes.map((s) => (
              <label key={s}>
                <input type="radio" name="dc-scope" value={s} checked={scope === s} onChange={() => setScope(s)} />
                <span>
                  {s === 'unit' ? (
                    <>
                      <strong>Só esta unidade</strong> <span className="muted small">número de série {peripheral.serial}</span>
                    </>
                  ) : (
                    <>
                      <strong>Todo o modelo</strong> <span className="muted small">qualquer unidade {peripheral.vid}:{peripheral.pid ?? '*'}</span>
                    </>
                  )}
                </span>
              </label>
            ))}
          </fieldset>
        ) : null}
        <div className="grid grid-2">
          <Field label="Nome na exceção" hint="Aparece na política e nos eventos.">
            <input value={label} maxLength={128} onChange={(e) => setLabel(e.target.value)} />
          </Field>
          <Field
            label="Prazo"
            hint={validity === 'none' ? undefined : 'Agentes sem a versão 2 da política não recebem exceções com prazo.'}
          >
            <select value={validity} onChange={(e) => setValidity(e.target.value)}>
              {VALIDITY.map((v) => (
                <option key={v.value} value={v.value}>
                  {v.label}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <Loadable state={policies} loadingText="Carregando as políticas de USB…" isEmpty={(d) => d.items.length === 0} empty="Nenhuma política de USB e periféricos.">
          {(d) => (
            <Field
              label="Política"
              hint={
                chosen ? <PolicyHint policy={chosen} inForce={chosen.id === d.inForce} host={peripheral.last_hostname} /> : undefined
              }
            >
              <select value={chosenId} onChange={(e) => setPolicyId(e.target.value)}>
                {d.items.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.device_type === 'workstation' ? 'estações' : 'servidores'})
                    {p.id === d.inForce ? ' · em vigor no host' : ''}
                  </option>
                ))}
              </select>
            </Field>
          )}
        </Loadable>
        {problems.length ? (
          <div role="alert">
            <ul className="inline-error">
              {problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          </div>
        ) : null}
        <InlineError error={error} />
        <div className="modal-actions">
          <Button type="button" onClick={onClose} disabled={busy}>
            Cancelar
          </Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!chosen}>
            Publicar na política
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function PolicyHint({ policy, inForce, host }: { policy: PolicySummary; inForce: boolean; host: string | null }) {
  return (
    <>
      {inForce && host ? `Em vigor em ${host}. ` : ''}
      Publicar cria uma nova versão e a aplica em {plural(policy.device_count, 'dispositivo', 'dispositivos')}.{' '}
      <Link to={policyHref(policy.id, policy.device_type ?? 'server')}>Abrir a política</Link>
    </>
  );
}
