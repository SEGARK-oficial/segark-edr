import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { isApiError } from '../../api/client';
import { hostControlsApi, RECOVERY_KEY_STATE_LABEL, type RecoveryKey } from '../../api/hostControls';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { Modal } from '../../components/Modal';
import { roleHint } from '../../components/RoleGate';
import { SecretReveal } from '../../components/SecretReveal';
import { Badge, Button, Card, Field, InlineError, Loadable, Mono, Time, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { MAX_REASON } from '../../lib/actionReason';
import { deviceHref, ENCRYPTION_PATH } from '../../lib/routes';

/**
 * BitLocker recovery passwords kept by the platform (docs/features/politicas-de-controle.md §5): the list, without
 * the secret, for responders and above, and the tenant-wide search by the key ID of the recovery screen; revealing
 * one is for administrators with MFA, a fresh authenticator code and a reason. The password is shown once and never
 * stored by the console; the reveal is audited, the key is marked `revealed` and, when the policy rotates after use,
 * the platform queues `RotateRecoveryKey` (`rotation_action_id`).
 */

const MIN_REASON = 8;

const STATE_TONE: Record<string, Tone> = { active: 'success', superseded: 'neutral', revealed: 'warning' };

function who(by: RecoveryKey['revealed_by']): string | null {
  if (!by) return null;
  return typeof by === 'string' ? by : (by.username ?? by.id);
}

/** The 8-character key ID the Windows recovery screen shows (what the user reads to support), with the full
 * protector id as the tooltip. Older APIs without `key_id`: the protector id's first 8 characters. */
function KeyId({ k }: { k: Pick<RecoveryKey, 'key_id' | 'protector_id'> }) {
  const short = k.key_id || k.protector_id.replace(/^\{/, '').slice(0, 8).toUpperCase();
  return (
    <Mono title={`Protetor ${k.protector_id}`}>
      <strong>{short}</strong>
    </Mono>
  );
}

function minutes(seconds: number): string {
  const m = Math.ceil(seconds / 60);
  return m <= 1 ? '1 minuto' : `${m} minutos`;
}

/** Operator text for the failures of a reveal (the rest goes to InlineError). */
export function revealErrorText(err: unknown): string | null {
  if (isApiError(err, 403)) {
    if (err.code === 'mfa_required')
      return 'Sua conta precisa do segundo fator (MFA) ativo para revelar senhas de recuperação. Cadastre o autenticador em "Minha conta".';
    if (err.code === 'mfa_invalid')
      return 'Código do autenticador inválido ou já usado. Espere o próximo código do aplicativo e tente de novo.';
    if (err.code === 'mfa_enrollment_required') return 'Cadastre o segundo fator (MFA) antes de revelar senhas de recuperação.';
    return 'Só administradores revelam senhas de recuperação.';
  }
  if (isApiError(err, 429))
    return `Muitos códigos inválidos seguidos: a revelação está bloqueada por ${err.retryAfter ? minutes(err.retryAfter) : 'alguns minutos'}.`;
  if (isApiError(err, 503))
    return (
      'A guarda das senhas de recuperação não está disponível nesta instalação (chave mestra OPENEDR_RECOVERY_KEK ' +
      'não configurada no servidor). Peça a quem administra a plataforma para configurá-la.'
    );
  if (isApiError(err, 404)) return 'Esta senha não existe mais na plataforma. Atualize a lista.';
  if (isApiError(err, 400) || isApiError(err, 422))
    return `Confira o motivo (de ${MIN_REASON} a ${MAX_REASON} caracteres, sem caracteres de controle) e o código de 6 dígitos.`;
  return null;
}

function RevealDialog({
  deviceId,
  hostname,
  item,
  onClose,
  onRevealed,
}: {
  deviceId: string;
  hostname: string | null;
  item: RecoveryKey;
  onClose: () => void;
  onRevealed: () => void;
}) {
  const [reason, setReason] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [secret, setSecret] = useState<{ password: string; rotation: string | null } | null>(null);
  const volume = item.mount || item.volume_id;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await hostControlsApi.revealRecoveryKey(deviceId, item.id, { reason: reason.trim(), code });
      setSecret({ password: res.recovery_password, rotation: res.rotation_action_id ?? null });
      setCode('');
      onRevealed();
    } catch (err) {
      setError(err);
      setCode('');
    } finally {
      setBusy(false);
    }
  };

  if (secret !== null) {
    return (
      <Modal title="Senha de recuperação revelada" onClose={onClose} explicitCloseOnly>
        <SecretReveal
          title={`Senha de recuperação de ${volume}${hostname ? ` em ${hostname}` : ''}`}
          value={secret.password}
          onDismiss={() => {
            setSecret(null);
            onClose();
          }}
        >
          <p className="small">
            ID da chave <KeyId k={item} />: confira que é a mesma da tela de recuperação do BitLocker.
          </p>
          <p className="state state-warning small" role="note">
            Esta senha agora conta como <strong>exposta</strong> e fica marcada como revelada.{' '}
            {secret.rotation ? (
              <>
                A troca foi pedida ao agente (ação <Mono>RotateRecoveryKey</Mono>, acompanhe em{' '}
                <Link to={`${deviceHref(deviceId)}?tab=actions`}>Histórico de ações</Link>): depois de usar a senha,
                o dispositivo gera uma nova e a guarda na plataforma.
              </>
            ) : (
              <>
                Nenhuma troca automática foi pedida (a política não troca a senha depois do uso ou o dispositivo não está
                ativo): trate esta senha como comprometida até trocá-la.
              </>
            )}
          </p>
        </SecretReveal>
      </Modal>
    );
  }

  const friendly = revealErrorText(error);
  return (
    <Modal title="Revelar senha de recuperação" onClose={() => !busy && onClose()}>
      <form className="stack" onSubmit={submit} aria-label="Revelar senha de recuperação">
        <p className="muted small">
          Volume <strong>{volume}</strong>
          {hostname ? (
            <>
              {' '}
              de <strong>{hostname}</strong>
            </>
          ) : null}
          , ID da chave <KeyId k={item} />. A senha aparece uma única vez; o pedido, o motivo e quem revelou ficam na
          auditoria.
        </p>
        <Field label="Motivo (fica na auditoria)" hint={`De ${MIN_REASON} a ${MAX_REASON} caracteres. Ex.: chamado 4521, usuário na tela de recuperação.`}>
          <input value={reason} onChange={(e) => setReason(e.target.value)} minLength={MIN_REASON} maxLength={MAX_REASON} required />
        </Field>
        <Field label="Código do autenticador (MFA)" hint="Um código novo do seu aplicativo: o do login não vale aqui.">
          <input
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
            required
          />
        </Field>
        {friendly ? (
          <div className="inline-error" role="alert">
            {friendly}
          </div>
        ) : (
          <InlineError error={error} />
        )}
        <div className="modal-actions">
          <Button onClick={onClose} disabled={busy}>
            Cancelar
          </Button>
          <Button
            type="submit"
            variant="danger"
            loading={busy}
            disabled={busy || reason.trim().length < MIN_REASON || code.length !== 6}
          >
            Revelar
          </Button>
        </div>
      </form>
    </Modal>
  );
}

function StateCell({ k }: { k: RecoveryKey }) {
  return (
    <>
      <Badge tone={STATE_TONE[k.state] ?? 'neutral'}>{RECOVERY_KEY_STATE_LABEL[k.state] ?? k.state}</Badge>
      {k.superseded_at ? (
        <div className="cell-sub">
          desde <Time value={k.superseded_at} />
        </div>
      ) : null}
    </>
  );
}

function RevealedCell({ k }: { k: RecoveryKey }) {
  if (!k.revealed_at) return <>—</>;
  return (
    <>
      <Time value={k.revealed_at} />
      {who(k.revealed_by) ? <div className="cell-sub">por {who(k.revealed_by)}</div> : null}
    </>
  );
}

const KEY_ID_RE = /^[0-9A-Fa-f]{8}$/;

/**
 * Who is on the recovery screen knows the key ID, not always the device: search the whole tenant (the "Criptografia"
 * page). An administrator reveals the password from the result, with the same MFA step as on the device.
 */
export function KeyIdSearch() {
  const auth = useAuth();
  const admin = auth.can('admin');
  const [input, setInput] = useState('');
  const [wanted, setWanted] = useState('');
  const [revealing, setRevealing] = useState<RecoveryKey | null>(null);
  const found = useAsync((signal) => hostControlsApi.searchRecoveryKeys(wanted, signal), [wanted], { enabled: !!wanted });
  const cleaned = input.trim().replace(/[{}-]/g, '').slice(0, 8);
  const valid = KEY_ID_RE.test(cleaned);
  return (
    <div className="stack-tight">
      <form
        className="inline-form"
        aria-label="Buscar senha pela ID da chave"
        onSubmit={(e) => {
          e.preventDefault();
          if (valid) setWanted(cleaned.toUpperCase());
        }}
      >
        <Field label="ID da chave (tela de recuperação)" hint="Os 8 caracteres que o Windows mostra; a busca vale para todos os dispositivos.">
          <input className="mono" value={input} maxLength={40} placeholder="1A2B3C4D" onChange={(e) => setInput(e.target.value)} />
        </Field>
        <button type="submit" className="btn btn-small" disabled={!valid}>
          Buscar
        </button>
      </form>
      {wanted ? (
        <Loadable state={found} loadingText="Buscando…" isEmpty={(d) => d.length === 0} empty={`Nenhuma senha com a ID ${wanted}.`}>
          {(items) => (
            <CardTable className="table table-compact">
              <caption className="sr-only">Senhas com a ID {wanted}</caption>
              <thead>
                <tr>
                  <th scope="col">Dispositivo</th>
                  <th scope="col">Volume</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Guardada em</th>
                  {admin ? (
                    <th scope="col">
                      <span className="sr-only">Ações</span>
                    </th>
                  ) : null}
                </tr>
              </thead>
              <tbody>
                {items.map((k) => (
                  <tr key={k.id}>
                    <td>
                      {k.device_id ? (
                        <Link to={`${deviceHref(k.device_id)}?tab=controls`}>{k.device_hostname || k.device_id}</Link>
                      ) : (
                        '—'
                      )}
                    </td>
                    <td>{k.mount || <Mono>{k.volume_id}</Mono>}</td>
                    <td>
                      <StateCell k={k} />
                    </td>
                    <td>
                      <Time value={k.escrowed_at ?? k.created_at} />
                    </td>
                    {admin ? (
                      <td>
                        {k.device_id ? (
                          <button
                            type="button"
                            className="btn btn-small"
                            aria-label={`Revelar a senha de ${k.mount || k.volume_id} em ${k.device_hostname || k.device_id}`}
                            onClick={() => setRevealing(k)}
                          >
                            Revelar
                          </button>
                        ) : null}
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </CardTable>
          )}
        </Loadable>
      ) : null}
      {revealing?.device_id ? (
        <RevealDialog
          deviceId={revealing.device_id}
          hostname={revealing.device_hostname ?? null}
          item={revealing}
          onClose={() => setRevealing(null)}
          onRevealed={found.reload}
        />
      ) : null}
    </div>
  );
}

export function RecoveryKeysCard({ deviceId, hostname }: { deviceId: string; hostname: string | null }) {
  const auth = useAuth();
  const allowed = auth.can('responder');
  const keys = useAsync((signal) => hostControlsApi.recoveryKeys(deviceId, signal), [deviceId], { enabled: allowed });
  const [revealing, setRevealing] = useState<RecoveryKey | null>(null);
  if (!allowed) {
    return (
      <Card title="Senhas de recuperação (BitLocker)">
        <p className="muted">{roleHint('responder')}</p>
      </Card>
    );
  }
  const admin = auth.can('admin');
  return (
    <Card
      title="Senhas de recuperação (BitLocker)"
      actions={
        <button type="button" className="btn btn-small" onClick={keys.reload}>
          Atualizar a lista
        </button>
      }
    >
      <p className="muted small">
        Guardadas cifradas na plataforma antes de o agente cifrar o volume. Uma senha que some do status do dispositivo
        passa a substituída; nada é apagado.{' '}
        {admin ? 'Revelar exige MFA e motivo.' : 'Só administradores revelam a senha.'}
      </p>
      <Loadable skeleton="table" state={keys} loadingText="Carregando as senhas…" isEmpty={(d) => d.length === 0} empty="Nenhuma senha de recuperação guardada para este dispositivo.">
        {(items) => (
          <div className="table-wrap">
            <CardTable className="table table-compact">
              <caption className="sr-only">Senhas de recuperação deste dispositivo</caption>
              <thead>
                <tr>
                  <th scope="col">Volume</th>
                  <th scope="col">ID da chave</th>
                  <th scope="col">Guardada em</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Revelada</th>
                  <th scope="col">
                    <span className="sr-only">Ações</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {items.map((k) => (
                  <tr key={k.id}>
                    <td>{k.mount || <Mono>{k.volume_id}</Mono>}</td>
                    <td>
                      <KeyId k={k} />
                    </td>
                    <td>
                      <Time value={k.escrowed_at ?? k.created_at} />
                    </td>
                    <td>
                      <StateCell k={k} />
                    </td>
                    <td>
                      <RevealedCell k={k} />
                    </td>
                    <td>
                      {admin ? (
                        <button
                          type="button"
                          className="btn btn-small"
                          aria-label={`Revelar a senha de ${k.mount || k.volume_id} (ID ${k.key_id || k.protector_id})`}
                          onClick={() => setRevealing(k)}
                        >
                          Revelar
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
      <p className="small">
        <Link to={`${ENCRYPTION_PATH}?tab=keys`}>Buscar uma senha pela ID da chave em todos os dispositivos</Link>
      </p>
      {revealing ? (
        <RevealDialog
          deviceId={deviceId}
          hostname={hostname}
          item={revealing}
          onClose={() => setRevealing(null)}
          onRevealed={keys.reload}
        />
      ) : null}
    </Card>
  );
}
