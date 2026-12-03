import { useState, type FormEvent } from 'react';
import {
  MAINTENANCE_STATE_LABEL,
  maintenanceApi,
  type MaintenancePurpose,
  type MaintenanceToken,
  type MaintenanceTokenState,
} from '../../api/maintenance';
import { useNotify } from '../../components/Notices';
import { Badge, Card, Field, InlineError, Loadable, Mono, Time, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { CardTable } from '../../components/CardTable';

/** Linux (agent contract §15 and §18.2): what the token lets the host do. */
const LINUX_PURPOSE_LABEL: Record<MaintenancePurpose, string> = {
  uninstall: 'Desinstalar o agente',
  maintenance: 'Modo manutenção (parar o agente com autorização)',
};

const STATE_TONE: Record<MaintenanceTokenState, Tone> = {
  queued: 'pending',
  signed: 'success',
  downloaded: 'neutral',
  failed: 'danger',
  expired: 'neutral',
};

/** Agent contract §15: the token that lets `sensor-installer uninstall --token <file>` remove the agent from this
 *  device while the threat protection policy requires it. Admin only; asking for one needs a fresh MFA code and
 *  only the requester downloads it. Both are audited. */
export function MaintenanceTokenCard({
  deviceId,
  hostname,
  active,
  currentUserId,
  windows = false,
  supportsPasswordReset = false,
}: {
  deviceId: string;
  hostname: string | null;
  active: boolean;
  currentUserId: string | null;
  windows?: boolean;
  supportsPasswordReset?: boolean;
}) {
  const notify = useNotify();
  const tokens = useAsync((signal) => maintenanceApi.list(deviceId, signal), [deviceId]);
  const [reason, setReason] = useState('');
  const [hours, setHours] = useState(4);
  const [linuxPurpose, setLinuxPurpose] = useState<MaintenancePurpose>('uninstall');
  const purpose: MaintenancePurpose = windows ? 'maintenance' : linuxPurpose;
  const maintenanceMode = !windows && purpose === 'maintenance';
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const issue = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await maintenanceApi.issue(deviceId, { purpose, reason: reason.trim(), validity_hours: hours, mfa_code: code });
      notify('success', 'Token pedido. Ele fica pronto para baixar em alguns segundos (Atualizar a lista).');
      setReason('');
      setCode('');
      tokens.reload();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const download = async (t: MaintenanceToken) => {
    setError(null);
    try {
      await maintenanceApi.download(t);
    } catch (err) {
      setError(err);
    } finally {
      tokens.reload(); // delivered once: the platform keeps no copy (audit B2)
    }
  };

  if (windows && !supportsPasswordReset) {
    return <Card title="Autoproteção"><p className="muted small">Esta versão do agente ainda não aceita redefinição de senha por autorização central.</p></Card>;
  }
  return (
    <Card
      title={windows ? 'Autorização para redefinir senha de autoproteção' : 'Token de manutenção (desinstalar ou parar o agente)'}
      actions={
        <button type="button" className="btn btn-small" onClick={tokens.reload}>
          Atualizar a lista
        </button>
      }
    >
      <p className="muted small">
        {windows ? <>Baixe a autorização e use <Mono>openedr-setup reset-tamper-password --maintenance-token &lt;arquivo&gt;</Mono> como administrador elevado ou SYSTEM. Informe a senha nova pela entrada padrão, no host. Ela não é enviada à plataforma. </> : <>
        Com a política exigindo token, o agente só sai deste servidor com{' '}
        <Mono>sensor-installer uninstall --token &lt;arquivo&gt;</Mono>, conferido no próprio host (sem rede). A desinstalação desregistra o dispositivo.
        No <strong>modo manutenção</strong>, <Mono>sensor-installer maintenance start --token &lt;arquivo&gt;</Mono> libera{' '}
        <Mono>systemctl stop sensor-*</Mono> até o fim da janela (<Mono>maintenance end</Mono> religa); cada parada chega como
        autorizada e a plataforma não alerta o sensor silenciado nessa janela. </>}
        O token vale só para {hostname ? <strong>{hostname}</strong> : 'este dispositivo'}, por no máximo 24 h, uma vez.
        O arquivo é entregue uma única vez: a plataforma o apaga ao baixar (guarde-o; se
        perder, peça outro). Pedir e baixar ficam na auditoria.
      </p>
      <form onSubmit={issue} className="stack" aria-label="Pedir token de manutenção">
        <div className="grid grid-2">
          {windows ? null : (
            <Field label="Para quê">
              <select value={linuxPurpose} onChange={(e) => setLinuxPurpose(e.target.value as MaintenancePurpose)}>
                {(Object.keys(LINUX_PURPOSE_LABEL) as MaintenancePurpose[]).map((p) => (
                  <option key={p} value={p}>
                    {LINUX_PURPOSE_LABEL[p]}
                  </option>
                ))}
              </select>
            </Field>
          )}
          <Field label="Motivo (fica na auditoria)" hint="De 8 a 500 caracteres.">
            <input value={reason} onChange={(e) => setReason(e.target.value)} minLength={8} maxLength={500} required />
          </Field>
          <Field label={maintenanceMode ? 'Duração da janela (horas)' : 'Validade (horas)'} hint="De 1 a 24.">
            <input
              type="number"
              min={1}
              max={24}
              value={hours}
              onChange={(e) => setHours(Number(e.target.value))}
              required
            />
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
        </div>
        <InlineError error={error} />
        <div>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={busy || !active || reason.trim().length < 8 || code.length !== 6}
            title={active ? undefined : 'Só dispositivos ativos recebem token.'}
          >
            {busy
              ? 'Pedindo…'
              : windows
                ? 'Pedir autorização para redefinir senha'
                : maintenanceMode
                  ? 'Pedir token do modo manutenção'
                  : 'Pedir token para desinstalar'}
          </button>
        </div>
      </form>
      <Loadable skeleton="table" state={tokens} loadingText="Carregando os tokens…">
        {(data) =>
          data.items.length ? (
            <CardTable className="table table-compact">
              <caption className="sr-only">Tokens de manutenção deste dispositivo</caption>
              <thead>
                <tr>
                  <th scope="col">Pedido em</th>
                  <th scope="col">Vale até</th>
                  {windows ? null : <th scope="col">Para quê</th>}
                  <th scope="col">Estado</th>
                  <th scope="col">Motivo</th>
                  <th scope="col" />
                </tr>
              </thead>
              <tbody>
                {data.items.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <Time value={t.created_at} />
                    </td>
                    <td>
                      <Time value={t.not_after} />
                    </td>
                    {windows ? null : <td>{LINUX_PURPOSE_LABEL[t.purpose] ?? t.purpose}</td>}
                    <td>
                      <Badge tone={STATE_TONE[t.state]} title={t.error ?? undefined}>
                        {MAINTENANCE_STATE_LABEL[t.state]}
                      </Badge>
                    </td>
                    <td>{t.reason}</td>
                    <td>
                      {t.state === 'signed' && t.requested_by === currentUserId ? (
                        <button type="button" className="btn btn-small" onClick={() => void download(t)}>
                          Baixar
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
          ) : (
            <p className="muted small">Nenhum token pedido para este dispositivo.</p>
          )
        }
      </Loadable>
    </Card>
  );
}
