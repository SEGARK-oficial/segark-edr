import { useState } from 'react';
import { agentUpdatesApi, PURPOSE_LABEL, ROLE_LABEL, type PlatformKeys } from '../../api/updates';
import { useNotify } from '../../components/Notices';
import { Badge, Card, InlineError, Loadable, Mono, Time } from '../../components/ui';
import type { AsyncState } from '../../hooks/useAsync';
import { CardTable } from '../../components/CardTable';

/** `ab12cd34…` in groups of 4, the first 32 hex characters (the full value is in the title). */
export function shortFingerprint(hex: string): string {
  return (hex.slice(0, 32).match(/.{1,4}/g) ?? []).join(' ');
}

/** The confirmation form: both statements must be ticked; the server audits it. */
function BackupConfirmation({ onDone }: { onDone: (keys: PlatformKeys) => void }) {
  const notify = useNotify();
  const [env, setEnv] = useState(false);
  const [dr, setDr] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      const keys = await agentUpdatesApi.acknowledgeBackup();
      notify('success', 'Backup das chaves confirmado e registrado na auditoria.');
      onDone(keys);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="stack-tight" role="group" aria-label="Confirmar o backup das chaves">
      <label className="check">
        <input type="checkbox" checked={env} onChange={(e) => setEnv(e.target.checked)} />
        As chaves do <Mono>deploy/.env</Mono> (OPENEDR_SIGNER_*) e as sementes de reserva (linhas{' '}
        <Mono># KEEP OFFLINE</Mono> do gen-keys) estão guardadas offline, fora deste servidor.
      </label>
      <label className="check">
        <input type="checkbox" checked={dr} onChange={(e) => setDr(e.target.checked)} />O backup de recuperação de desastre
        (deploy/backup) está guardado offline.
      </label>
      <div>
        <button type="button" className="btn btn-primary" disabled={!env || !dr || busy} onClick={confirm}>
          {busy ? 'Registrando…' : 'Confirmar backup offline'}
        </button>
      </div>
      <InlineError error={error} />
    </div>
  );
}

/** Banner shown until an administrator confirms the offline backup of the CURRENT key set. */
export function KeyBackupBanner({ keys, onDone }: { keys: PlatformKeys; onDone: (keys: PlatformKeys) => void }) {
  if (keys.backup_confirmed || keys.keys.length === 0) return null;
  return (
    <div className="state state-warning" role="alert" aria-label="Backup das chaves da plataforma pendente">
      <p>
        <strong>Guarde offline as chaves da plataforma.</strong> Elas foram geradas na instalação desta stack e só existem
        no <Mono>deploy/.env</Mono>. Os hosts confiam nelas para ações, políticas e atualizações automáticas: sem elas, uma
        reinstalação não consegue mais assinar para os hosts já instalados.
        {keys.last_acknowledgement ? ' As chaves mudaram desde a última confirmação.' : ''}
      </p>
      <BackupConfirmation onDone={onDone} />
    </div>
  );
}

function KeysTable({ keys }: { keys: PlatformKeys }) {
  return (
    <div className="table-wrap" role="region" aria-label="Chaves de assinatura" tabIndex={0}>
      <CardTable className="table table-compact">
        <caption className="sr-only">Chaves de assinatura da plataforma (somente dados públicos)</caption>
        <thead>
          <tr>
            <th scope="col">Finalidade</th>
            <th scope="col">Papel</th>
            <th scope="col">Key ID</th>
            <th scope="col">Impressão digital (SHA-256)</th>
            <th scope="col">Criada em</th>
            <th scope="col">Onde fica</th>
          </tr>
        </thead>
        <tbody>
          {keys.keys.map((k) => (
            <tr key={`${k.purpose}-${k.key_id}`}>
              <td title={k.purpose_text}>{PURPOSE_LABEL[k.purpose] ?? k.purpose}</td>
              <td>
                <Badge tone={k.role === 'current' ? 'success' : 'neutral'}>{ROLE_LABEL[k.role] ?? k.role}</Badge>
              </td>
              <td>
                <Mono>{k.key_id}</Mono>
              </td>
              <td>
                <Mono title={k.fingerprint}>{shortFingerprint(k.fingerprint)}…</Mono>
              </td>
              <td>{k.created_at ?? <span className="muted">—</span>}</td>
              <td className="small">{k.location}</td>
            </tr>
          ))}
        </tbody>
      </CardTable>
    </div>
  );
}

/** "Chaves da plataforma": the signer's public keys and the offline-backup confirmation. */
export function PlatformKeysCard({ state }: { state: AsyncState<PlatformKeys> }) {
  return (
    <Card title="Chaves da plataforma" className="platform-keys">
      <p className="muted small">
        Somente dados públicos: a chave privada nunca passa pela API nem pelo navegador. Rotação: provisione a próxima chave
        (reserva) com <Mono>--reconfigure</Mono> nos hosts antes de trocá-la no assinador (docs/features/updates.md §6).
      </p>
      <Loadable state={state}>
        {(k) => (
          <div className="stack">
            {k.problems.length ? (
              <ul className="install-gaps" aria-label="Problemas das chaves">
                {k.problems.map((p) => (
                  <li key={p}>
                    <Badge tone="warning">Atenção</Badge> {p}
                  </li>
                ))}
              </ul>
            ) : null}
            {k.keys.length ? <KeysTable keys={k} /> : <p className="muted">O assinador ainda não exportou as chaves públicas.</p>}
            <p className="small">
              {k.backup_confirmed && k.acknowledgement ? (
                <>
                  <Badge tone="success">Backup confirmado</Badge> por {k.acknowledgement.acknowledged_by ?? 'usuário removido'} em{' '}
                  <Time value={k.acknowledgement.acknowledged_at} />.
                </>
              ) : (
                <>
                  <Badge tone="warning">Backup offline não confirmado</Badge> (confirme no aviso do topo desta página)
                </>
              )}{' '}
              {k.exported_at ? (
                <span className="muted">
                  Exportadas pelo assinador em <Time value={k.exported_at} />.
                </span>
              ) : null}
            </p>
          </div>
        )}
      </Loadable>
    </Card>
  );
}
