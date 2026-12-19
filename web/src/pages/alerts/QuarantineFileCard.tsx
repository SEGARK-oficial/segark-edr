/**
 * The file of an antimalware detection (`av_events kind=clean`): the agent does not delete it, it moves it into its
 * encrypted vault (and the original path disappears, which looks like a deletion from the host). This card says where
 * the file is now (in the vault, restored, deleted from the vault), what the platform knows about it, and offers the
 * signed actions while it is in the vault: restore, delete, collect the sample.
 */
import { useState } from 'react';
import { Link } from 'react-router';
import { liveResponseApi } from '../../api/liveResponse';
import type { Action, AlertDetail } from '../../api/types';
import { Card, InlineError, KeyValue, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { actionHref } from '../../lib/routes';
import {
  QuarantineActions,
  QuarantineStateBadge,
  restoredByText,
  VAULT_ONLY_METADATA,
} from '../response/quarantineParts';

/** The quarantine page filtered on one file. */
export const quarantineHref = (deviceId: string, quarantineId: string) =>
  `/quarantine?${new URLSearchParams({ device_id: deviceId, q: quarantineId }).toString()}`;

const RESULT_TEXT: Record<string, string> = {
  container_refused: 'o arquivo está dentro de um contêiner e o agente não mexe nele',
  content_changed: 'o conteúdo mudou entre a varredura e a quarentena',
  file_changed: 'o arquivo foi trocado entre a varredura e a quarentena',
  too_large: 'o arquivo passa do tamanho máximo do cofre (256 MiB)',
};

export function QuarantineFileCard({ alert }: { alert: AlertDetail }) {
  const s = alert.summary ?? {};
  const qid = typeof s.quarantine_id === 'string' ? s.quarantine_id : '';
  const quarantined = s.kind === 'clean' && s.succeeded === 'true' && qid !== '';
  const lookup = useAsync(
    (signal) => liveResponseApi.fleetQuarantine({ device_id: alert.device_id, quarantine_id: qid, days: 365 }, signal),
    [alert.device_id, qid],
    { enabled: quarantined },
  );
  const [requested, setRequested] = useState<Action | null>(null);

  if (s.kind !== 'clean' || alert.source !== 'av') return null;
  if (!quarantined) {
    const result = typeof s.result === 'string' ? s.result : '';
    return (
      <Card title="Arquivo da detecção">
        <p className="state state-warning" role="status">
          O agente não conseguiu pôr o arquivo em quarentena: ele continua no disco
          {result ? ` (${RESULT_TEXT[result] ?? result})` : ''}. Investigue no host e, se for o caso, remova-o pela
          resposta remota.
        </p>
      </Card>
    );
  }
  const item = lookup.data?.items[0];
  return (
    <Card
      title="Arquivo em quarentena"
      actions={
        <Link className="btn btn-small btn-ghost" to={quarantineHref(alert.device_id, qid)}>
          Ver na quarentena
        </Link>
      }
    >
      <p className="muted small">
        O agente não apaga o arquivo detectado: ele o cifra num cofre do host e remove o original do lugar. Enquanto
        estiver no cofre, dá para restaurá-lo ou coletar a amostra.
      </p>
      {lookup.error ? <InlineError error={lookup.error} /> : null}
      <KeyValue
        items={[
          [
            'Situação',
            item ? (
              <span key="st">
                <QuarantineStateBadge state={item.state} />
                {item.state_at ? (
                  <span className="muted">
                    {' '}
                    em <Time value={item.state_at} />
                    {item.state === 'restored' && item.restored_by ? ` ${restoredByText(item.restored_by)}` : ''}
                  </span>
                ) : null}
              </span>
            ) : lookup.loading ? (
              'Consultando…'
            ) : (
              <span key="unk" className="muted">
                Sem registro na janela de um ano (o cofre pode ter descartado o objeto por limite de espaço).
              </span>
            ),
          ],
          ['Caminho original', typeof s.path === 'string' && s.path ? <Mono key="p">{s.path}</Mono> : null],
          ['SHA-256', typeof s.sha256 === 'string' && s.sha256 ? <Mono key="h">{s.sha256}</Mono> : null],
          ['ID na quarentena', <Mono key="q">{qid}</Mono>],
          ['Quarentena em', item ? <Time key="t" value={item.quarantined_at} /> : null],
        ]}
      />
      <p className="field-hint">{VAULT_ONLY_METADATA}</p>
      {requested ? (
        <p role="status">
          Ação enviada. <Link to={actionHref(requested.id)}>Acompanhar a ação</Link>
        </p>
      ) : item ? (
        <QuarantineActions
          item={item}
          onRequested={(a) => {
            setRequested(a);
            lookup.reload();
          }}
          onAllowed={() => lookup.reload()}
        />
      ) : null}
    </Card>
  );
}
