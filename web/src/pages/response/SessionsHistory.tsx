import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { liveResponseApi, type TerminalSession, type TranscriptFormat } from '../../api/liveResponse';
import { ActionStateBadge, Badge, Card, InlineError, Loadable, OffsetPager, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatBytes } from '../../lib/format';
import { actionHref, deviceHref } from '../../lib/routes';
import { TERMINAL_STATE_LABEL, TERMINAL_STATE_TONE, closeReasonLabel, sessionDuration } from './labels';
import { CardTable } from '../../components/CardTable';

export function TerminalStateBadge({ state }: { state: TerminalSession['state'] }) {
  return <Badge tone={TERMINAL_STATE_TONE[state] ?? 'neutral'}>{TERMINAL_STATE_LABEL[state] ?? state}</Badge>;
}

/** Transcript download buttons (text and JSONL) for a session the user may read. */
export function TranscriptButtons({ session, small = true }: { session: TerminalSession; small?: boolean }) {
  const [busy, setBusy] = useState<TranscriptFormat | null>(null);
  const [error, setError] = useState<unknown>(null);
  if (!session.can_download_transcript) return null;
  const download = async (format: TranscriptFormat) => {
    setBusy(format);
    setError(null);
    try {
      await liveResponseApi.downloadTranscript(session.id, format);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(null);
    }
  };
  const cls = `btn ${small ? 'btn-small' : ''}`;
  return (
    <span className="lr-transcript">
      <button type="button" className={cls} disabled={busy !== null} onClick={() => void download('text')}>
        Baixar transcrição (.txt)
      </button>
      <button type="button" className={cls} disabled={busy !== null} onClick={() => void download('jsonl')}>
        Baixar transcrição (.jsonl)
      </button>
      <InlineError error={error} />
    </span>
  );
}

/** Sessions of one device, or of every device when `deviceId` is omitted; `state` narrows by state.
 * `version` forces a reload; `showDevice` adds the device column (default: when listing every device). */
export function SessionsHistory({
  deviceId,
  state,
  title,
  version = 0,
  limit = 10,
  showDevice = !deviceId,
  toolbar,
}: {
  deviceId?: string;
  state?: string;
  title: string;
  version?: number;
  limit?: number;
  showDevice?: boolean;
  toolbar?: ReactNode;
}) {
  const [offset, setOffset] = useState(0);
  const list = useAsync(
    (signal) =>
      // One device's own page uses its endpoint (404 for another tenant's device); the log filters the full list.
      deviceId && !state && !showDevice
        ? liveResponseApi.listForDevice(deviceId, { limit, offset }, signal)
        : liveResponseApi.list({ device_id: deviceId || undefined, state: state || undefined, limit, offset }, signal),
    [deviceId, state, showDevice, offset, version, limit],
  );
  return (
    <Card title={title} actions={<button type="button" className="btn btn-small" onClick={list.reload}>Atualizar</button>}>
      {toolbar}
      <Loadable
        skeleton="table"
        state={list}
        isEmpty={(d) => d.items.length === 0}
        empty={state || (deviceId && showDevice) ? 'Nenhuma sessão com estes filtros.' : 'Nenhuma sessão de Live Response registrada.'}
      >
        {(data) => (
          <>
            <div className="table-wrap">
              <CardTable className="table table-compact">
                <caption className="sr-only">Sessões de Live Response</caption>
                <thead>
                  <tr>
                    <th scope="col">Início</th>
                    <th scope="col">Fim</th>
                    {showDevice ? <th scope="col">Dispositivo</th> : null}
                    <th scope="col">Operador</th>
                    <th scope="col">Finalidade</th>
                    <th scope="col">Estado</th>
                    <th scope="col">Duração</th>
                    <th scope="col">Motivo do fim</th>
                    <th scope="col">Tráfego</th>
                    <th scope="col">Ação</th>
                    <th scope="col">Transcrição</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((s) => (
                    <tr key={s.id}>
                      <td>
                        <Time value={s.created_at} />
                      </td>
                      <td>{s.closed_at ? <Time value={s.closed_at} /> : <span className="muted">—</span>}</td>
                      {showDevice ? (
                        <td>
                          <Link to={deviceHref(s.device_id)}>{s.device_hostname ?? s.device_id}</Link>
                        </td>
                      ) : null}
                      <td>{s.operator_username ?? <span className="muted">—</span>}</td>
                      <td className="lr-purpose">{s.purpose}</td>
                      <td>
                        <TerminalStateBadge state={s.state} />
                      </td>
                      <td>{sessionDuration(s)}</td>
                      <td>{closeReasonLabel(s.close_reason)}</td>
                      <td title="Recebido do agente / enviado ao agente">
                        {formatBytes(s.bytes_from_agent)} / {formatBytes(s.bytes_to_agent)}
                      </td>
                      <td>
                        {s.action_id ? (
                          <>
                            <Link to={actionHref(s.action_id)}>Ver ação</Link>{' '}
                            {s.action_state ? <ActionStateBadge state={s.action_state} /> : null}
                          </>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td>{s.can_download_transcript ? <TranscriptButtons session={s} /> : <span className="muted">—</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            </div>
            <OffsetPager total={data.total} limit={limit} offset={offset} onChange={setOffset} />
          </>
        )}
      </Loadable>
    </Card>
  );
}
