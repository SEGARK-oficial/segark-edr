import { Link } from 'react-router';
import { consoleApi, type DeviceLastUser, type DeviceUser } from '../../api/console';
import { Icon } from '../../components/icons';
import { Badge, Card, EmptyState, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber } from '../../lib/format';
import './device.css';

/**
 * Who was seen logged in on the endpoint (backend `openedr/device_users.py`, docs/features/device-users.md): what the
 * agent's session telemetry reported, with the times. Never a live session list: "sem registro de saída" means the
 * platform saw no logoff, not that the user is there now.
 */

const KIND_LABEL: Record<string, string> = {
  console: 'Console local',
  ssh: 'SSH',
  rdp: 'Área de trabalho remota',
  remote: 'Remoto',
  unknown: 'Não informado',
};

const KIND_HINT: Record<string, string> = {
  console: 'Sessão no próprio equipamento (teclado, tela ou console)',
  ssh: 'Logon aceito pelo sshd',
  rdp: 'Sessão de área de trabalho remota (RDP)',
  remote: 'Sessão vinda de outro host; o registro não diz por qual protocolo',
  unknown: 'A sessão estava desconectada quando foi vista: não há como dizer como foi aberta',
};

const WTS_STATE: Record<string, string> = {
  active: 'ativa',
  connected: 'conectada',
  disconnected: 'desconectada',
  idle: 'ociosa',
  shadow: 'em espelhamento',
  connect_query: 'conectando',
};

export function kindLabel(kind: string | null | undefined): string {
  return KIND_LABEL[kind ?? 'unknown'] ?? KIND_LABEL.unknown;
}

/**
 * The last logged-in user, in one line, for the header of the endpoint and the list: always rendered, and it says so
 * when no logon was ever seen (which is different from "nobody is logged in").
 */
export function LastUser({ user, compact }: { user: DeviceLastUser | null | undefined; compact?: boolean }) {
  const none = 'Nenhum logon deste dispositivo chegou à plataforma até agora';
  if (compact) {
    // A table cell: the account on one line, when it was seen under it.
    if (!user) {
      return (
        <span className="muted" title={none}>
          —
        </span>
      );
    }
    return (
      <div className="cell-stack" title={`Último logon observado pela telemetria de sessão · ${kindLabel(user.kind)}`}>
        <div className="nowrap truncate-sm">{user.display}</div>
        <div className="cell-sub">
          <Time value={user.seen_at} />
        </div>
      </div>
    );
  }
  if (!user) {
    return (
      <span className="last-user is-empty" title={none}>
        <Icon name="users" size={14} /> nenhum logon observado
      </span>
    );
  }
  return (
    <span className="last-user" title="Observado pela telemetria de sessão do agente: diz quem entrou por último, não quem está logado agora">
      <Icon name="users" size={14} /> <strong>{user.display}</strong>
      <span className="muted">
        {' '}
        · {kindLabel(user.kind)} · observado <Time value={user.seen_at} /> · telemetria de sessão
      </span>
    </span>
  );
}

function Session({ user: u }: { user: DeviceUser }) {
  if (u.session === 'unknown') {
    return (
      <span className="muted" title="Esta fonte relata só o logon: não há registro de saída para comparar">
        —
      </span>
    );
  }
  if (u.session === 'closed') {
    return (
      <span className="muted">
        encerrada{u.last_logoff_at ? <> em <Time value={u.last_logoff_at} /></> : null}
      </span>
    );
  }
  if (u.source === 'wts') {
    return (
      <Badge tone={u.session_state === 'active' ? 'success' : 'neutral'} title="Estado da sessão na última vez em que o agente a viu">
        {WTS_STATE[u.session_state] ?? u.session_state}
      </Badge>
    );
  }
  return (
    <Badge tone="neutral" title="A plataforma não viu o registro de saída desta sessão. Não quer dizer que o usuário esteja logado agora.">
      sem registro de saída
    </Badge>
  );
}

const EMPTY: Record<string, string> = {
  linux:
    'O agente relata as sessões registradas no utmp/wtmp e os logons aceitos pelo sshd. Em distribuições sem utmp só os logons por SSH aparecem, e um servidor em que ninguém entra não tem o que mostrar.',
  windows:
    'O agente lê as sessões interativas e de área de trabalho remota a cada hora (consulta agendada windows_logged_in_users). O primeiro resultado pode levar até uma hora depois da instalação, e nada chega se a consulta estiver desligada na política de coleta de dados.',
};

export function DeviceUsersTab({ deviceId }: { deviceId: string }) {
  const state = useAsync((signal) => consoleApi.deviceUsers(deviceId, signal), [deviceId]);
  return (
    <Card
      title="Usuários vistos neste dispositivo"
      subtitle="O que a telemetria de sessão do agente relatou, do mais recente para o mais antigo. Não é uma lista de sessões ao vivo."
    >
      <Loadable state={state}>
        {(data) =>
          data.items.length === 0 ? (
            <EmptyState icon="users" role="status" title="Nenhum logon observado neste dispositivo">
              {EMPTY[data.os] ?? EMPTY.linux}
            </EmptyState>
          ) : (
            <>
              <div className="table-wrap">
                <table className="table" aria-label="Usuários vistos neste dispositivo">
                  <thead>
                    <tr>
                      <th scope="col">Conta</th>
                      <th scope="col">Tipo de acesso</th>
                      <th scope="col">Origem</th>
                      <th scope="col">Terminal</th>
                      <th scope="col">Última atividade observada</th>
                      <th scope="col">Último logon</th>
                      <th scope="col">Sessão</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.items.map((u, i) => (
                      <tr key={`${u.domain}\\${u.name}`}>
                        <td className="cell-main">
                          <strong>{u.display}</strong>
                          {i === 0 ? (
                            <>
                              {' '}
                              <Badge tone="info">último</Badge>
                            </>
                          ) : null}
                          <div className="cell-sub">
                            {u.account_id ? <>id {u.account_id} · </> : null}
                            <Link to={`/devices?user=${encodeURIComponent(u.display)}`}>outros dispositivos desta conta</Link>
                          </div>
                        </td>
                        <td data-label="Tipo de acesso">
                          <span title={KIND_HINT[u.kind] ?? ''}>{kindLabel(u.kind)}</span>
                        </td>
                        <td data-label="Origem">{u.origin ? <Mono>{u.origin}</Mono> : <span className="muted">—</span>}</td>
                        <td data-label="Terminal">{u.terminal ? <Mono>{u.terminal}</Mono> : <span className="muted">—</span>}</td>
                        <td data-label="Última atividade observada">
                          <Time value={u.last_seen_at} />
                        </td>
                        <td data-label="Último logon">
                          {u.last_logon_at ? (
                            <Time value={u.last_logon_at} />
                          ) : (
                            <span className="muted" title="A sessão já existia quando o agente olhou: o momento do logon não foi visto">
                              não visto
                            </span>
                          )}
                        </td>
                        <td data-label="Sessão">
                          <Session user={u} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="muted small">
                {data.total > data.items.length
                  ? `Mostrando ${formatNumber(data.items.length)} de ${formatNumber(data.total)} contas. `
                  : ''}
                A plataforma guarda as {formatNumber(data.kept)} contas vistas mais recentemente por dispositivo e esquece as que não
                aparecem há {formatNumber(data.retention_days)} dias. Contas de serviço não aparecem: elas não abrem sessão.
              </p>
            </>
          )
        }
      </Loadable>
    </Card>
  );
}
