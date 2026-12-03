import { ContextLink } from '../../components/ContextLink';
import { useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { consoleApi, type ConsoleDevice } from '../../api/console';
import { searchApi } from '../../api/endpoints';
import { useAuth } from '../../auth/AuthContext';
import { HealthBadge, HealthBreakdown } from '../../components/health';
import { Icon } from '../../components/icons';
import { roleHint } from '../../components/RoleGate';
import { resolveRange } from '../../components/TimeRange';
import { AlertStatusBadge, Card, Field, Loadable, SeverityBadge, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { deviceOs } from '../../lib/deviceOs';
import { formatNumber } from '../../lib/format';
import { liveResponseBlocker } from './liveResponseAccess';
import { processTreeHref, processTreeParams } from '../../lib/routes';
import { DeviceProcessTree } from './DeviceProcessTree';
import { TerminalLaunch } from '../response/TerminalLaunch';
import { CardTable } from '../../components/CardTable';

// ------------------------------------------------------------------ health

export function DeviceHealthCard({ device }: { device: ConsoleDevice }) {
  const health = device.health;
  const state = health?.state ?? 'unknown';
  const os = deviceOs(device);
  return (
    <Card title="Saúde do agente" className={`health-card health-card-${state}`}>
      <p className="health-summary">
        <HealthBadge health={health} compact os={os} />
        {health?.evaluated_at ? <span className="muted small">Avaliado em <Time value={health.evaluated_at} /></span> : null}
      </p>
      <HealthBreakdown health={health} os={os} prioritize />
      <CrashPeers device={device} />
    </Card>
  );
}

/** Agent crash reporting §3: the same panic (binary, version, location) on other hosts of the tenant. */
function CrashPeers({ device }: { device: ConsoleDevice }) {
  const peers = device.crash_peers;
  if (typeof peers !== 'number' || peers < 2) return null;
  const metrics = device.health?.checks?.find((c) => c.key === 'crashes')?.metrics ?? {};
  const where = [metrics.crashComponent, metrics.crashVersion].filter((v) => typeof v === 'string').join(' ');
  return (
    <p className="state state-info" role="status">
      O mesmo pânico{where ? ` (${where})` : ''} é o mais recente em {formatNumber(peers)} dispositivos deste cliente:
      provável defeito do agente, não do host.
    </p>
  );
}

// ------------------------------------------------------------------ detections

export function DeviceDetectionsTab({ deviceId }: { deviceId: string }) {
  const [all, setAll] = useState(false);
  const alerts = useAsync(
    (signal) =>
      consoleApi.alerts({ device_id: deviceId, status: all ? '' : 'new,in_progress', limit: 50 }, signal),
    [deviceId, all],
  );
  return (
    <Card
      title={all ? 'Detecções deste dispositivo' : 'Detecções abertas deste dispositivo'}
      actions={
        <>
          <label className="check">
            <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} />
            Incluir encerradas
          </label>
          <Link className="btn btn-small" to={`/alerts?${all ? 'status=&' : ''}device_id=${encodeURIComponent(deviceId)}`}>
            Abrir na fila de detecções
          </Link>
        </>
      }
    >
      <Loadable skeleton="table" state={alerts} isEmpty={(d) => d.items.length === 0} empty={all ? 'Nenhuma detecção neste dispositivo.' : 'Nenhuma detecção aberta.'}>
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-dense table-spine">
              <caption className="sr-only">Detecções do dispositivo</caption>
              <thead>
                <tr>
                  <th scope="col">Severidade</th>
                  <th scope="col">Detecção</th>
                  <th scope="col">MITRE</th>
                  <th scope="col">Status</th>
                  <th scope="col">Última ocorrência</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((a) => (
                  <tr key={a.id} className={`spine-${a.severity}`}>
                    <td>
                      <SeverityBadge severity={a.severity} />
                    </td>
                    <td className="cell-main">
                      <ContextLink to={`/alerts/${a.id}`}>{a.title || '(sem título)'}</ContextLink>
                      {a.summary?.exe ? <div className="cell-sub mono truncate">{a.summary.exe}</div> : null}
                    </td>
                    <td className="mono">{(a.mitre ?? []).join(', ') || '—'}</td>
                    <td>
                      <AlertStatusBadge status={a.status} />
                    </td>
                    <td>
                      <Time value={a.last_seen} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
            {d.next_cursor ? <p className="muted small">Mostrando as 50 mais recentes; veja todas na fila de detecções.</p> : null}
          </div>
        )}
      </Loadable>
    </Card>
  );
}

// ------------------------------------------------------------------ processes

/** The device's "Processos" tab: the processes started recently and, for one of them (`pid`/`guid` in the
 * address), its tree. Like the competitors, the tree lives in the context of the host, not in a screen apart. */
export function DeviceProcessesTab({ deviceId }: { deviceId: string }) {
  const auth = useAuth();
  const [params, setParams] = useSearchParams();
  const allowed = auth.can('analyst');
  if (!allowed) {
    return (
      <Card title="Processos">
        <p className="muted">{roleHint('analyst')}</p>
      </Card>
    );
  }
  if (params.get('pid') || params.get('guid')) {
    return <DeviceProcessTree deviceId={deviceId} onBack={() => setParams(processTreeParams({}))} />;
  }
  return <RecentProcesses deviceId={deviceId} onOpen={(pid) => setParams(processTreeParams({ pid }))} />;
}

function RecentProcesses({ deviceId, onOpen }: { deviceId: string; onOpen: (pid: string) => void }) {
  const [pid, setPid] = useState('');
  const recent = useAsync(
    (signal) =>
      searchApi.events({ feed: 'process_events', device_id: deviceId, limit: 50, ...resolveRange({ preset: '24h' }) }, signal),
    [deviceId],
  );
  const open = (e: FormEvent) => {
    e.preventDefault();
    if (/^\d+$/.test(pid.trim())) onOpen(pid.trim());
  };
  return (
    <Card
      title="Processos iniciados nas últimas 24 horas"
      actions={
        <form className="inline-form" onSubmit={open} aria-label="Abrir árvore por PID">
          <Field label="PID">
            <input inputMode="numeric" pattern="[0-9]+" value={pid} onChange={(e) => setPid(e.target.value)} required size={8} />
          </Field>
          <button type="submit" className="btn btn-small">
            Abrir árvore
          </button>
        </form>
      }
    >
      <Loadable skeleton="table" state={recent} isEmpty={(d) => d.items.length === 0} empty="Nenhum processo registrado nas últimas 24 horas.">
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-dense">
              <caption className="sr-only">Processos recentes</caption>
              <thead>
                <tr>
                  <th scope="col">Início</th>
                  <th scope="col">PID</th>
                  <th scope="col">Executável e linha de comando</th>
                  <th scope="col">Usuário</th>
                  <th scope="col">
                    <span className="sr-only">Árvore</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((e) => {
                  const c = e.columns ?? {};
                  const p = c.pid ?? '';
                  return (
                    <tr key={e.event_id}>
                      <td>
                        <Time value={e.observed_at} />
                      </td>
                      <td className="mono">{p || '—'}</td>
                      <td className="cell-main">
                        <span className="mono">{c.path || c.exe || c.name || '—'}</span>
                        {c.cmdline ? <div className="cell-sub mono truncate">{c.cmdline}</div> : null}
                      </td>
                      <td>{c.username || c.user || c.uid || '—'}</td>
                      <td>
                        {p ? (
                          <Link to={processTreeHref(deviceId, { pid: p, at: e.observed_at })}>
                            Árvore
                          </Link>
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
    </Card>
  );
}

// ------------------------------------------------------------------ response

/** "Live Response" in the device header: the only way into a session (role responder or above). */
export function LiveResponseButton({ device }: { device: ConsoleDevice }) {
  const auth = useAuth();
  const [launch, setLaunch] = useState(false);
  if (!auth.can('responder')) return null;
  const blocker = liveResponseBlocker(device);
  if (blocker) {
    return (
      <button type="button" className="btn" disabled title={blocker}>
        <Icon name="terminal" /> Live Response
      </button>
    );
  }
  return (
    <>
      <button type="button" className="btn btn-primary" onClick={() => setLaunch(true)}>
        <Icon name="terminal" /> Live Response
      </button>
      {launch ? <TerminalLaunch device={device} onClose={() => setLaunch(false)} /> : null}
    </>
  );
}
