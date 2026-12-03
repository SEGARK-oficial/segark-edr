import { useState } from 'react';
import { Link, useParams } from 'react-router';
import { consoleApi } from '../../api/console';
import { liveResponseApi } from '../../api/liveResponse';
import { useAuth } from '../../auth/AuthContext';
import { ResponderNotice } from '../../components/health';
import { deviceOs } from '../../lib/deviceOs';
import { Breadcrumbs, DeviceStateBadge, IsolationBadge, Loadable, OnlineBadge, PageHeader } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { deviceHref, logsHref } from '../../lib/routes';
import './liveResponse.css';
import './liveResponse-theme.css';
import { QuarantineCard } from './QuarantineCard';
import { ResponseActionsPanel } from './ResponseActionsPanel';
import { useTerminalHandoff } from './TerminalLaunch';
import { SessionConsole } from './SessionConsole';
import { SessionsHistory } from './SessionsHistory';

function DeviceConsole({ deviceId }: { deviceId: string }) {
  const auth = useAuth();
  const device = useAsync((signal) => consoleApi.device(deviceId, signal), [deviceId]);
  const status = useAsync((signal) => liveResponseApi.status(signal), []);
  const [version, setVersion] = useState(0);
  usePageTitle(device.data ? `Live Response · ${device.data.hostname}` : 'Live Response');

  return (
    <>
      {!device.data ? <Breadcrumbs items={[{ label: 'Dispositivos', to: '/devices' }, { label: 'Dispositivo', to: deviceHref(deviceId) }, { label: 'Live Response' }]} /> : null}
      <Loadable state={device} loadingText="Carregando o dispositivo…">
        {(d) => (
          <>
            <PageHeader
              title={`Live Response · ${d.hostname || d.id}`}
              breadcrumbs={[
                { label: 'Dispositivos', to: '/devices' },
                { label: d.hostname || d.id, to: deviceHref(d.id) },
                { label: 'Live Response' },
              ]}
              subtitle={
                <span className="badge-row">
                  <DeviceStateBadge state={d.state} />
                  <OnlineBadge online={d.online} />
                  <IsolationBadge state={d.isolation_state} />
                </span>
              }
              actions={<Link className="btn btn-ghost" to={logsHref('sessions')}>Todas as sessões</Link>}
            />
            {/* Agent contract §13.3: a notice, never a block (the agent fails the session with a clear reason). */}
            <ResponderNotice health={d.health} os={deviceOs(d)} />
            <Loadable state={status} loadingText="Verificando a disponibilidade…">
              {(s) => (
                <div className="lr-section">
                  <SessionConsole key={d.id} device={d} status={s} onChanged={() => setVersion((v) => v + 1)} />
                </div>
              )}
            </Loadable>
            <div className="grid grid-2">
              <ResponseActionsPanel device={d} onCreated={device.reload} />
              {auth.can('analyst') ? <QuarantineCard deviceId={d.id} /> : null}
            </div>
            <SessionsHistory deviceId={d.id} title="Sessões deste dispositivo" version={version} />
          </>
        )}
      </Loadable>
    </>
  );
}

/** Live Response: terminal to the device and response actions (docs/features/live-response.md). Reached only
 * from the device (`/devices/:id/live-response`); the history of every session is a tab of "Resposta". */
export function LiveResponsePage() {
  const { id = '' } = useParams();
  usePageTitle('Live Response');
  return <DeviceConsole deviceId={id} />;
}

const ignoreChange = () => undefined;

export function TerminalWorkspacePage() {
  const { id = '' } = useParams();
  const device = useAsync((signal) => consoleApi.device(id, signal), [id]);
  const status = useAsync((signal) => liveResponseApi.status(signal), []);
  const created = useTerminalHandoff(id, !!device.data && !!status.data);
  usePageTitle(device.data ? `Live Response · ${device.data.hostname}` : 'Live Response');

  return (
    <main className="lr-workspace">
      <header className="lr-workspace-head">
        <div>
          <h1>Live Response</h1>
          {device.data ? <p>{device.data.hostname || id}</p> : null}
        </div>
        <Link to={deviceHref(id)} className="btn">Ir ao dispositivo</Link>
      </header>
      <Loadable state={device} loadingText="Carregando o dispositivo…">
        {(host) => (
          <Loadable state={status} loadingText="Verificando a disponibilidade…">
            {(info) => (
              window.opener || created
                ? <SessionConsole key={id} device={host} status={info} onChanged={ignoreChange} handoff={created} waitingForHandoff />
                : <p className="state state-info">Abra o Live Response pela página do dispositivo.</p>
            )}
          </Loadable>
        )}
      </Loadable>
    </main>
  );
}
