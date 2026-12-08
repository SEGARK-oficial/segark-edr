import { useEffect, useRef, useState } from 'react';
import { Link, useLocation, useParams, useSearchParams } from 'react-router';
import { isApiError } from '../../api/client';
import { consoleApi } from '../../api/console';
import { useAuth } from '../../auth/AuthContext';
import { HealthBadge, ResponderNotice } from '../../components/health';
import { ContextLink } from '../../components/ContextLink';
import { DeleteItem } from '../../components/DeleteItem';
import { Modal } from '../../components/Modal';
import { Icon } from '../../components/icons';
import { Tabs, type TabDef } from '../../components/Tabs';
import {
  Badge,
  Breadcrumbs,
  Button,
  DeviceStateBadge,
  IconButton,
  IsolationBadge,
  Loadable,
  OnlineBadge,
  PageHeader,
  SeverityBadge,
  Time,
} from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { EffectivePoliciesPanel } from '../policies/EffectivePolicies';
import { usePageTitle } from '../../hooks/usePageTitle';
import { MIN_POLL_MS, usePolling } from '../../hooks/usePolling';
import { capabilities, deviceOs } from '../../lib/deviceOs';
import { formatNumber } from '../../lib/format';
import { deviceHref } from '../../lib/routes';
import { ActionLauncher } from './ActionLauncher';
import { CollectedFilesCard } from './CollectedFilesCard';
import { IsolationEnforcement, isolationEnforcedByAgent } from './IsolationEnforcement';
import './device.css';
import { DeviceQuickActions, DeviceSummaryCard, ReleaseIsolationButton } from './DeviceOverview';
import { DeviceUpdateCard } from './DeviceUpdateCard';
import { MaintenanceTokenCard } from './MaintenanceTokenCard';
import { DeviceIdentityCard, IdentityBadge } from './DeviceIdentityCard';
import {
  DeviceActionsCard,
  DeviceAdminCard,
  DevicePolicyCard,
  DeviceTimelineCard,
} from './DeviceSections';
import {
  DeviceDetectionsTab,
  DeviceHealthCard,
  DeviceProcessesTab,
  LiveResponseButton,
} from './DeviceTabs';
import { DeviceFimTab } from './DeviceFimTab';
import { DeviceHostControlsTab } from './DeviceHostControlsTab';
import { ContainersIsolatedBadge, DeviceContainersTab } from './ContainerIsolation';
import { DeviceContainersCard } from './DeviceContainersCard';
import { DeviceUsersTab, LastUser } from './DeviceUsers';
import { DeviceBehaviorCard } from './DeviceBehaviorCard';
import { SilencedNotice } from './SilencedNotice';

type TabKey = 'overview' | 'detections' | 'events' | 'processes' | 'users' | 'containers' | 'integrity' | 'policies' | 'controls' | 'actions' | 'files' | 'diagnostics' | 'admin';

export function DeviceDetailPage() {
  const { id = '' } = useParams();
  const auth = useAuth();
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const device = useAsync((signal) => consoleApi.device(id, signal), [id]);
  const [actionsVersion, setActionsVersion] = useState(0);
  const [advancedActions, setAdvancedActions] = useState(false);
  const actionMenu = useRef<HTMLDetailsElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const focusDiagnostics = useRef(false);
  const actionCreated = () => {
    setActionsVersion((v) => v + 1);
    device.reload();
  };
  // The action menu closes on a click or a focus that lands outside it, like any menu.
  useEffect(() => {
    const close = (event: Event) => {
      const menu = actionMenu.current;
      if (menu?.open && event.target instanceof Node && !menu.contains(event.target)) menu.open = false;
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('focusin', close);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('focusin', close);
    };
  }, []);
  usePageTitle(device.data ? device.data.hostname : 'Dispositivo');
  // While the agent has not confirmed an isolation or a release, the page asks again by itself: the
  // operator who just isolated a host should not have to press "Atualizar" to learn it took effect.
  const isolation = device.data?.isolation_state;
  usePolling(device.reload, MIN_POLL_MS, isolation === 'isolation_pending' || isolation === 'release_pending');
  const requested = params.get('tab');
  useEffect(() => {
    if (requested === 'diagnostics' && focusDiagnostics.current) {
      focusDiagnostics.current = false;
      panel.current?.focus();
    }
  }, [requested]);
  const setTab = (next: TabKey) => setParams(next === 'overview' ? {} : { tab: next }, { state });
  const inventory = { label: 'Dispositivos', to: '/devices' };

  return (
    <div className="device-detail">
      {!device.data || isApiError(device.error, 403) || isApiError(device.error, 404)
        ? <Breadcrumbs items={[inventory, { label: 'Dispositivo' }]} /> : null}
      <Loadable state={device} loadingText="Carregando o dispositivo…" skeleton="page">
        {(d) => {
          const open = d.open_alerts;
          const os = deviceOs(d);
          const caps = capabilities(os);
          const tabs: TabDef<TabKey>[] = [
            { key: 'overview', label: 'Visão geral' },
            {
              key: 'detections',
              label: (
                <>
                  Detecções{open?.count ? <span className="tab-count">{formatNumber(open.count)}</span> : null}
                </>
              ),
            },
            { key: 'events', label: 'Eventos' },
            { key: 'processes', label: 'Processos' },
            { key: 'users', label: 'Usuários' },
            // Containers exist on the Linux sensor only: the inventory and the isolation of one container. Like the
            // container sections elsewhere, the tab appears only on hosts that run containers (telemetry in the last
            // 30 days or one isolated); a direct link to the tab still opens it.
            ...(caps.containers && (d.container_isolation?.container_host !== false || requested === 'containers')
              ? [
                  {
                    key: 'containers' as const,
                    label: (
                      <>
                        Contêineres
                        {d.container_isolation?.isolated_count ? (
                          <span className="tab-count" title="Contêineres isolados">
                            {formatNumber(d.container_isolation.isolated_count)}
                          </span>
                        ) : null}
                      </>
                    ),
                  },
                ]
              : []),
            { key: 'policies', label: 'Políticas' },
            // USB/devices, firewall and disk encryption as the agent reports them (every role; the recovery passwords
            // inside are responder+, revealing one is admin).
            { key: 'controls', label: 'Controles do host' },
            // Operational and admin tools: one quieter group after the investigation tabs (their links are the same).
            // Windows Server FIM (agent crate 24): the tab also explains a workstation's "not applicable".
            ...(caps.fim ? [{ key: 'integrity' as const, label: 'Integridade (FIM)', group: 'Operação' }] : []),
            { key: 'actions', label: 'Histórico de ações', group: caps.fim ? undefined : 'Operação' },
            ...(auth.can('analyst') ? [{ key: 'files' as const, label: 'Arquivos coletados' }] : []),
            { key: 'diagnostics', label: 'Diagnóstico' },
            // Group/tags, block/revoke and the uninstall token: out of the overview (admin only).
            ...(auth.can('admin') ? [{ key: 'admin' as const, label: 'Administração' }] : []),
          ];
          const section = tabs.find(({ key }) => key === requested) ?? tabs[0];
          const tab = section.key;
          const hostname = d.hostname || d.id;
          return (
            <>
              <PageHeader
                title={hostname}
                icon="devices"
                breadcrumbs={[inventory, { label: hostname, to: deviceHref(d.id) }, { label: tab === 'detections' ? 'Detecções' : section.label }]}
                backTo="/devices"
                meta={
                  <>
                    {tab !== 'overview' && tab !== 'diagnostics' ? <HealthBadge health={d.health} compact os={os} /> : null}
                    {d.state !== 'active' ? <DeviceStateBadge state={d.state} /> : null}
                    <OnlineBadge online={d.online} />
                    {d.isolation_state !== 'not_isolated' ? <IsolationBadge state={d.isolation_state} /> : null}
                    <ContainersIsolatedBadge device={d} />
                    {d.possible_clone_of ? <Badge tone="warning">possível clone</Badge> : null}
                    <IdentityBadge identity={d.identity} />
                    <LastUser user={d.last_user} />
                  </>
                }
                actions={
                  <>
                    {auth.can('responder') ? (
                      <details ref={actionMenu} className="device-action-menu"
                        onKeyDown={(event) => {
                          if (event.key === 'Escape' && actionMenu.current?.open) {
                            actionMenu.current.open = false;
                            actionMenu.current.querySelector('summary')?.focus();
                          }
                        }}>
                        <summary className="btn btn-primary">Ações do dispositivo <Icon name="chevronDown" /></summary>
                        <div className="device-action-options">
                          <DeviceQuickActions device={d} onCreated={actionCreated} />
                          <LiveResponseButton device={d} />
                          <ResponderNotice health={d.health} os={os} />
                          <Button onClick={() => setAdvancedActions(true)}>Outras ações</Button>
                        </div>
                      </details>
                    ) : null}
                    {auth.can('analyst') ? (
                      <ContextLink className="btn btn-ghost" to={`/investigation?device_id=${encodeURIComponent(d.id)}`}>
                        Buscar eventos
                      </ContextLink>
                    ) : null}
                    <DeleteItem
                      kind="device"
                      id={d.id}
                      name={hostname}
                      deviceLive={d.state === 'active' || d.state === 'blocked'}
                    />
                    <IconButton icon="refresh" label="Atualizar o dispositivo" onClick={device.reload} />
                  </>
                }
              />
              <SilencedNotice device={d} />
              {d.isolation_state === 'isolated' ? (
                <div className="state state-error state-with-icon" role="status">
                  <Icon name="lock" className="state-icon" />
                  <div className="state-body">
                    {isolationEnforcedByAgent(d.status) ? (
                      <>
                        <strong>Host isolado da rede</strong>, confirmado pelo agente desde{' '}
                        <Time value={d.isolation_changed_at} />.
                      </>
                    ) : (
                      <>
                        <strong>Isolamento pedido</strong> (ação confirmada em <Time value={d.isolation_changed_at} />), mas o
                        agente não reporta imposição agora.
                      </>
                    )}
                    <IsolationEnforcement status={d.status} />
                  </div>
                  {auth.can('responder') ? (
                    <div className="state-actions">
                      <ReleaseIsolationButton device={d} onCreated={actionCreated} />
                    </div>
                  ) : null}
                </div>
              ) : null}
              {open?.top ? (
                <div className={`top-detection spine-${open.top.severity}`} role="status">
                  <span className="muted small">Detecção aberta mais grave</span>
                  <SeverityBadge severity={open.top.severity} />
                  <ContextLink to={`/alerts/${encodeURIComponent(open.top.id)}`}>{open.top.title}</ContextLink>
                  <span className="muted small">
                    <Time value={open.top.last_seen} />
                  </span>
                  {open.count > 1 ? (
                    <Link className="btn-link" to={`/alerts?device_id=${encodeURIComponent(d.id)}`}>
                      e mais {formatNumber(open.count - 1)}
                    </Link>
                  ) : null}
                </div>
              ) : null}
              {d.isolation_state === 'isolation_pending' || d.isolation_state === 'release_pending' ? (
                <div className="state state-warning" role="status">
                  {d.isolation_state === 'isolation_pending'
                    ? 'Isolamento solicitado, mas ainda NÃO confirmado pelo agente. O host pode continuar com rede até a confirmação.'
                    : 'Liberação solicitada, mas ainda NÃO confirmada pelo agente. O host continua isolado até a confirmação.'}{' '}
                  Desde <Time value={d.isolation_changed_at} />.
                </div>
              ) : null}
              {d.superseded_by ? (
                <div className="state state-info" role="status">
                  Este registro foi substituído: o host se registrou de novo (reinstalação) e este registro não recebe
                  mais comandos nem sessões de Live Response.{' '}
                  <Link to={`/devices/${d.superseded_by}`}>Ver o registro atual</Link>.
                </div>
              ) : null}
              <Tabs tabs={tabs} current={tab} onChange={setTab} label="Seções do dispositivo" panelRef={panel}>
                {tab === 'overview' ? (
                  <>
                    <DeviceSummaryCard device={d} onDiagnostics={() => {
                      focusDiagnostics.current = true;
                      setTab('diagnostics');
                    }} />
                    {/* Only on a host that runs containers (telemetry in 30 days or one isolated), like the tab. */}
                    {caps.containers && d.container_isolation?.container_host === true ? <DeviceContainersCard device={d} /> : null}
                  </>
                ) : null}
                {tab === 'diagnostics' ? (
                  <>
                    <DeviceHealthCard device={d} />
                    <DeviceUpdateCard
                      update={d.update}
                      os={os}
                      deviceId={d.id}
                      active={d.state === 'active'}
                      onRequested={() => setActionsVersion((v) => v + 1)}
                    />
                    <DeviceIdentityCard device={d} onChange={(updated) => device.setData((cur) => ({ ...cur, ...updated }))} />
                  </>
                ) : null}
                {tab === 'admin' && auth.can('admin') ? (
                  <>
                    <DeviceAdminCard key={d.id} device={d} onChange={(updated) => device.setData((cur) => ({ ...cur, ...updated }))} />
                    {/* Agent contract §15: the token for `sensor-installer uninstall --token`. */}
                    <MaintenanceTokenCard
                      key={`mt-${d.id}`}
                      deviceId={d.id}
                      hostname={d.hostname}
                      active={d.state === 'active'}
                      currentUserId={auth.user?.id ?? null}
                      windows={caps.maintenancePurpose === 'maintenance'}
                      supportsPasswordReset={(d.status?.capabilities as Record<string, unknown> | undefined)?.schema === '1' && (d.status?.capabilities as Record<string, unknown> | undefined)?.tamperPasswordReset === 'true'}
                    />
                  </>
                ) : null}
                {tab === 'detections' ? <DeviceDetectionsTab deviceId={d.id} /> : null}
                {tab === 'events' ? (
                  <>
                    <DeviceTimelineCard deviceId={d.id} />
                    {/* Motor comportamental em sombra (agent contract comportamental.md): observations, never alerts. */}
                    {os === 'linux' || d.status?.behavior ? <DeviceBehaviorCard deviceId={d.id} /> : null}
                    {auth.can('analyst') ? (
                      <p>
                        <ContextLink to={`/investigation?device_id=${encodeURIComponent(d.id)}`}>Buscar os eventos deste dispositivo no Data Lake</ContextLink>
                      </p>
                    ) : null}
                  </>
                ) : null}
                {tab === 'processes' ? <DeviceProcessesTab deviceId={d.id} /> : null}
                {tab === 'users' ? <DeviceUsersTab deviceId={d.id} /> : null}
                {tab === 'containers' && caps.containers ? <DeviceContainersTab device={d} onChanged={actionCreated} /> : null}
                {tab === 'integrity' && caps.fim ? <DeviceFimTab deviceId={d.id} /> : null}
                {tab === 'policies' ? (
                  <>
                    <EffectivePoliciesPanel deviceId={d.id} />
                    <DevicePolicyCard deviceId={d.id} />
                  </>
                ) : null}
                {tab === 'controls' ? <DeviceHostControlsTab device={d} /> : null}
                {tab === 'files' ? <CollectedFilesCard deviceId={d.id} version={actionsVersion} /> : null}
                {tab === 'actions' ? <DeviceActionsCard deviceId={d.id} version={actionsVersion} /> : null}
              </Tabs>
              {advancedActions ? (
                <Modal title={`Outras ações em ${d.hostname || d.id}`} onClose={() => {
                  setAdvancedActions(false);
                  if (actionMenu.current) {
                    actionMenu.current.open = false;
                    actionMenu.current.querySelector('summary')?.focus();
                  }
                }}>
                  <ActionLauncher device={d} onCreated={actionCreated} inDeviceMenu />
                  <Button onClick={() => { setAdvancedActions(false); actionMenu.current?.querySelector('summary')?.focus(); }}>Fechar</Button>
                </Modal>
              ) : null}
            </>
          );
        }}
      </Loadable>
    </div>
  );
}
