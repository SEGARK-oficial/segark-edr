import { Suspense } from 'react';
import { Outlet, useLocation, useMatch, useNavigate, useOutletContext, useSearchParams } from 'react-router';
import { caseHref } from '../../api/cases';
import type { Role } from '../../api/types';
import type { TerminalState } from '../../api/liveResponse';
import { useAuth } from '../../auth/AuthContext';
import { Icon } from '../../components/icons';
import { AccessDenied } from '../../components/RoleGate';
import { Tabs, type TabDef } from '../../components/Tabs';
import { Field, Loading, PageHeader, Select } from '../../components/ui';
import { usePageTitle } from '../../hooks/usePageTitle';
import { shortId } from '../../lib/format';
import { ROLE_LABEL } from '../../lib/labels';
import { AUDIT_PATH, LOGS_LABEL, RESPONSE_PATH, logsHref, type LogsTab } from '../../lib/routes';
import { ActionsLog } from '../actions/ActionsLog';
import { TERMINAL_STATE_LABEL } from '../response/labels';
import { SessionsHistory } from '../response/SessionsHistory';
import '../response/liveResponse.css';
import '../response/liveResponse-theme.css';

const SESSION_STATES = Object.keys(TERMINAL_STATE_LABEL) as TerminalState[];

/** "Sessões de Live Response": every session of the tenant (who, device, start/end, duration, transcript). */
function SessionsLog() {
  const [params, setParams] = useSearchParams();
  const location = useLocation();
  const state = params.get('state') ?? '';
  const deviceId = params.get('device_id') ?? '';
  const update = (patch: Record<string, string>) => {
    const next = new URLSearchParams(params);
    for (const [k, v] of Object.entries(patch)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { state: location.state });
  };
  return (
    <>
      <p className="muted">
        Sessões de terminal abertas a partir da página de cada dispositivo. A transcrição fica disponível para quem abriu a
        sessão e para os administradores.
      </p>
      <SessionsHistory
        key={`${deviceId}|${state}`}
        title="Sessões de Live Response"
        deviceId={deviceId || undefined}
        state={state || undefined}
        showDevice
        limit={25}
        toolbar={
          <div className="filters filters-plain" role="group" aria-label="Filtros das sessões">
            <Field label="Estado da sessão">
              <Select value={state} onChange={(e) => update({ state: e.target.value })}>
                <option value="">Todos</option>
                {SESSION_STATES.map((s) => (
                  <option key={s} value={s}>
                    {TERMINAL_STATE_LABEL[s]}
                  </option>
                ))}
              </Select>
            </Field>
            {deviceId ? (
              <span className="chip">
                Dispositivo: {shortId(deviceId)}
                <button
                  type="button"
                  className="chip-remove"
                  aria-label="Remover o filtro de dispositivo"
                  onClick={() => update({ device_id: '' })}
                >
                  <Icon name="close" size={12} />
                </button>
              </span>
            ) : null}
          </div>
        }
      />
    </>
  );
}

const LOG_TABS: { key: LogsTab; label: string; min?: Role }[] = [
  { key: 'audit', label: 'Trilha de auditoria', min: 'admin' },
  { key: 'actions', label: 'Ações remotas' },
  { key: 'sessions', label: 'Sessões de Live Response', min: 'responder' },
];

/** The three logs share one workspace. Each tab retains its existing address and required role. */
export function LogsPage() {
  usePageTitle(LOGS_LABEL);
  const auth = useAuth();
  const location = useLocation();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const audit = useMatch(AUDIT_PATH) !== null;
  const key: LogsTab = audit ? 'audit' : params.get('tab') === 'sessions' ? 'sessions' : 'actions';
  const current = LOG_TABS.find((tab) => tab.key === key)!;
  const tabs: TabDef<LogsTab>[] = LOG_TABS.filter((tab) => !tab.min || auth.can(tab.min));
  if (current.min && !auth.can(current.min)) {
    return <AccessDenied requirement={`o papel ${ROLE_LABEL[current.min]} ou superior`} />;
  }
  const caseId = !audit && auth.can('analyst') ? params.get('case_id') : null;
  const backTo = caseId ? `${caseHref(caseId)}?tab=response` : location.state?.returnTo ? undefined : false;
  const changeTab = (next: LogsTab) => {
    const filters = audit || next === 'audit' ? {} : {
      device_id: params.get('device_id'),
      case_id: params.get('case_id'),
    };
    navigate(logsHref(next, filters), { state: location.state });
  };

  return (
    <>
      <PageHeader
        title={LOGS_LABEL}
        icon="audit"
        breadcrumbs={[{ label: LOGS_LABEL, to: auth.can('admin') ? AUDIT_PATH : RESPONSE_PATH }, { label: current.label }]}
        backTo={backTo}
      />
      <Tabs tabs={tabs} current={key} onChange={changeTab} label="Auditoria e histórico">
        <Suspense fallback={<Loading text="Carregando o histórico…" />}>
          <Outlet context={key} />
        </Suspense>
      </Tabs>
    </>
  );
}

export function ResponseLog() {
  const tab = useOutletContext<LogsTab>();
  return tab === 'sessions' ? <SessionsLog /> : <ActionsLog />;
}
