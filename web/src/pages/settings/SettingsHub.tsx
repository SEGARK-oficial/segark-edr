import { ContextLink } from '../../components/ContextLink';
import { Link, useSearchParams } from 'react-router';
import { intelApi } from '../../api/intel';
import { settingsApi, type SettingsResponse, type TenantSettingKey } from '../../api/settings';
import { useAuth } from '../../auth/AuthContext';
import { AdminSections, type AdminSection } from '../../components/AdminSections';
import { Icon } from '../../components/icons';
import { Badge, ErrorBox, Loading, PageHeader } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { logsHref } from '../../lib/routes';
import { SETTING_META } from './catalog';
import { SettingLine, SettingsCategory } from './parts';

export const SETTINGS_PATH = '/settings';
export const SECURITY_SETTINGS_PATH = '/settings/security';

const enabled = (value: boolean) => value ? 'Ativado' : 'Desativado';
const INTEL_LEVEL = ['Desativado', 'Metadados', 'Metadados e amostras automáticas', 'Compartilhamento completo'];

function IntelSharingLine({ enabledHere }: { enabledHere: boolean }) {
  const intel = useAsync((signal) => intelApi.sharing(signal), []);
  return (
    <SettingLine title="Compartilhar inteligência com a SEGARK"
      value={enabledHere ? intel.data ? INTEL_LEVEL[intel.data.level] : intel.error ? 'Indisponível' : '…' : 'Desativado nesta instalação'}
      to="/settings/intelligence" toLabel="Gerenciar compartilhamento" />
  );
}

function SettingsContent({ section, data }: { section: string; data: SettingsResponse }) {
  const auth = useAuth();
  const isAdmin = auth.can('admin');
  const { server, settings } = data;
  const days = server.retention_days;
  const current = (keys: TenantSettingKey[], to?: string) => settings.filter((setting) => keys.includes(setting.key)).map((setting) => {
    const meta = SETTING_META[setting.key];
    return <SettingLine key={setting.key} title={meta.title} value={meta.format(setting.value)} to={to}
      toLabel={to ? 'Abrir segurança da organização' : undefined}
      badges={setting.weaker_than_recommended ? <Badge tone="warning">Abaixo do recomendado</Badge> : null} />;
  });

  switch (section) {
    case 'agents':
      return (
        <SettingsCategory id="agentes" title="Agentes e instalação" summary="Registro de endpoints e distribuição de atualizações."
          actions={isAdmin ? <Link to="/install" className="btn btn-primary">Gerenciar instalação</Link> : undefined}>
          {current(['enrollment_token_max_days'], SECURITY_SETTINGS_PATH)}
          <SettingLine title="Chaves fixadas para TLS" value={server.tls_pins || 'Sem chaves fixadas'} />
          <SettingLine title="Reautenticação por token" value="Desativada por padrão" />
          <SettingLine title="Promoção automática de versões" value={enabled(server.agent_release_auto_promote)} />
          <SettingLine title="Promoção automática de conteúdo" value={enabled(server.content_rings_auto)} />
          <SettingLine title="Pausa de conteúdo por pico de detecções" value={enabled(server.content_rollback_enabled)} />
          <SettingLine title="Proteção contra desinstalação" to="/policies" toLabel="Abrir políticas de proteção" />
          {auth.isPlatformAdmin ? <SettingLine title="Catálogos e anéis de atualização" to="/platform" toLabel="Abrir plataforma" /> : null}
        </SettingsCategory>
      );
    case 'data':
      return (
        <SettingsCategory id="dados" title="Dados e auditoria" summary="Retenção dos registros usados em investigações.">
          <SettingLine title="Telemetria de processos, rede, DNS e arquivos" value={`${days.telemetry} dias`} />
          <SettingLine title="Eventos de detecção, antivírus e IOCs" value={`${days.detections} dias`} />
          <SettingLine title="Integridade de arquivos (FIM)" value={`${days.fim} dias`} />
          <SettingLine title="Alertas e trilha de auditoria" value="Sem expiração" />
          <SettingLine title="Âncoras externas de auditoria" value={`${days.audit_anchor} dias`} />
          {isAdmin ? <SettingLine title="Trilha de auditoria" to={logsHref('audit')} toLabel="Ver trilha de auditoria" /> : null}
        </SettingsCategory>
      );
    case 'integrations':
      return (
        <SettingsCategory id="integracoes" title="Integrações" summary="Controle o acesso a eventos e o compartilhamento de inteligência.">
          {isAdmin ? <SettingLine title="SIEM e contas de serviço" to="/integrations" toLabel="Gerenciar contas de serviço" /> : null}
          <IntelSharingLine enabledHere={server.intel_enabled} />
          <SettingLine title="Reputação na nuvem" value={enabled(server.reputation_enabled)} to="/reputation" toLabel="Abrir reputação de arquivos" />
          <SettingLine title="Veredito da frota"
            value={server.reputation_fleet_verdicts ? `A partir de ${server.reputation_fleet_min_devices} endpoints` : 'Desativado'} />
        </SettingsCategory>
      );
    default:
      return (
        <SettingsCategory id="acesso" title="Segurança da conta" summary="Regras de entrada e sessão no console."
          actions={<ContextLink to={SECURITY_SETTINGS_PATH} className="btn btn-primary">{isAdmin ? 'Ajustar segurança' : 'Ver detalhes'}</ContextLink>}>
          {current(['mfa_min_role', 'session_idle_minutes', 'session_max_hours'])}
          <SettingLine title="Política de senha" value={`${server.password_min_length}+ caracteres · ${server.password_min_classes} tipos`} />
          <SettingLine title="Bloqueio de login" value={`${server.login_max_failures} falhas · ${server.login_lockout_minutes} min`} />
          {isAdmin ? <SettingLine title="Usuários e papéis" to="/users" toLabel="Gerenciar usuários" /> : null}
          <SettingLine title="Minha conta e MFA" to="/account" toLabel="Abrir minha conta" />
        </SettingsCategory>
      );
  }
}

export function SettingsHub() {
  usePageTitle('Configurações');
  const [params] = useSearchParams();
  const state = useAsync((signal) => settingsApi.get(signal), []);
  const weaker = state.data?.settings.filter((setting) => setting.weaker_than_recommended) ?? [];
  const sections: AdminSection[] = [
    { id: 'access', label: 'Acesso ao console', icon: 'lock', attention: weaker.some(({ key }) => key !== 'enrollment_token_max_days') },
    { id: 'agents', label: 'Agentes', icon: 'devices', attention: weaker.some(({ key }) => key === 'enrollment_token_max_days') },
    { id: 'data', label: 'Dados e auditoria', icon: 'audit' },
    { id: 'integrations', label: 'Integrações', icon: 'plug' },
  ];
  const current = sections.find((item) => item.id === params.get('section')) ?? sections[0];

  return (
    <>
      <PageHeader icon="settings" title="Configurações" backTo={current === sections[0] ? false : SETTINGS_PATH}
        breadcrumbs={[{ label: 'Configurações', to: SETTINGS_PATH }, { label: current.label }]} />
      <AdminSections label="Seções de configurações" path={SETTINGS_PATH} sections={sections} active={current.id}>
        {weaker.length ? (
          <div className="settings-callout" role="status">
            <Icon name="warning" size={18} />
            <div>
              <strong>{weaker.length === 1 ? '1 configuração abaixo do recomendado' : `${weaker.length} configurações abaixo do recomendado`}</strong>
              <div>{weaker.map((setting) => SETTING_META[setting.key].title).join(' · ')}</div>
              <Link to={SECURITY_SETTINGS_PATH}>Revisar segurança da organização</Link>
            </div>
          </div>
        ) : null}
        {state.error && !state.data ? <ErrorBox error={state.error} onRetry={state.reload} />
          : !state.data ? <Loading text="Carregando as configurações…" kind="card" />
          : <SettingsContent section={current.id} data={state.data} />}
      </AdminSections>
    </>
  );
}
