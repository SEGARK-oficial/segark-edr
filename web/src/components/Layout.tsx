import { Component, Suspense, useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, Outlet, useLocation } from 'react-router';
import type { Role } from '../api/types';
import { useAuth } from '../auth/AuthContext';
import { BrandLogo, BrandName } from './Brand';
import { ROLE_LABEL } from '../lib/labels';
import { AUDIT_PATH, DEVICE_CONTROL_PATH, ENCRYPTION_PATH, GROUPS_PATH, LOGS_LABEL, POLICY_SETTINGS_PATH, RESPONSE_PATH } from '../lib/routes';
import {
  DENSITY_LABEL,
  DENSITY_PREFS,
  readPref,
  resolveTheme,
  useDensity,
  useTheme,
  writePref,
} from '../lib/theme';
import { GlobalSearch } from './GlobalSearch';
import { Icon, type IconName } from './icons';
import { KeyBackupNotice } from './KeyBackupNotice';
import { LicenseNotice } from './LicenseNotice';
import { ShortcutsDialog, useGlobalShortcuts } from './Shortcuts';
import { IconButton, Loading, Segmented } from './ui';

export interface NavItem {
  to: string;
  label: string;
  icon: IconName;
  min?: Role;
  adminTo?: string;
  platform?: boolean;
  /** One line on what the entry is for (tooltip). */
  description?: string;
  /** Paths that make this entry current; default: `to` and everything below it. */
  match?: (pathname: string) => boolean;
}

export interface NavSection {
  /** null: the top entries, without a heading. */
  label: string | null;
  items: NavItem[];
}

const under = (prefix: string) => (p: string) => p === prefix || p.startsWith(`${prefix}/`);

export const NAV_SECTIONS: NavSection[] = [
  {
    label: 'Operações',
    items: [
      { to: '/', label: 'Visão geral', icon: 'dashboard', match: (p) => p === '/' },
      { to: '/alerts', label: 'Detecções', icon: 'detections' },
      { to: '/cases', label: 'Casos', icon: 'cases', min: 'analyst' },
      { to: '/quarantine', label: 'Quarentena', icon: 'lock', min: 'analyst' },
      {
        to: RESPONSE_PATH,
        adminTo: AUDIT_PATH,
        label: LOGS_LABEL,
        icon: 'audit',
        match: (p) => under(AUDIT_PATH)(p) || under(RESPONSE_PATH)(p),
      },
    ],
  },
  {
    label: 'Investigação',
    items: [
      {
        to: '/investigation/queries',
        label: 'Consultas',
        icon: 'discover',
        min: 'analyst',
        description:
          'Biblioteca de consultas SQL: no data lake (histórico de todos os dispositivos) e no endpoint (agora, nos online).',
        match: under('/investigation/queries'),
      },
      {
        to: '/investigation',
        label: 'Busca de eventos',
        icon: 'datalake',
        min: 'analyst',
        description: 'Busca estruturada e por indicador (IOC) na telemetria guardada pela plataforma.',
        match: (p) => p === '/investigation' || under('/investigation/events')(p),
      },
    ],
  },
  {
    label: 'Endpoints',
    items: [
      { to: '/devices', label: 'Dispositivos', icon: 'devices' },
      { to: GROUPS_PATH, label: 'Grupos', icon: 'target', description: 'Grupos de dispositivos que as políticas usam como alvo.' },
      { to: '/containers', label: 'Contêineres', icon: 'containers' },
      {
        to: '/ai',
        label: 'Governança de IA',
        icon: 'cpu',
        min: 'analyst',
        description: 'O que exige ação nos agentes de IA, o que eles fizeram e as regras que os controlam.',
      },
      { to: '/updates', label: 'Atualizações', icon: 'refresh' },
      { to: '/install', label: 'Implantação', icon: 'install', min: 'admin' },
    ],
  },
  {
    // Like Endpoint and Server in the other consoles: one list per device type, each with its own address.
    label: 'Políticas',
    items: [
      {
        to: '/policies/workstations',
        label: 'Estações de trabalho',
        icon: 'devices',
        description: 'Políticas de desktops e notebooks.',
        match: (p) => under('/policies/workstations')(p),
      },
      {
        to: '/policies/servers',
        label: 'Servidores',
        icon: 'server',
        description: 'Políticas dos hosts que se declaram servidores.',
        match: (p) => under('/policies/servers')(p) || p === POLICY_SETTINGS_PATH,
      },
    ],
  },
  {
    label: 'Proteção',
    items: [
      {
        to: DEVICE_CONTROL_PATH,
        label: 'USB e periféricos',
        icon: 'usb',
        min: 'analyst',
        description: 'Dispositivos USB e periféricos vistos na frota: liberar, somente leitura ou bloquear.',
      },
      {
        to: ENCRYPTION_PATH,
        label: 'Criptografia',
        icon: 'key',
        description: 'Estado do BitLocker e do LUKS na frota e chaves de recuperação.',
      },
      { to: '/reputation', label: 'Reputação', icon: 'reputation', min: 'analyst', description: 'Reputação e listas de permissão e bloqueio de arquivos.' },
    ],
  },
  {
    label: 'Administração',
    items: [
      { to: '/settings', label: 'Configurações', icon: 'settings', min: 'analyst' },
      { to: '/users', label: 'Usuários', icon: 'users', min: 'admin' },
      { to: '/integrations', label: 'Integrações', icon: 'plug', min: 'admin' },
      { to: '/trash', label: 'Excluídos', icon: 'trash', min: 'admin' },
      { to: '/license', label: 'Licença', icon: 'license', min: 'admin' },
      { to: '/platform', label: 'Plataforma', icon: 'platform', platform: true },
    ],
  },
];

/** Every entry, flat. */
export const NAV_ITEMS: NavItem[] = NAV_SECTIONS.flatMap((s) => s.items);

const SIDEBAR_KEY = 'openedr.sidebar';

function isCurrent(item: NavItem, pathname: string): boolean {
  return (item.match ?? under(item.to))(pathname);
}

/** A page chunk that fails to load (new deploy, network) shows a way out instead of a blank page. */
class PageBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  override render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="state state-flex state-error" role="alert">
        <span>
          <strong>Não foi possível abrir esta página.</strong> Se o console acabou de ser atualizado, recarregue a página.
        </span>
        <button type="button" className="btn btn-small" onClick={() => window.location.reload()}>
          Recarregar
        </button>
      </div>
    );
  }
}

function UserMenu() {
  const auth = useAuth();
  const user = auth.user;
  const [open, setOpen] = useState(false);
  const [density, setDensity] = useDensity();
  const panelId = useId();
  const wrap = useRef<HTMLDivElement>(null);
  const location = useLocation();

  useEffect(() => setOpen(false), [location.pathname]);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (wrap.current && !wrap.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  const name = user?.full_name || user?.username || '';
  const initials = name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => w[0]?.toUpperCase())
    .join('');

  return (
    <div className="user-menu" ref={wrap}>
      <button
        type="button"
        className="user-menu-button"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((o) => !o)}
      >
        <span className="avatar" aria-hidden="true">
          {initials || <Icon name="user" />}
        </span>
        <span className="user-menu-name">{name}</span>
        <span className="sr-only">menu do usuário</span>
        <Icon name="chevronDown" />
      </button>
      <div id={panelId} className="user-menu-panel" hidden={!open}>
        <div className="user-menu-head">
          <strong>{name}</strong>
          <span className="muted small">
            {user ? ROLE_LABEL[user.role] ?? user.role : ''}
            {auth.isPlatformAdmin ? ' · admin da plataforma' : ''}
          </span>
        </div>
        <Link to="/account" className="user-menu-item">
          <Icon name="user" /> Minha conta e MFA
        </Link>
        <div className="theme-picker">
          <Segmented
            legend="Densidade das tabelas"
            value={density}
            onChange={setDensity}
            options={DENSITY_PREFS.map((d) => ({ value: d, label: DENSITY_LABEL[d] }))}
          />
        </div>
        <button type="button" className="user-menu-item user-menu-logout" onClick={() => void auth.logout()}>
          <Icon name="logout" /> Sair
        </button>
      </div>
    </div>
  );
}

export function Layout() {
  const auth = useAuth();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState(
    () => readPref(SIDEBAR_KEY, ['collapsed', 'expanded'], 'expanded') === 'collapsed',
  );
  const [mobileOpen, setMobileOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [theme, setTheme] = useTheme();
  const visible = (item: NavItem) => (item.platform ? auth.isPlatformAdmin : !item.min || auth.can(item.min));
  const sections = NAV_SECTIONS.map((s) => ({ ...s, items: s.items.filter(visible) })).filter((s) => s.items.length);

  useEffect(() => setMobileOpen(false), [location.pathname]);

  const toggleCollapsed = useCallback(
    () =>
      setCollapsed((c) => {
        writePref(SIDEBAR_KEY, c ? 'expanded' : 'collapsed');
        return !c;
      }),
    [],
  );
  const shortcuts = useMemo(() => ({ '?': () => setShortcutsOpen(true), '[': toggleCollapsed }), [toggleCollapsed]);
  useGlobalShortcuts(shortcuts);
  const dark = resolveTheme(theme) === 'dark';
  const routePath = location.pathname.replace(/\/+$/, '').toLowerCase();
  const boundaryKey = routePath === AUDIT_PATH || routePath === RESPONSE_PATH ? AUDIT_PATH : location.pathname;

  return (
    <div className={`app${collapsed ? ' sidebar-collapsed' : ''}${mobileOpen ? ' nav-open' : ''}`}>
      <a className="skip-link" href="#conteudo">
        Pular para o conteúdo
      </a>
      <aside className="sidebar" id="barra-lateral">
        <div className="brand">
          <BrandLogo />
          <span className="brand-text">
            <BrandName />
          </span>
        </div>
        <nav aria-label="Navegação principal">
          {sections.map((section) => (
            <div key={section.label ?? 'top'} className="nav-section">
              {section.label ? (
                <div className="nav-heading" aria-hidden={collapsed || undefined}>
                  {section.label}
                </div>
              ) : null}
              <ul aria-label={section.label ?? undefined}>
                {section.items.map((item) => {
                  const current = isCurrent(item, location.pathname);
                  return (
                    <li key={item.to}>
                      <Link
                        to={auth.can('admin') && item.adminTo ? item.adminTo : item.to}
                        className={current ? 'nav-link active' : 'nav-link'}
                        aria-current={current ? 'page' : undefined}
                        title={collapsed ? [item.label, item.description].filter(Boolean).join(' — ') : item.description}
                      >
                        <Icon name={item.icon} />
                        <span className="nav-label">{item.label}</span>
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <button
            type="button"
            className="sidebar-toggle"
            onClick={toggleCollapsed}
            aria-pressed={collapsed}
            aria-keyshortcuts="["
            title={collapsed ? 'Expandir o menu lateral ( [ )' : 'Recolher o menu lateral ( [ )'}
          >
            <Icon name={collapsed ? 'expand' : 'collapse'} />
            <span className="nav-label">Recolher menu</span>
          </button>
        </div>
      </aside>
      <div className="nav-scrim" aria-hidden="true" onClick={() => setMobileOpen(false)} />
      <div className="main-col">
        <header className="topbar">
          <button
            type="button"
            className="btn-icon topbar-menu"
            aria-label="Abrir o menu"
            aria-controls="barra-lateral"
            aria-expanded={mobileOpen}
            onClick={() => setMobileOpen((o) => !o)}
          >
            <Icon name="menu" size={18} />
          </button>
          <GlobalSearch />
          <div className="topbar-right">
            {auth.tenant ? (
              <span className="tenant-chip" title="Tenant (empresa) desta sessão">
                <Icon name="building" size={14} />
                <span className="sr-only">Tenant:</span>
                <span className="tenant-chip-name">{auth.tenant.name}</span>
              </span>
            ) : null}
            <span className="topbar-divider" aria-hidden="true" />
            <IconButton
              icon={dark ? 'sun' : 'moon'}
              label={dark ? 'Usar o tema claro' : 'Usar o tema escuro'}
              onClick={() => setTheme(dark ? 'light' : 'dark')}
            />
            <IconButton
              icon="keyboard"
              label="Atalhos de teclado (?)"
              aria-keyshortcuts="?"
              onClick={() => setShortcutsOpen(true)}
            />
            <UserMenu />
          </div>
        </header>
        <main id="conteudo" tabIndex={-1} className="content">
          {/* Until the platform keys' offline backup is confirmed (the platform page has the full banner). */}
          {auth.isPlatformAdmin && location.pathname !== '/platform' ? <KeyBackupNotice /> : null}
          {auth.can('admin') || auth.isPlatformAdmin ? <LicenseNotice /> : null}
          <PageBoundary key={boundaryKey}>
            <Suspense fallback={<Loading text="Carregando a página…" kind="page" />}>
              <Outlet />
            </Suspense>
          </PageBoundary>
        </main>
      </div>
      {shortcutsOpen ? <ShortcutsDialog onClose={() => setShortcutsOpen(false)} /> : null}
    </div>
  );
}
