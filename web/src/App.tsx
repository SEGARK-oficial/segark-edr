import { lazy, Suspense, type ComponentType, type ReactNode } from 'react';
import { Navigate, Route, Routes, useLocation, useParams } from 'react-router';
import { AuthProvider, useAuth } from './auth/AuthContext';
import { Layout } from './components/Layout';
import { NoticeProvider } from './components/Notices';
import { RequirePlatformAdmin, RequireRole } from './components/RoleGate';
import { Loading } from './components/ui';
import { aiLegacyTarget } from './lib/aiRoutes';
import { legacyTarget } from './lib/legacyRoutes';
import { ChangePasswordPage } from './pages/auth/ChangePasswordPage';
import { LoginPage } from './pages/auth/LoginPage';
import { MfaEnrollPage } from './pages/auth/MfaEnrollPage';

/** Route-level code splitting: each page is its own chunk, loaded on first visit (Suspense in Layout). */
function page<M extends Record<string, unknown>, K extends keyof M & string>(load: () => Promise<M>, name: K) {
  return lazy(() => load().then((m) => ({ default: m[name] as ComponentType })));
}

const AccountPage = page(() => import('./pages/account/AccountPage'), 'AccountPage');
const ActionDetailPage = page(() => import('./pages/actions/ActionDetailPage'), 'ActionDetailPage');
const IntegrationsPage = page(() => import('./pages/admin/IntegrationsPage'), 'IntegrationsPage');
const InstallPage = page(() => import('./pages/admin/InstallPage'), 'InstallPage');
const LicensePage = page(() => import('./pages/admin/LicensePage'), 'LicensePage');
const UsersPage = page(() => import('./pages/admin/UsersPage'), 'UsersPage');
const TrashPage = page(() => import('./pages/admin/TrashPage'), 'TrashPage');
const AlertDetailPage = page(() => import('./pages/alerts/AlertDetailPage'), 'AlertDetailPage');
const AlertsPage = page(() => import('./pages/alerts/AlertsPage'), 'AlertsPage');
const DetectionExceptionsPage = page(() => import('./pages/alerts/DetectionExceptions'), 'DetectionExceptionsPage');
const AlertStoryPage = page(() => import('./pages/investigation/IncidentStoryPage'), 'AlertStoryPage');
const ProcessStoryPage = page(() => import('./pages/investigation/IncidentStoryPage'), 'ProcessStoryPage');
const CasesPage = page(() => import('./pages/cases/CasesPage'), 'CasesPage');
const CaseDetailPage = page(() => import('./pages/cases/CasesPage'), 'CaseDetailPage');
const CaseEvidencePage = page(() => import('./pages/cases/CaseEvidencePage'), 'CaseEvidencePage');
const DashboardPage = page(() => import('./pages/DashboardPage'), 'DashboardPage');
const ContainersPage = page(() => import('./pages/containers/ContainersPage'), 'ContainersPage');
const OverviewPage = page(() => import('./pages/ai/OverviewPage'), 'OverviewPage');
const InventoryPage = page(() => import('./pages/ai/InventoryPage'), 'InventoryPage');
const ApprovalsResponsePage = page(() => import('./pages/ai/ApprovalsResponsePage'), 'ApprovalsResponsePage');
const AiPoliciesPage = page(() => import('./pages/ai/AiPoliciesPage'), 'AiPoliciesPage');
const ContainmentPage = page(() => import('./pages/ai/ContainmentPage'), 'ContainmentPage');
const IdentityDetailPage = page(() => import('./pages/ai/IdentityDetailPage'), 'IdentityDetailPage');
const ConversationsPage = page(() => import('./pages/ai/ConversationsPage'), 'ConversationsPage');
const ConversationSessionPage = page(() => import('./pages/ai/ConversationSessionPage'), 'ConversationSessionPage');
const ResponseNewPage = page(() => import('./pages/ai/ResponseNewPage'), 'ResponseNewPage');
const ResponseOrderPage = page(() => import('./pages/ai/ResponseOrderPage'), 'ResponseOrderPage');
const DeviceDetailPage = page(() => import('./pages/devices/DeviceDetailPage'), 'DeviceDetailPage');
const DevicesPage = page(() => import('./pages/devices/DevicesPage'), 'DevicesPage');
const FleetUpdatesPage = page(() => import('./pages/devices/FleetUpdatesPage'), 'FleetUpdatesPage');
const IntelSharingPage = page(() => import('./pages/intel/IntelSharingPage'), 'IntelSharingPage');
const InvestigationPage = page(() => import('./pages/investigation/InvestigationPage'), 'InvestigationPage');
const LiveDiscoverPage = page(() => import('./pages/investigation/LiveDiscoverPage'), 'LiveDiscoverPage');
const QueriesPage = page(() => import('./pages/queries/QueriesPage'), 'QueriesPage');
const QueryPage = page(() => import('./pages/queries/QueryPage'), 'QueryPage');
const RelatedEventsPage = page(() => import('./pages/investigation/RelatedEventsPage'), 'RelatedEventsPage');
const LogsPage = page(() => import('./pages/logs/LogsPage'), 'LogsPage');
const ResponseLog = page(() => import('./pages/logs/LogsPage'), 'ResponseLog');
const AuditLog = page(() => import('./pages/admin/AuditLog'), 'AuditLog');
const NotFoundPage = page(() => import('./pages/NotFoundPage'), 'NotFoundPage');
const PlatformPage = page(() => import('./pages/platform/PlatformPage'), 'PlatformPage');
const PoliciesIndexRedirect = page(() => import('./pages/policies/PoliciesPage'), 'PoliciesIndexRedirect');
const WorkstationPoliciesPage = page(() => import('./pages/policies/PoliciesPage'), 'WorkstationPoliciesPage');
const ServerPoliciesPage = page(() => import('./pages/policies/PoliciesPage'), 'ServerPoliciesPage');
const PolicySettingsPage = page(() => import('./pages/policies/PoliciesPage'), 'PolicySettingsPage');
const DeviceGroupsPage = page(() => import('./pages/policies/PoliciesPage'), 'DeviceGroupsPage');
const PolicyDetailPage = page(() => import('./pages/policies/PolicyDetailPage'), 'PolicyDetailPage');
const DeviceControlPage = page(() => import('./pages/deviceControl/DeviceControlPage'), 'DeviceControlPage');
const EncryptionPage = page(() => import('./pages/encryption/EncryptionPage'), 'EncryptionPage');
const LiveResponsePage = page(() => import('./pages/response/LiveResponsePage'), 'LiveResponsePage');
const TerminalWorkspacePage = page(() => import('./pages/response/LiveResponsePage'), 'TerminalWorkspacePage');
const QuarantinePage = page(() => import('./pages/response/QuarantinePage'), 'QuarantinePage');
const ReputationPage = page(() => import('./pages/reputation/ReputationPage'), 'ReputationPage');
const SecuritySettingsPage = page(() => import('./pages/settings/SecuritySettingsPage'), 'SecuritySettingsPage');
const SettingsHub = page(() => import('./pages/settings/SettingsHub'), 'SettingsHub');

function RedirectToLogin() {
  const location = useLocation();
  // Kept as typed: after the login an old address goes through LegacyRedirect like any other (with the role).
  return <Navigate to="/login" replace state={{ from: `${location.pathname}${location.search}${location.hash}` }} />;
}

/**
 * A former address (bookmark, shared link, link pasted in a ticket) sent to where the page lives now, with its query
 * translated (lib/legacyRoutes.ts); `fallback` when the address is not an old one.
 */
function LegacyRedirect({ fallback }: { fallback: ReactNode }) {
  const location = useLocation();
  const auth = useAuth();
  const target = legacyTarget(location.pathname, location.search, location.hash, { admin: auth.can('admin') });
  return target ? <Navigate to={target} replace /> : fallback;
}

/** An AI address from before the five destinations goes to where its tab is now, with its filters (lib/aiRoutes.ts). */
function AiEntry({ fallback }: { fallback: ReactNode }) {
  const { pathname, search, hash, state } = useLocation();
  const target = aiLegacyTarget(pathname, search, hash);
  return target ? <Navigate to={target} state={state} replace /> : fallback;
}

/** Params only the structured event search ("Busca de eventos", `/investigation`) understands. */
const EVENT_SEARCH_PARAMS = ['catalog', 'feed', 'device_id', 'tab', 'saved', 'text', 'f', 'run', 'draft'];

/** The old data lake address: its catalog and search links go on to the event search, the rest to "Consultas". */
function DataLakeRedirect() {
  const { search, state } = useLocation();
  const params = new URLSearchParams(search);
  if (EVENT_SEARCH_PARAMS.some((k) => params.has(k))) return <Navigate to={`/investigation${search}`} state={state} replace />;
  if (!params.has('source')) params.set('source', 'datalake');
  return <Navigate to={`/investigation/queries?${params}`} state={state} replace />;
}

/** The old Live Discover catalogue: the run history keeps its page; everything else is in "Consultas". */
function LiveDiscoverEntry() {
  const { search, state } = useLocation();
  const params = new URLSearchParams(search);
  const query = params.get('query');
  if (query) {
    params.delete('query');
    const rest = params.toString();
    return <Navigate to={`/investigation/queries/query/${encodeURIComponent(query)}${rest ? `?${rest}` : ''}`} state={state} replace />;
  }
  if (params.get('tab') === 'history' || params.has('run')) return <LiveDiscoverPage />;
  if (!params.has('source')) params.set('source', 'live');
  return <Navigate to={`/investigation/queries?${params}`} state={state} replace />;
}

/** `/investigation/live-discover/query/<ref>` (a contract other screens link to) keeps its ref, `?v.`/`?os=` values and the router state. */
function LiveQueryRedirect() {
  const { search, state } = useLocation();
  const splat = useParams()['*'] ?? '';
  return <Navigate to={`/investigation/queries/query/${splat}${search}`} state={state} replace />;
}

/** A new SQL query of the old page ("Nova consulta", a table from the reference): the SQL and title travel in the state. */
function LiveNewRedirect() {
  const { search, state } = useLocation();
  const params = new URLSearchParams(search);
  if (!params.has('source')) params.set('source', 'live');
  return <Navigate to={`/investigation/queries/new?${params}`} state={state} replace />;
}

function AfterLogin() {
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from;
  return <Navigate to={from && from.startsWith('/') && !from.startsWith('/login') ? from : '/'} replace />;
}

export function AppRoutes() {
  const auth = useAuth();
  if (auth.status === 'loading') {
    return (
      <div className="auth-page">
        <Loading text="Verificando a sessão…" inline />
      </div>
    );
  }
  if (auth.status === 'anonymous') {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<RedirectToLogin />} />
      </Routes>
    );
  }
  // The server refuses every other call until the password is changed, then until a second
  // factor is enrolled (when the tenant requires one for the role): in that order.
  if (auth.mustChangePassword) return <ChangePasswordPage />;
  if (auth.mustEnrollMfa) return <MfaEnrollPage />;
  return (
    <Routes>
      <Route path="/login" element={<AfterLogin />} />
      <Route path="/devices/:id/live-response/console" element={
        <RequireRole min="responder">
          <Suspense fallback={<Loading text="Carregando Live Response…" />}>
            <TerminalWorkspacePage />
          </Suspense>
        </RequireRole>
      } />
      <Route element={<Layout />}>
        {/* The dashboard's path never changed, but its old query (`?dias=`) did. */}
        <Route index element={<LegacyRedirect fallback={<DashboardPage />} />} />
        <Route path="account" element={<AccountPage />} />
        <Route path="devices" element={<DevicesPage />} />
        <Route path="updates" element={<FleetUpdatesPage />} />
        {/* The fleet's containers and images (Linux agents); a host's own containers stay in its tab. */}
        <Route path="containers" element={<ContainersPage />} />
        {/* Governança de IA (agente PR #268): inventário de ativos de IA e contenção da instância de agente. */}
        <Route path="ai" element={<RequireRole min="analyst"><AiEntry fallback={<OverviewPage />} /></RequireRole>} />
        <Route path="ai/inventario" element={<RequireRole min="analyst"><InventoryPage /></RequireRole>} />
        <Route path="ai/politicas" element={<RequireRole min="analyst"><AiPoliciesPage /></RequireRole>} />
        <Route path="ai/containments/:id" element={<RequireRole min="analyst"><ContainmentPage /></RequireRole>} />
        <Route path="ai/identities/:kind/:id" element={<RequireRole min="analyst"><IdentityDetailPage /></RequireRole>} />
        {/* Governança ativa de IA (fase 3A): aprovações, registro das chamadas, cobertura, trava e política v2. */}
        <Route path="ai/ativa" element={<RequireRole min="analyst"><AiEntry fallback={<NotFoundPage />} /></RequireRole>} />
        <Route path="ai/navegador" element={<RequireRole min="analyst"><AiEntry fallback={<NotFoundPage />} /></RequireRole>} />
        <Route path="ai/conversas" element={<RequireRole min="analyst"><AiEntry fallback={<ConversationsPage />} /></RequireRole>} />
        <Route path="ai/conversas/:key" element={<RequireRole min="analyst"><ConversationSessionPage /></RequireRole>} />
        <Route path="ai/resposta" element={<RequireRole min="analyst"><ApprovalsResponsePage /></RequireRole>} />
        <Route path="ai/resposta/nova" element={<RequireRole min="analyst"><ResponseNewPage /></RequireRole>} />
        <Route path="ai/resposta/:id" element={<RequireRole min="analyst"><ResponseOrderPage /></RequireRole>} />
        <Route path="ai/confianca" element={<RequireRole min="analyst"><AiEntry fallback={<NotFoundPage />} /></RequireRole>} />
        <Route path="devices/:id" element={<DeviceDetailPage />} />
        {/* Live Response starts from the device it acts on: no screen apart. */}
        <Route
          path="devices/:id/live-response"
          element={
            <RequireRole min="responder">
              <LiveResponsePage />
            </RequireRole>
          }
        />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="alerts/exceptions" element={<RequireRole min="analyst"><DetectionExceptionsPage /></RequireRole>} />
        <Route path="alerts/:id" element={<AlertDetailPage />} />
        {/* História do incidente: from the detection or from one process of the device, never a screen apart. */}
        <Route path="alerts/:id/story" element={<RequireRole min="analyst"><AlertStoryPage /></RequireRole>} />
        <Route
          path="devices/:id/story"
          element={
            <RequireRole min="analyst">
              <ProcessStoryPage />
            </RequireRole>
          }
        />
        <Route path="cases" element={<RequireRole min="analyst"><CasesPage /></RequireRole>} />
        <Route path="cases/:id" element={<RequireRole min="analyst"><CaseDetailPage /></RequireRole>} />
        <Route path="cases/:id/evidence/:attachment" element={<RequireRole min="analyst"><CaseEvidencePage /></RequireRole>} />
        <Route
          path="investigation"
          element={
            <RequireRole min="analyst">
              <InvestigationPage />
            </RequireRole>
          }
        />
        {/* Consultas: data lake and live in one library (the old addresses below redirect here). */}
        <Route path="investigation/queries" element={<RequireRole min="analyst"><QueriesPage /></RequireRole>} />
        <Route path="investigation/queries/query/*" element={<RequireRole min="analyst"><QueryPage /></RequireRole>} />
        <Route path="investigation/queries/new" element={<RequireRole min="analyst"><QueryPage /></RequireRole>} />
        <Route path="investigation/data-lake" element={<RequireRole min="analyst"><DataLakeRedirect /></RequireRole>} />
        <Route path="investigation/live-discover" element={<RequireRole min="analyst"><LiveDiscoverEntry /></RequireRole>} />
        <Route path="investigation/live-discover/query/*" element={<RequireRole min="analyst"><LiveQueryRedirect /></RequireRole>} />
        <Route path="investigation/live-discover/new" element={<RequireRole min="analyst"><LiveNewRedirect /></RequireRole>} />
        <Route
          path="investigation/events/:eventId/related"
          element={
            <RequireRole min="analyst">
              <RelatedEventsPage />
            </RequireRole>
          }
        />
        <Route
          path="reputation"
          element={
            <RequireRole min="analyst">
              <ReputationPage />
            </RequireRole>
          }
        />
        <Route path="policies" element={<PoliciesIndexRedirect />} />
        <Route path="policies/workstations" element={<WorkstationPoliciesPage />} />
        <Route path="policies/servers" element={<ServerPoliciesPage />} />
        <Route path="policies/settings" element={<RequireRole min="admin"><PolicySettingsPage /></RequireRole>} />
        <Route path="policies/:cls/:id" element={<PolicyDetailPage />} />
        <Route path="policies/:id" element={<PolicyDetailPage />} />
        <Route path="groups" element={<DeviceGroupsPage />} />
        <Route path="device-control" element={<DeviceControlPage />} />
        <Route path="encryption" element={<EncryptionPage />} />
        <Route
          path="settings"
          element={
            <RequireRole min="analyst">
              <SettingsHub />
            </RequireRole>
          }
        />
        <Route
          path="settings/security"
          element={
            <RequireRole min="analyst">
              <SecuritySettingsPage />
            </RequireRole>
          }
        />
        <Route
          path="settings/intelligence"
          element={
            <RequireRole min="analyst">
              <IntelSharingPage />
            </RequireRole>
          }
        />
        <Route
          path="install"
          element={
            <RequireRole min="admin">
              <InstallPage />
            </RequireRole>
          }
        />
        <Route
          path="users"
          element={
            <RequireRole min="admin">
              <UsersPage />
            </RequireRole>
          }
        />
        <Route path="integrations" element={<RequireRole min="admin"><IntegrationsPage /></RequireRole>} />
        <Route element={<LogsPage />}>
          <Route path="audit" element={<AuditLog />} />
          <Route path="response" element={<ResponseLog />} />
        </Route>
        {/* Excluídos: deleted detections, cases and devices and the pending deletions. */}
        <Route path="trash" element={<RequireRole min="admin"><TrashPage /></RequireRole>} />
        <Route path="response/actions/:id" element={<ActionDetailPage />} />
        <Route
          path="quarantine"
          element={<RequireRole min="analyst"><QuarantinePage /></RequireRole>}
        />
        <Route
          path="license"
          element={
            <RequireRole min="admin">
              <LicensePage />
            </RequireRole>
          }
        />
        <Route
          path="platform"
          element={
            <RequirePlatformAdmin>
              <PlatformPage />
            </RequirePlatformAdmin>
          }
        />
        {/* Every former address (Portuguese paths, /logs, /acoes…) lands on its page; anything else is a 404. */}
        <Route path="*" element={<LegacyRedirect fallback={<NotFoundPage />} />} />
      </Route>
    </Routes>
  );
}

/** The whole console (router supplied by the caller: a data router in main and in renderApp). */
export function App() {
  return (
    <AuthProvider>
      <NoticeProvider>
        <AppRoutes />
      </NoticeProvider>
    </AuthProvider>
  );
}
