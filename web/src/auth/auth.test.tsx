import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { apiError, installFetch, json, makeUser, sequence, session, sessionRoutes, type Route } from '../test/mockFetch';
import { deviceFixture } from '../test/fixtures';
import { renderApp } from '../test/render';

// Fake credentials for the tests (not secrets).
const FIXTURE_TEMP = 'TempPass-123456';
const FIXTURE_NEW = 'Outra-Senha-Forte-2026';

const dashboardRoutes: Route[] = [
  [
    'GET',
    '/api/dashboard',
    () =>
      json(200, {
        devices: { total: 3, online: 2, isolated: 1, by_state: { active: 3 } },
        alerts: { open_by_severity: { critical: 1, high: 2 } },
        ingest_24h: [{ feed: 'process_events', rows: 1200 }],
      }),
  ],
  ['GET', '/api/alerts/stats', () => json(200, { by_severity: { critical: 1 }, by_status: { new: 1 }, open_total: 1 })],
];

describe('authentication flow', () => {
  it('login: the password can be shown, the button is available from the start, and the way to recover is stated', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ['POST', '/api/auth/refresh', () => apiError(401, 'unauthorized', 'no refresh token')],
      ['POST', '/api/auth/login', () => apiError(401, 'invalid_credentials', 'invalid username or password')],
    ]);
    renderApp('/');
    expect(await screen.findByRole('heading', { name: 'Entrar no console' })).toBeInTheDocument();
    const password = screen.getByLabelText('Senha');
    expect(password).toHaveAttribute('type', 'password');
    expect(screen.getByRole('button', { name: 'Entrar' })).toBeEnabled();
    expect(screen.getByText(/Esqueceu a senha\?/)).toBeInTheDocument();
    // Empty fields: the browser's own validation stops the request.
    await user.click(screen.getByRole('button', { name: 'Entrar' }));
    expect(mock.to('POST', '/api/auth/login')).toHaveLength(0);

    await user.type(password, 'segredo');
    await user.click(screen.getByRole('button', { name: 'Mostrar a senha' }));
    expect(password).toHaveAttribute('type', 'text');
    expect(screen.getByRole('button', { name: 'Ocultar a senha' })).toHaveAttribute('aria-pressed', 'true');
    await user.click(screen.getByRole('button', { name: 'Ocultar a senha' }));
    expect(password).toHaveAttribute('type', 'password');
  });
  it('login → forced password change → console', async () => {
    const user = userEvent.setup();
    const temp = makeUser({ username: 'novo', must_change_password: true, role: 'admin' });
    const changed = { ...temp, must_change_password: false };
    const mock = installFetch([
      ['POST', '/api/auth/refresh', () => apiError(401, 'unauthorized', 'no refresh token')],
      ['POST', '/api/auth/login', () => json(200, session(temp))],
      ['POST', '/api/auth/change-password', () => json(200, { status: 'changed' })],
      ['GET', '/api/auth/me', sequence(() => json(200, temp), () => json(200, { ...changed, tenant: { id: 't', slug: 'acme', name: 'ACME' } }))],
      ...dashboardRoutes,
    ]);
    renderApp('/alerts');

    expect(await screen.findByRole('heading', { name: 'Entrar no console' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Usuário'), 'novo');
    await user.type(screen.getByLabelText('Senha'), FIXTURE_TEMP);
    await user.click(screen.getByRole('button', { name: 'Entrar' }));

    // Nothing else is reachable before the password change.
    expect(await screen.findByRole('heading', { name: 'Troca de senha obrigatória' })).toBeInTheDocument();
    expect(screen.queryByRole('navigation', { name: 'Navegação principal' })).not.toBeInTheDocument();
    expect(mock.to('GET', '/api/alerts')).toHaveLength(0);

    const submit = screen.getByRole('button', { name: 'Trocar senha e continuar' });
    await user.type(screen.getByLabelText('Senha atual (temporária)'), FIXTURE_TEMP);
    await user.type(screen.getByLabelText('Nova senha'), 'curta');
    expect(submit).toBeDisabled();
    await user.clear(screen.getByLabelText('Nova senha'));
    await user.type(screen.getByLabelText('Nova senha'), FIXTURE_NEW);
    await user.type(screen.getByLabelText('Confirme a nova senha'), FIXTURE_NEW);
    await user.click(submit);

    expect(mock.to('POST', '/api/auth/change-password')[0].body).toEqual({
      current_password: FIXTURE_TEMP,
      new_password: FIXTURE_NEW,
    });
    // Back to where the user wanted to go, with the navigation.
    expect(await screen.findByRole('heading', { name: 'Detecções', level: 1 })).toBeInTheDocument();
    expect(screen.getByRole('navigation', { name: 'Navegação principal' })).toBeInTheDocument();
    const login = mock.to('POST', '/api/auth/login')[0];
    expect(login.body).toEqual({ username: 'novo', password: FIXTURE_TEMP });
  });

  it('an old Portuguese address typed while logged out lands on its new page after the login', async () => {
    const user = userEvent.setup();
    const analyst = makeUser({ username: 'ana', role: 'analyst' });
    installFetch([
      ['POST', '/api/auth/refresh', () => apiError(401, 'unauthorized', 'no refresh token')],
      ['POST', '/api/auth/login', () => json(200, session(analyst))],
      ['GET', '/api/auth/me', () => json(200, { ...analyst, tenant: { id: 't', slug: 'acme', name: 'ACME' } })],
      ...dashboardRoutes,
    ]);
    const { router } = renderApp('/alertas?status=&q=powershell%20-enc#fila');
    expect(await screen.findByRole('heading', { name: 'Entrar no console' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Usuário'), 'ana');
    await user.type(screen.getByLabelText('Senha'), FIXTURE_NEW);
    await user.click(screen.getByRole('button', { name: 'Entrar' }));
    expect(await screen.findByRole('heading', { name: 'Detecções', level: 1 })).toBeInTheDocument();
    const { pathname, search, hash } = router.state.location;
    expect([pathname, search, hash]).toEqual(['/alerts', '?status=&q=powershell%20-enc', '#fila']);
  });

  it('restores the session from the refresh cookie on reload', async () => {
    installFetch([...sessionRoutes('viewer'), ...dashboardRoutes]);
    renderApp('/');
    expect(await screen.findByRole('heading', { name: 'Visão geral' })).toBeInTheDocument();
    expect(await screen.findByText('ACME')).toBeInTheDocument();
  });

  it('shows a clear message when the login is rate limited (429)', async () => {
    const user = userEvent.setup();
    installFetch([
      ['POST', '/api/auth/refresh', () => apiError(401, 'unauthorized')],
      ['POST', '/api/auth/login', () => new Response('<html>429</html>', { status: 429, headers: { 'content-type': 'text/html' } })],
    ]);
    renderApp('/login');
    await user.type(await screen.findByLabelText('Usuário'), 'ana');
    await user.type(screen.getByLabelText('Senha'), 'x');
    await user.click(screen.getByRole('button', { name: 'Entrar' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Muitas tentativas de login/);
    expect(screen.getByLabelText('Senha')).toHaveValue('');
  });

  it('shows invalid credentials on 401', async () => {
    const user = userEvent.setup();
    installFetch([
      ['POST', '/api/auth/refresh', () => apiError(401, 'unauthorized')],
      ['POST', '/api/auth/login', () => apiError(401, 'invalid_credentials', 'invalid username or password')],
    ]);
    renderApp('/login');
    await user.type(await screen.findByLabelText('Usuário'), 'ana');
    await user.type(screen.getByLabelText('Senha'), 'errada');
    await user.click(screen.getByRole('button', { name: 'Entrar' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Usuário ou senha inválidos/);
  });

  it('returns to the login when the session cannot be renewed', async () => {
    installFetch([
      [
        'POST',
        '/api/auth/refresh',
        sequence(
          () => json(200, session(makeUser({ role: 'viewer' }))),
          () => apiError(401, 'unauthorized', 'refresh token reuse detected; session revoked'),
        ),
      ],
      ['GET', '/api/auth/me', () => json(200, makeUser({ role: 'viewer' }))],
      ['GET', '/api/devices', () => apiError(401, 'unauthorized', 'session is no longer valid')],
    ]);
    renderApp('/devices');
    expect(await screen.findByRole('heading', { name: 'Entrar no console' })).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(/sessão expirou/);
  });

  it('logout calls the API with the CSRF header and shows the login', async () => {
    const user = userEvent.setup();
    const mock = installFetch([...sessionRoutes('viewer'), ...dashboardRoutes, ['POST', '/api/auth/logout', () => json(200, {})]]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral' });
    await user.click(screen.getByRole('button', { name: /menu do usuário/ }));
    await user.click(screen.getByRole('button', { name: 'Sair' }));
    expect(await screen.findByRole('heading', { name: 'Entrar no console' })).toBeInTheDocument();
    expect(mock.to('POST', '/api/auth/logout')[0].headers.get('x-openedr-csrf')).toBe('1');
  });
});

describe('role-aware navigation', () => {
  const nav = () => within(screen.getByRole('navigation', { name: 'Navegação principal' }));

  it('viewer sees no administration entries and is denied on admin routes', async () => {
    installFetch([...sessionRoutes('viewer')]);
    renderApp('/users');
    expect(await screen.findByRole('heading', { name: 'Acesso negado' })).toBeInTheDocument();
    // Every role can open the action history.
    for (const name of ['Visão geral', 'Detecções', 'Dispositivos', 'Estações de trabalho', 'Servidores', 'Criptografia', 'Auditoria e histórico']) {
      expect(nav().getByRole('link', { name })).toBeInTheDocument();
    }
    // Search and investigation require analyst on the server.
    for (const name of [
      'Data Lake',
      'Consultas ao vivo',
      'Reputação',
      'USB e periféricos',
      'Implantação',
      'Usuários',
      'Auditoria',
      'Plataforma',
    ]) {
      expect(nav().queryByRole('link', { name })).not.toBeInTheDocument();
    }
    // An area with no entry for the role has no heading either.
    expect(nav().queryByText('Investigação')).not.toBeInTheDocument();
  });

  it('tenant admin sees administration but not the platform', async () => {
    installFetch([...sessionRoutes('admin'), ...dashboardRoutes]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral' });
    expect(nav().getByRole('link', { name: 'Usuários' })).toBeInTheDocument();
    expect(nav().getByRole('link', { name: 'Auditoria e histórico' })).toHaveAttribute('href', '/audit');
    expect(nav().queryByRole('link', { name: 'Plataforma' })).not.toBeInTheDocument();
  });

  it('platform admin sees the platform page', async () => {
    installFetch([
      ...sessionRoutes('admin', { is_platform_admin: true }),
      ['GET', '/api/tenants', () => json(200, { items: [] })],
      ['GET', '/api/updates/packages', () => json(200, { items: [] })],
      ['GET', '/api/updates/catalog', () => json(200, { catalog: null })],
    ]);
    renderApp('/platform');
    expect(await screen.findByRole('heading', { name: 'Plataforma', level: 1 })).toBeInTheDocument();
    expect(nav().getByRole('link', { name: 'Plataforma' })).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('link', { name: 'Organizações' }));
    expect(await screen.findByText('Nenhum tenant.')).toBeInTheDocument();
  });

  it('handles a 403 from the server even when the UI allowed the page', async () => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/users', () => apiError(403, 'forbidden', 'requires role admin')]]);
    renderApp('/users');
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(/não tem permissão/);
    expect(alert).toHaveTextContent(/requires role admin/);
  });

  it('a viewer cannot launch actions on a device', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', /^\/api\/devices\/[^/]+$/, () => json(200, deviceFixture())],
      ['GET', /\/policy$/, () => json(200, { effective: {}, announced_kinds: '', desired: null, applied: {}, in_sync: false })],
      ['GET', /\/timeline$/, () => json(200, { buckets: [] })],
      ['GET', '/api/actions', () => json(200, { items: [], total: 0 })],
    ]);
    renderApp('/devices/d1');
    expect(await screen.findByRole('heading', { name: 'web-01' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Administração do dispositivo' })).not.toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Live Response' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'Resposta' }));
    expect(screen.queryByText('Ações do dispositivo')).not.toBeInTheDocument();
    expect(screen.queryByRole('combobox', { name: 'Ação' })).not.toBeInTheDocument();
  });
});
