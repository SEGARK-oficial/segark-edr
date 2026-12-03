import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const LAST = { display: 'CORP\\ana.souza', seen_at: '2026-11-20T15:02:00Z', kind: 'rdp' };

function routes(device: Record<string, unknown>, users?: Record<string, unknown>): Route[] {
  return [
    ...sessionRoutes('viewer'),
    ['GET', '/api/devices/d1', () => json(200, device)],
    ['GET', '/api/devices/d1/users', () => json(200, users ?? { last_user: null, os: 'linux', items: [], total: 0, kept: 200, retention_days: 365 })],
    ['GET', '/api/devices/d1/policy', () => json(200, { effective: {}, announced_kinds: '', desired: null, applied: null, in_sync: true })],
    ['GET', '/api/devices/d1/timeline', () => json(200, { buckets: [] })],
    ['GET', '/api/actions', () => json(200, { items: [], total: 0 })],
  ];
}

const account = (o: Record<string, unknown>) => ({
  name: 'ana', domain: '', display: 'ana', account_id: '', kind: 'ssh', origin: '', terminal: '', session: 'unknown', session_state: '',
  source: 'auth_log', first_seen_at: '2026-11-01T10:00:00Z', last_seen_at: '2026-11-20T15:02:00Z', last_logon_at: '2026-11-20T15:02:00Z',
  last_logoff_at: null, ...o,
});

describe('Dispositivo: último usuário logado', () => {
  it('the endpoint always shows its last logged-in user: in the header on every tab and in the summary', async () => {
    installFetch(routes({ ...deviceFixture(), last_user: LAST }));
    const { unmount } = renderApp('/devices/d1');
    const header = (await screen.findByRole('heading', { name: 'web-01' })).closest('header') as HTMLElement;
    expect(within(header).getByText('CORP\\ana.souza')).toBeInTheDocument();
    expect(within(header).getByTitle('Observado pela telemetria de sessão do agente: diz quem entrou por último, não quem está logado agora')).toBeInTheDocument();
    const fact = screen.getByText('Último logon observado').closest('.fact') as HTMLElement;
    expect(within(fact).getByText('CORP\\ana.souza')).toBeInTheDocument();
    expect(within(fact).getByRole('link', { name: 'ver usuários' })).toHaveAttribute('href', '/devices/d1?tab=users');
    unmount();
    // another tab: the header still says who
    installFetch(routes({ ...deviceFixture(), last_user: LAST }));
    renderApp('/devices/d1?tab=processes');
    const again = (await screen.findByRole('heading', { name: 'web-01' })).closest('header') as HTMLElement;
    expect(within(again).getByText('CORP\\ana.souza')).toBeInTheDocument();
  });

  it('no logon seen is said as such, never left blank', async () => {
    installFetch(routes({ ...deviceFixture(), last_user: null }));
    renderApp('/devices/d1');
    const header = (await screen.findByRole('heading', { name: 'web-01' })).closest('header') as HTMLElement;
    expect(within(header).getByText('nenhum logon observado')).toBeInTheDocument();
    expect(within(header).getByTitle('Nenhum logon deste dispositivo chegou à plataforma até agora')).toBeInTheDocument();
  });

  it('the Usuários tab lists the accounts with how, from where and what is known of the session', async () => {
    installFetch(
      routes(
        { ...deviceFixture(), last_user: { display: 'ana', seen_at: '2026-11-20T15:02:00Z', kind: 'ssh' } },
        {
          last_user: { display: 'ana', seen_at: '2026-11-20T15:02:00Z', kind: 'ssh' },
          os: 'linux',
          total: 4,
          kept: 200,
          retention_days: 365,
          items: [
            account({ account_id: '1000', origin: '10.20.4.7', terminal: 'pts/0', source: 'utmp', session: 'open' }),
            account({ name: 'root', display: 'root', kind: 'console', terminal: 'tty1', source: 'utmp', session: 'closed', last_logoff_at: '2026-11-19T09:00:00Z' }),
            account({ name: 'bruno', display: 'bruno' }),
          ],
        },
      ),
    );
    renderApp('/devices/d1?tab=users');
    const table = await screen.findByRole('table', { name: 'Usuários vistos neste dispositivo' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent('ana');
    expect(within(rows[0]).getByText('último')).toBeInTheDocument();
    expect(within(rows[0]).getByText('SSH')).toBeInTheDocument();
    expect(within(rows[0]).getByText('10.20.4.7')).toBeInTheDocument();
    expect(within(rows[0]).getByText('sem registro de saída')).toHaveAttribute(
      'title',
      'A plataforma não viu o registro de saída desta sessão. Não quer dizer que o usuário esteja logado agora.',
    );
    expect(within(rows[0]).getByRole('link', { name: 'outros dispositivos desta conta' })).toHaveAttribute('href', '/devices?user=ana');
    expect(rows[1]).toHaveTextContent('Console local');
    expect(rows[1]).toHaveTextContent(/encerrada em/);
    expect(screen.getByText(/Mostrando 3 de 4 contas\./)).toBeInTheDocument();
    expect(screen.getByText(/Não é uma lista de sessões ao vivo/)).toBeInTheDocument();
  });

  it('Windows sessions show their state when last seen, and a session that was already there has no logon time', async () => {
    installFetch(
      routes(
        { ...deviceFixture(), os: 'windows', last_user: LAST },
        {
          last_user: LAST,
          os: 'windows',
          total: 2,
          kept: 200,
          retention_days: 365,
          items: [
            account({ name: 'ana.souza', domain: 'CORP', display: 'CORP\\ana.souza', kind: 'rdp', terminal: 'RDP-Tcp#4', source: 'wts', session: 'open', session_state: 'active' }),
            account({ name: 'bruno', domain: 'CORP', display: 'CORP\\bruno', kind: 'unknown', source: 'wts', session: 'open', session_state: 'disconnected', last_logon_at: null }),
          ],
        },
      ),
    );
    renderApp('/devices/d1?tab=users');
    const table = await screen.findByRole('table', { name: 'Usuários vistos neste dispositivo' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(within(rows[0]).getByText('Área de trabalho remota')).toBeInTheDocument();
    expect(within(rows[0]).getByText('ativa')).toBeInTheDocument();
    expect(within(rows[1]).getByText('desconectada')).toBeInTheDocument();
    expect(within(rows[1]).getByText('não visto')).toBeInTheDocument();
    expect(within(rows[1]).getByText('Não informado')).toBeInTheDocument();
  });

  it('an endpoint with no accounts explains what the agent of that platform reports', async () => {
    installFetch(routes({ ...deviceFixture(), os: 'windows', last_user: null }, { last_user: null, os: 'windows', items: [], total: 0, kept: 200, retention_days: 365 }));
    renderApp('/devices/d1?tab=users');
    expect(await screen.findByText('Nenhum logon observado neste dispositivo')).toBeInTheDocument();
    expect(screen.getByText(/consulta agendada windows_logged_in_users/)).toBeInTheDocument();
  });
});

describe('Dispositivos: último usuário na lista', () => {
  const facets: Route = ['GET', '/api/devices/facets', () => json(200, { total: 2, facets: {} })];

  it('the list shows who was last logged in on each endpoint and finds endpoints by account', async () => {
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      [
        'GET',
        '/api/devices',
        () =>
          json(200, {
            items: [
              { ...deviceFixture(), last_user: LAST },
              { ...deviceFixture({ id: 'd2', hostname: 'db-01' }), last_user: null },
            ],
            total: 2,
          }),
      ],
      facets,
    ]);
    renderApp('/devices?user=ana');
    const table = await screen.findByRole('table', { name: 'Lista de dispositivos' });
    expect(within(table).getByRole('columnheader', { name: 'Último logon observado' })).toBeInTheDocument();
    const [first, second] = within(table).getAllByRole('row').slice(1);
    expect(within(first).getByText('CORP\\ana.souza')).toBeInTheDocument();
    expect(within(second).getByTitle('Nenhum logon deste dispositivo chegou à plataforma até agora')).toBeInTheDocument();
    // the account filter of the URL goes to the list and to the facets, and shows as a removable chip
    expect(mock.to('GET', '/api/devices')[0].query.get('user')).toBe('ana');
    expect(mock.to('GET', '/api/devices/facets')[0].query.get('user')).toBe('ana');
    expect(screen.getByText('Conta vista no dispositivo: ana')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('Buscar por hostname ou conta do último logon')).toBeInTheDocument();
  });
});
