import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { DeviceGroup, DeviceGroupDetail } from '../../api/policies';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { summary } from '../../test/policyFixtures';
import { renderApp } from '../../test/render';

function group(overrides: Partial<DeviceGroup> = {}): DeviceGroup {
  return {
    id: 'g1',
    name: 'financeiro',
    description: 'Servidores do financeiro',
    kind: 'static',
    rule: null,
    is_default: false,
    devices: { total: 2, linux: 1, windows: 1, servers: 2, workstations: 0 },
    policies: [
      { id: 'p1', name: 'Proteção financeiro', type: 'threat_protection', device_type: 'server', priority: 1, enabled: true },
    ],
    created_at: '2026-11-01T00:00:00Z',
    updated_at: '2026-11-02T00:00:00Z',
    updated_by: { id: 'u1', username: 'ana' },
    ...overrides,
  };
}

function detail(overrides: Partial<DeviceGroupDetail> = {}): DeviceGroupDetail {
  return {
    ...group(),
    members: [
      { id: 'd1', hostname: 'fin-01', os: 'linux', os_name: 'Ubuntu', device_type: 'server', online: true, last_seen_at: null },
    ],
    members_truncated: false,
    ...overrides,
  };
}

describe('Políticas: grupos de dispositivos', () => {
  it('lists groups with kind, hosts per system and the policies that use them; opens one and adds a host', async () => {
    const user = userEvent.setup();
    const dynamic = group({
      id: 'g2',
      name: 'linux-web',
      kind: 'dynamic',
      rule: { os: 'linux', hostname: 'web-*' },
      policies: [],
      devices: { total: 4, linux: 4, windows: 0, servers: 4, workstations: 0 },
    });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/device-groups', () => json(200, { items: [group(), dynamic] })],
      ['GET', '/api/device-groups/g1', () => json(200, detail())],
      ['GET', '/api/devices', () => json(200, { items: [deviceFixture({ id: 'd7', hostname: 'fin-07', group: 'default' })], total: 1 })],
      [
        'POST',
        '/api/device-groups/g1/members',
        () =>
          json(200, {
            ...detail({ members: [...detail().members, { id: 'd7', hostname: 'fin-07', os: 'linux', os_name: null, device_type: 'server', online: false, last_seen_at: null }] }),
            devices_changed: 1,
          }),
      ],
    ]);
    renderApp('/policies?view=groups');
    const table = await screen.findByRole('table', { name: 'Grupos de dispositivos' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(within(rows[0]).getByText('Estático')).toBeInTheDocument();
    expect(within(rows[0]).getByRole('link', { name: 'Proteção financeiro' })).toHaveAttribute('href', '/policies/p1');
    expect(within(rows[1]).getByText('Dinâmico')).toBeInTheDocument();
    expect(within(rows[1]).getByText('Linux · nome web-*')).toBeInTheDocument();

    await user.click(within(rows[0]).getByRole('button', { name: 'financeiro' }));
    const members = await screen.findByRole('list', { name: 'Hosts do grupo financeiro' });
    expect(within(members).getByRole('link', { name: 'fin-01' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Adicionar hosts'), 'fin');
    await user.click(screen.getByRole('button', { name: 'Buscar' }));
    await user.click(await screen.findByRole('button', { name: 'Adicionar fin-07 ao grupo' }));
    expect(await screen.findByText(/fin-07 entrou no grupo financeiro; 1 dispositivo/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/device-groups/g1/members')[0].body).toEqual({ add: ['d7'] });
  });

  it('creates a dynamic group from a rule', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/device-groups', () => json(200, { items: [] })],
      ['POST', '/api/device-groups', () => json(201, detail({ id: 'g9', name: 'windows-srv', kind: 'dynamic', members: [] }))],
      ['GET', '/api/device-groups/g9', () => json(200, detail({ id: 'g9', name: 'windows-srv', kind: 'dynamic', members: [] }))],
    ]);
    renderApp('/policies?view=groups');
    await user.click(await screen.findByRole('button', { name: 'Novo grupo' }));
    const form = screen.getByRole('form', { name: 'Novo grupo' });
    await user.type(within(form).getByLabelText('Nome do grupo'), 'windows-srv');
    await user.click(within(form).getByRole('radio', { name: /Dinâmico/ }));
    expect(within(form).getByRole('button', { name: 'Criar grupo' })).toBeDisabled(); // a rule is needed
    await user.selectOptions(within(form).getByLabelText('Sistema'), 'windows');
    await user.selectOptions(within(form).getByLabelText('Tipo de dispositivo'), 'server');
    await user.click(within(form).getByRole('button', { name: 'Criar grupo' }));
    expect(await screen.findByText('Grupo windows-srv criado.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/device-groups')[0].body).toEqual({
      name: 'windows-srv',
      kind: 'dynamic',
      rule: { os: 'windows', device_type: 'server' },
    });
  });

  it('viewers see the groups without changing them', async () => {
    installFetch([...sessionRoutes('viewer'), ['GET', '/api/device-groups', () => json(200, { items: [group()] })]]);
    renderApp('/policies?view=groups');
    await screen.findByRole('table', { name: 'Grupos de dispositivos' });
    expect(screen.queryByRole('button', { name: 'Novo grupo' })).toBeNull();
  });
});

describe('Políticas: servidores, estações e configurações', () => {
  it('switches to workstation policies (no FIM tab) and keeps it in the URL', async () => {
    const user = userEvent.setup();
    const ws = summary({ id: 'w1', name: 'Estações financeiro', device_type: 'workstation' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      [
        'GET',
        '/api/policies',
        (call) => json(200, { items: call.query.get('device_type') === 'workstation' ? [ws] : [summary()] }),
      ],
    ]);
    // Servers and workstations are two pages (two menu entries), not a switch inside one page.
    const { router } = renderApp('/policies/servers');
    expect(await screen.findByRole('heading', { name: 'Políticas de servidores', level: 1 })).toBeInTheDocument();
    expect(await screen.findByRole('tab', { name: 'Integridade (FIM)' })).toBeInTheDocument();
    const nav = screen.getByRole('navigation', { name: 'Navegação principal' });
    await user.click(within(nav).getByRole('link', { name: 'Estações de trabalho' }));
    expect(await screen.findByRole('link', { name: 'Estações financeiro' })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Políticas de estações de trabalho', level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Integridade (FIM)' })).toBeNull();
    expect(router.state.location.pathname).toBe('/policies/workstations');
    expect(mock.to('GET', '/api/policies').at(-1)?.query.get('device_type')).toBe('workstation');
  });

  it('old addresses of the single policies page land on the new pages', async () => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/policies', () => json(200, { items: [] })]]);
    const cases: [string, string][] = [
      ['/policies', '/policies/workstations'],
      ['/policies?type=exclusions', '/policies/servers?type=exclusions'],
      ['/policies?type=firewall&device=workstation', '/policies/workstations?type=firewall'],
      ['/policies?view=groups', '/groups'],
    ];
    for (const [from, to] of cases) {
      const { router, unmount } = renderApp(from);
      await screen.findByRole('heading', { level: 1 });
      expect(`${router.state.location.pathname}${router.state.location.search}`).toBe(to);
      unmount();
    }
  });

  it('the enabled switch in the list turns a policy off', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/policies', () => json(200, { items: [summary()] })],
      ['PATCH', '/api/policies/p1', () => json(200, { ...summary({ enabled: false }), versions: [] })],
    ]);
    renderApp('/policies/servers');
    await user.click(await screen.findByRole('switch', { name: 'Desativar Servidores web' }));
    expect(await screen.findByText('Política Servidores web desativada.')).toBeInTheDocument();
    expect(mock.to('PATCH', '/api/policies/p1')[0].body).toEqual({ enabled: false });
  });

  it('turns the optional second-administrator approval on', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/policy-settings', () => json(200, { require_second_approval: false, updated_by: null, updated_at: null })],
      [
        'PUT',
        '/api/policy-settings',
        () => json(200, { require_second_approval: true, updated_by: { id: 'u1', username: 'ana' }, updated_at: '2026-11-06T10:00:00Z' }),
      ],
    ]);
    renderApp('/policies?view=settings');
    const toggle = await screen.findByRole('switch', { name: 'Exigir aprovação de um segundo administrador' });
    expect(toggle).not.toBeChecked();
    expect(screen.getByText(/Desligado \(padrão\): o papel de cada usuário decide o que ele faz/)).toBeInTheDocument();
    await user.click(toggle);
    expect(await screen.findByText(/Aprovação por um segundo administrador ligada/)).toBeInTheDocument();
    expect(mock.to('PUT', '/api/policy-settings')[0].body).toEqual({ require_second_approval: true });
  });
});
