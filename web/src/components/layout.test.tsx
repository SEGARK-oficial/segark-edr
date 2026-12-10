import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { deviceFixture } from '../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../test/mockFetch';
import { renderApp } from '../test/render';
import { classify, staticOptions } from './GlobalSearch';

const dashboard: Route = [
  'GET',
  '/api/dashboard',
  () => json(200, { devices: { total: 0, online: 0, isolated: 0, by_state: {} }, alerts: { open_by_severity: {} }, ingest_24h: [] }),
];
const nav = () => within(screen.getByRole('navigation', { name: 'Navegação principal' }));

afterEach(() => {
  window.localStorage.clear();
  delete document.documentElement.dataset.theme;
});

describe('navigation by area', () => {
  it('groups the entries by area and marks the current page, including sub-pages', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/alerts/a1', () => json(404, { error: { code: 'not_found', message: 'x' } })],
    ]);
    renderApp('/alerts/a1');
    await screen.findByRole('alert');
    const areas = ['Operações', 'Investigação', 'Endpoints', 'Políticas', 'Proteção', 'Administração'];
    expect(nav().getAllByRole('list').map((list) => list.getAttribute('aria-label'))).toEqual(areas);
    const operations = within(nav().getByRole('list', { name: 'Operações' }));
    expect(operations.getByRole('link', { name: 'Auditoria e histórico' })).toHaveAttribute('href', '/audit');
    expect(nav().getByRole('link', { name: 'Casos' })).toHaveAttribute('href', '/cases');
    for (const name of ['Visão geral', 'Detecções', 'Dispositivos', 'Busca de eventos', 'Consultas', 'Reputação', 'Implantação', 'Usuários', 'Auditoria e histórico']) {
      expect(nav().getByRole('link', { name })).toBeInTheDocument();
    }
    // Policies: one list per device type, each with its own address (like Endpoint and Server elsewhere).
    const policies = within(nav().getByRole('list', { name: 'Políticas' }));
    expect(policies.getByRole('link', { name: 'Estações de trabalho' })).toHaveAttribute('href', '/policies/workstations');
    expect(policies.getByRole('link', { name: 'Servidores' })).toHaveAttribute('href', '/policies/servers');
    const protection = within(nav().getByRole('list', { name: 'Proteção' }));
    expect(protection.getByRole('link', { name: 'USB e periféricos' })).toHaveAttribute('href', '/device-control');
    expect(protection.getByRole('link', { name: 'Criptografia' })).toHaveAttribute('href', '/encryption');
    // Device tools remain on the device and the records share one entry.
    for (const name of ['Processos', 'Live Response', 'Ações', 'Auditoria', 'Resposta']) expect(nav().queryByRole('link', { name })).not.toBeInTheDocument();
    expect(nav().getByRole('link', { name: 'Detecções' })).toHaveAttribute('aria-current', 'page');
    expect(nav().getByRole('link', { name: 'Visão geral' })).not.toHaveAttribute('aria-current');
    // Reputation (allow/block lists) is a setting.
    const settings = nav().getByText('Proteção').closest('.nav-section') as HTMLElement;
    expect(within(settings).getByRole('link', { name: 'Reputação' })).toHaveAttribute('href', '/reputation');
  });

  it('Busca de eventos is not current on Consultas; history is current on an action detail', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/actions/act1', () => json(404, { error: { code: 'not_found', message: 'x' } })],
      ['GET', '/api/live-discover/queries', () => json(200, { items: [] })],
    ]);
    const first = renderApp('/acoes/act1');
    await screen.findByRole('alert');
    expect(nav().getByRole('link', { name: 'Auditoria e histórico' })).toHaveAttribute('aria-current', 'page');
    first.unmount();
    renderApp('/investigation/queries');
    await vi.waitFor(() => expect(nav().getByRole('link', { name: 'Consultas' })).toHaveAttribute('aria-current', 'page'));
    expect(nav().getByRole('link', { name: 'Busca de eventos' })).not.toHaveAttribute('aria-current');
  });

  it('a viewer gets the history link through the actions address', async () => {
    installFetch([...sessionRoutes('viewer'), dashboard]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    expect(nav().getByRole('link', { name: 'Auditoria e histórico' })).toHaveAttribute('href', '/response');
    expect(nav().queryByRole('link', { name: 'Auditoria' })).not.toBeInTheDocument();
    expect(nav().queryByText('Investigação')).not.toBeInTheDocument();
    expect(nav().queryByRole('link', { name: 'Usuários' })).not.toBeInTheDocument();
  });

  it('the sidebar collapses to icons, keeps the names and remembers the choice', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('viewer'), dashboard]);
    const { unmount } = renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    const toggle = screen.getByRole('button', { name: 'Recolher menu' });
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    await user.click(toggle);
    expect(toggle).toHaveAttribute('aria-pressed', 'true');
    expect(nav().getByRole('link', { name: 'Dispositivos' })).toHaveAttribute('title', 'Dispositivos');
    expect(window.localStorage.getItem('openedr.sidebar')).toBe('collapsed');
    unmount();
    renderApp('/');
    expect(await screen.findByRole('button', { name: 'Recolher menu' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('theme: one button in the top bar; the user menu has no second theme control', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('viewer'), dashboard]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    expect(document.documentElement.dataset.theme).toBe('light');
    await user.click(screen.getByRole('button', { name: 'Usar o tema escuro' }));
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(window.localStorage.getItem('openedr.theme')).toBe('dark');
    await user.click(screen.getByRole('button', { name: 'Usar o tema claro' }));
    expect(document.documentElement.dataset.theme).toBe('light');
    await user.click(screen.getByRole('button', { name: /menu do usuário/ }));
    expect(screen.queryByRole('group', { name: 'Tema' })).not.toBeInTheDocument();
    expect(screen.queryByRole('radio', { name: 'Escuro' })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Minha conta e MFA' })).toHaveAttribute('href', '/account');
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('link', { name: 'Minha conta e MFA' })).not.toBeInTheDocument();
  });
});

describe('global search', () => {
  it('classifies what was typed', () => {
    expect(classify('AB'.repeat(32))).toMatchObject({ ioc: 'sha256', text: 'ab'.repeat(32) });
    expect(classify(' 203.0.113.7 ')).toMatchObject({ ioc: 'ip', text: '203.0.113.7' });
    expect(classify('2001:db8::1')).toMatchObject({ ioc: 'ip' });
    expect(classify('999.1.1.1').ioc).toBeNull();
    expect(classify('evil.example.com')).toMatchObject({ ioc: 'domain', host: true });
    expect(classify('/tmp/x.sh')).toMatchObject({ ioc: 'path' });
    expect(classify('user:root')).toMatchObject({ ioc: 'user', text: 'root' });
    expect(classify('host:web-01')).toMatchObject({ ioc: null, host: true, text: 'web-01' });
    expect(classify('11111111-1111-4111-8111-111111111111')).toMatchObject({ uuid: true });
    expect(classify('web-01')).toMatchObject({ ioc: null, host: true });
    expect(staticOptions(classify('203.0.113.7'), false).map((o) => o.id)).toEqual(['alerts']);
    expect(staticOptions(classify('203.0.113.7'), true).map((o) => o.to)).toEqual([
      '/investigation?tab=ioc&type=ip&value=203.0.113.7',
      '/alerts?status=&q=203.0.113.7',
    ]);
    // Free text also reaches the cases, by title, open or closed (analyst and above).
    expect(staticOptions(classify('financeiro'), true).map((o) => o.to)).toContain('/cases?status=all&q=financeiro');
    expect(staticOptions(classify('financeiro'), false).map((o) => o.id)).not.toContain('cases');
  });

  it('a hash goes to the IOC hunt (analyst)', async () => {
    const user = userEvent.setup();
    const hash = 'cd'.repeat(32);
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      dashboard,
      ['GET', '/api/search/ioc', () => json(200, { hits: [] })],
      ['GET', '/api/search/schema', () => json(200, { feeds: {} })],
    ]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    const box = screen.getByRole('combobox', { name: 'Busca global' });
    await user.type(box, hash);
    expect(screen.getByRole('option', { name: /Caçar hash SHA-256/ })).toHaveAttribute('aria-selected', 'true');
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('heading', { name: 'Data Lake', level: 1 })).toBeInTheDocument();
    await vi.waitFor(() => expect(mock.to('GET', '/api/search/ioc')).toHaveLength(1));
    const call = mock.to('GET', '/api/search/ioc')[0];
    expect(call.query.get('type')).toBe('sha256');
    expect(call.query.get('value')).toBe(hash);
    expect(box).toHaveValue('');
  });

  it('a hostname suggests matching devices; arrows choose and Enter opens', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      dashboard,
      ['GET', '/api/devices', () => json(200, { items: [deviceFixture(), deviceFixture({ id: 'd2', hostname: 'web-02' })], total: 2 })],
      ['GET', '/api/devices/d2', () => json(200, deviceFixture({ id: 'd2', hostname: 'web-02' }))],
    ]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    const box = screen.getByRole('combobox', { name: 'Busca global' });
    await user.type(box, 'web');
    expect(await screen.findByRole('option', { name: /web-02/ })).toBeInTheDocument();
    expect(mock.to('GET', '/api/devices').at(-1)!.query.get('q')).toBe('web');
    // A viewer gets no IOC hunt.
    expect(screen.queryByRole('option', { name: /Caçar/ })).not.toBeInTheDocument();
    await user.keyboard('{ArrowDown}');
    expect(screen.getByRole('option', { name: /web-02/ })).toHaveAttribute('aria-selected', 'true');
    await user.keyboard('{Enter}');
    expect(await screen.findByRole('heading', { name: 'web-02', level: 1 })).toBeInTheDocument();
  });

  it('"/" focuses the search when not typing elsewhere', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('viewer'), dashboard]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    await user.keyboard('/');
    expect(screen.getByRole('combobox', { name: 'Busca global' })).toHaveFocus();
  });
});

describe('shell shortcuts and preferences', () => {
  afterEach(() => {
    delete document.documentElement.dataset.density;
  });

  it('"?" lists the shortcuts in a dialog that Esc closes; "[" collapses the sidebar', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('viewer'), dashboard]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    await user.keyboard('?');
    const dialog = screen.getByRole('dialog', { name: 'Atalhos de teclado' });
    expect(within(dialog).getByText(/Ir para a busca global/)).toBeInTheDocument();
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    // The topbar button opens the same list and focus comes back to it.
    const button = screen.getByRole('button', { name: 'Atalhos de teclado (?)' });
    await user.click(button);
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Fechar' }));
    expect(button).toHaveFocus();
    await user.keyboard('[[');  // "[[" is a literal "[" for user-event
    expect(screen.getByRole('button', { name: 'Recolher menu' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('shortcuts do not fire while typing in a field', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('viewer'), dashboard]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    await user.type(screen.getByRole('combobox', { name: 'Busca global' }), 'a?[[');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Recolher menu' })).toHaveAttribute('aria-pressed', 'false');
  });

  it('the topbar switches the theme and the user menu sets the table density', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('viewer'), dashboard]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    await user.click(screen.getByRole('button', { name: 'Usar o tema escuro' }));
    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(screen.getByRole('button', { name: 'Usar o tema claro' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /menu do usuário/ }));
    await user.click(within(screen.getByRole('group', { name: 'Densidade das tabelas' })).getByRole('radio', { name: 'Compacta' }));
    expect(document.documentElement.dataset.density).toBe('compact');
    expect(window.localStorage.getItem('openedr.density')).toBe('compact');
  });

  it('an unknown address shows the 404 page with a way back', async () => {
    installFetch([...sessionRoutes('viewer'), dashboard]);
    renderApp('/nao-existe');
    expect(await screen.findByRole('heading', { name: 'Página não encontrada', level: 1 })).toBeInTheDocument();
    expect(screen.getByText('/nao-existe')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Ir para o painel' })).toHaveAttribute('href', '/');
    expect(screen.getByRole('button', { name: 'Voltar' })).toBeInTheDocument();
  });

  it('shows the tenant of the session in the top bar', async () => {
    installFetch([...sessionRoutes('viewer'), dashboard]);
    renderApp('/');
    await screen.findByRole('heading', { name: 'Visão geral', level: 1 });
    await vi.waitFor(() => expect(screen.getByTitle('Tenant (empresa) desta sessão')).toBeInTheDocument());
  });
});
