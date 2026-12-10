import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { detail, summary, typesFixture } from '../../test/policyFixtures';
import { renderApp } from '../../test/render';

const BASE = summary({
  id: 'base',
  name: 'Política base',
  is_base: true,
  priority: null,
  targets: [],
  device_count: 7,
  deviations: 2,
});
const A = summary({ id: 'pa', name: 'Servidores web', priority: 1 });
const B = summary({
  id: 'pb',
  name: 'Banco de dados',
  priority: 2,
  targets: [{ type: 'tag', value: 'env:prod' }, { type: 'device', value: 'd1', label: 'db-01' }],
  enabled: false,
});
const C = summary({ id: 'pc', name: 'Laboratório', priority: 3, published_version: null, latest_version: 1, targets: [] });

function listRoutes(): Route[] {
  return [['GET', '/api/policies', () => json(200, { items: [BASE, C, A, B] })]];
}

describe('Políticas: lista por tipo', () => {
  it('shows the ordered list with the base policy last, statuses and targets', async () => {
    const mock = installFetch([...sessionRoutes('admin'), ...listRoutes()]);
    renderApp('/policies/servers');
    const table = await screen.findByRole('table', { name: /na ordem em que são avaliadas/ });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).getByRole('link').textContent)).toEqual([
      'Servidores web',
      'Banco de dados',
      'Laboratório',
      'Política base',
    ]);
    expect(within(rows[3]).getByText('Base')).toBeInTheDocument();
    expect(within(rows[3]).getByText('Todos os servidores (fixo)')).toBeInTheDocument();
    expect(within(rows[0]).getByText('por bruno')).toBeInTheDocument();
    expect(within(rows[0]).getByText(/2 Linux/)).toBeInTheDocument();
    expect(within(rows[1]).getByText('Desativada')).toBeInTheDocument();
    expect(within(rows[1]).getByText('Tag env:prod; Dispositivo db-01')).toBeInTheDocument();
    expect(within(rows[2]).getByText('Rascunho sem publicação')).toBeInTheDocument();
    expect(within(rows[3]).getByTitle(/fora dos valores recomendados/)).toHaveTextContent('2');
    expect(mock.to('GET', '/api/policies')[0].query.get('type')).toBe('threat_protection');
    expect(mock.to('GET', '/api/policies')[0].query.get('device_type')).toBe('server');
    // the base policy cannot be moved
    expect(within(rows[3]).queryByRole('button', { name: /Mover/ })).toBeNull();
  });

  it('switches type through the tabs (URL kept)', async () => {
    const user = userEvent.setup();
    const mock = installFetch([...sessionRoutes('admin'), ...listRoutes()]);
    renderApp('/policies?type=exclusions');
    expect(await screen.findByRole('tab', { name: 'Exclusões', selected: true })).toBeInTheDocument();
    await user.click(screen.getByRole('tab', { name: 'Isolamento' }));
    expect(screen.getByRole('tab', { name: 'Isolamento', selected: true })).toBeInTheDocument();
    const types = mock.to('GET', '/api/policies').map((c) => c.query.get('type'));
    expect(types).toEqual(['exclusions', 'isolation']);
  });

  it('reorders with the arrow buttons and saves the full order of non-base policies', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...listRoutes(),
      ['POST', '/api/policies/order', () => json(200, { items: [], devices_changed: 4 })],
    ]);
    renderApp('/policies/servers');
    await screen.findByRole('table', { name: /na ordem/ });
    expect(screen.queryByRole('button', { name: 'Salvar ordem' })).toBeNull();
    // Reordering is an explicit mode: no arrows until "Editar ordem".
    expect(screen.queryByRole('button', { name: /Mover/ })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'Editar ordem' }));
    await user.click(screen.getByRole('button', { name: 'Mover Laboratório para cima' }));
    await user.click(screen.getByRole('button', { name: 'Mover Laboratório para cima' }));
    expect(screen.getByRole('button', { name: 'Mover Laboratório para cima' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Mover Servidores web para baixo' }));
    await user.click(screen.getByRole('button', { name: 'Salvar ordem' }));
    expect(await screen.findByText(/Ordem salva; 4 dispositivos/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/policies/order')[0].body).toEqual({
      type: 'threat_protection',
      policy_ids: ['pc', 'pb', 'pa'],
    });
  });

  it('drag and drop changes the order too', async () => {
    const { fireEvent } = await import('@testing-library/react');
    installFetch([...sessionRoutes('admin'), ...listRoutes()]);
    renderApp('/policies/servers');
    const table = await screen.findByRole('table', { name: /na ordem/ });
    fireEvent.click(screen.getByRole('button', { name: 'Editar ordem' }));
    const rows = within(table).getAllByRole('row').slice(1);
    fireEvent.dragStart(rows[2]);
    fireEvent.dragOver(rows[0]);
    fireEvent.drop(rows[0]);
    const after = within(table).getAllByRole('row').slice(1);
    expect(within(after[0]).getByRole('link')).toHaveTextContent('Laboratório');
    expect(screen.getByRole('button', { name: 'Salvar ordem' })).toBeInTheDocument();
  });

  it('creates a policy (optionally copying another one) and opens the editor', async () => {
    const user = userEvent.setup();
    const created = detail('threat_protection', { id: 'p9', name: 'Kiosques' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...listRoutes(),
      ['POST', '/api/policies', () => json(201, created)],
      ['GET', '/api/policies/p9', () => json(200, created)],
      ['GET', '/api/policy-types', () => json(200, typesFixture())],
    ]);
    renderApp('/policies/servers');
    await screen.findByRole('table', { name: /na ordem/ });
    await user.click(screen.getByRole('button', { name: 'Nova política' }));
    const form = screen.getByRole('form', { name: 'Nova política' });
    await user.type(within(form).getByLabelText('Nome'), 'Kiosques');
    await user.selectOptions(within(form).getByLabelText('Copiar configurações de'), 'pa');
    await user.click(within(form).getByRole('button', { name: 'Criar política' }));
    expect(await screen.findByRole('heading', { name: 'Kiosques' })).toBeInTheDocument();
    expect(mock.to('POST', '/api/policies')[0].body).toEqual({
      name: 'Kiosques',
      type: 'threat_protection',
      clone_from: 'pa',
    });
  });

  it('viewers see the list read-only', async () => {
    installFetch([...sessionRoutes('viewer'), ...listRoutes()]);
    renderApp('/policies/servers');
    await screen.findByRole('table', { name: /na ordem/ });
    expect(screen.queryByRole('button', { name: 'Nova política' })).toBeNull();
    expect(screen.queryByRole('button', { name: /Mover/ })).toBeNull();
  });

  it('lists archived policies on demand', async () => {
    const user = userEvent.setup();
    const archived = summary({ id: 'old', name: 'Antiga', archived: true, priority: null });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      [
        'GET',
        '/api/policies',
        (call) => json(200, { items: call.query.get('include_archived') === 'true' ? [BASE, A, archived] : [BASE, A] }),
      ],
    ]);
    renderApp('/policies/servers');
    await screen.findByRole('table', { name: /na ordem/ });
    await user.click(screen.getByText('Políticas arquivadas'));
    expect(await screen.findByRole('link', { name: 'Antiga' })).toBeInTheDocument();
    expect(mock.to('GET', '/api/policies').some((c) => c.query.get('include_archived') === 'true')).toBe(true);
  });
});
