import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { Action } from '../../api/types';
import { apiError, installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const ME = '11111111-1111-4111-8111-111111111111';

function action(overrides: Partial<Action> = {}): Action {
  return {
    id: 'act1',
    device_id: 'd1',
    app_id: 'LiveQuery',
    kind: 'LiveQuery',
    payload: { sql: 'SELECT pid, name FROM processes' },
    state: 'succeeded',
    reason: 'triagem do alerta',
    requested_by: 'someone-else',
    approved_by: null,
    created_at: '2026-10-21T20:00:00Z',
    expires_at: '2026-10-21T20:15:00Z',
    delivered_at: '2026-10-21T20:00:05Z',
    accepted_at: '2026-10-21T20:00:06Z',
    completed_at: '2026-10-21T20:00:09Z',
    delivery_count: 1,
    result: { result_status: 'success', result_data_bytes: 120 },
    signed: true,
    events: [
      { at: '2026-10-21T20:00:00Z', from: null, to: 'queued', actor: `user:${ME}`, detail: { reason: 'triagem' } },
      { at: '2026-10-21T20:00:09Z', from: 'accepted', to: 'succeeded', actor: 'agent', detail: {} },
    ],
    ...overrides,
  };
}

describe('Ações', () => {
  it('renders a LiveQuery result as a table', async () => {
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/actions/act1', () => json(200, action())],
      [
        'GET',
        '/api/actions/act1/result',
        () =>
          json(200, {
            status: 'success',
            reason: null,
            message: null,
            data_truncated: true,
            live_query: {
              columns: [
                { name: 'pid', type: 'INTEGER' },
                { name: 'name', type: 'TEXT' },
              ],
              rows: [
                [1, 'systemd'],
                [742, null],
              ],
            },
            data: null,
          }),
      ],
    ]);
    renderApp('/response/actions/act1');
    const table = await screen.findByRole('table', { name: 'Resultado do LiveQuery' });
    const headers = within(table).getAllByRole('columnheader').map((th) => th.textContent);
    expect(headers).toEqual(['pid INTEGER', 'name TEXT']);
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).getAllByRole('cell').map((c) => c.textContent))).toEqual([
      ['1', 'systemd'],
      ['742', '∅'],
    ]);
    expect(screen.getByText(/resultado foi truncado/)).toBeInTheDocument();
    expect(mock.to('GET', '/api/actions/act1/result')).toHaveLength(1);
  });

  it('renders other results as formatted JSON', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/actions/act1', () => json(200, action({ app_id: 'AV', kind: 'ScanNow', payload: {} }))],
      [
        'GET',
        '/api/actions/act1/result',
        () => json(200, { status: 'success', reason: null, message: 'scan done', data_truncated: false, live_query: null, data: { scanned: 1200, threats: 0 } }),
      ],
    ]);
    renderApp('/response/actions/act1');
    const pre = await screen.findByLabelText('Dados do resultado');
    expect(pre.textContent).toBe(JSON.stringify({ scanned: 1200, threats: 0 }, null, 2));
    expect(screen.getByText('scan done')).toBeInTheDocument();
  });

  it('an action the agent cancelled (ack skipped, code 125) reads as cancelled, not rejected', async () => {
    const cancelled = action({
      app_id: 'ISOLATION',
      kind: 'Isolation',
      payload: { enabled: true },
      state: 'cancelled',
      result: { agent_status: 'skipped', code: 125, summary: 'cancelled (signed Cancel)', truncated: false },
    });
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/actions/act1', () => json(200, cancelled)],
      ['GET', '/api/actions/act1/result', () => json(200, { state: 'cancelled', available: false })],
    ]);
    renderApp('/response/actions/act1');
    expect(await screen.findByText(/Cancelada no host pelo agente antes de concluir/)).toBeInTheDocument();
    expect(screen.getAllByText('Cancelada').length).toBeGreaterThan(0);
    expect(screen.queryByText('Rejeitada pelo agente')).toBeNull();
  });

  it('says so when the agent has not sent the result yet (available: false)', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/actions/act1', () => json(200, action({ state: 'succeeded' }))],
      ['GET', '/api/actions/act1/result', () => json(200, { state: 'succeeded', available: false })],
    ]);
    renderApp('/response/actions/act1');
    expect(await screen.findByText('O agente ainda não enviou o resultado desta ação.')).toBeInTheDocument();
  });

  it('accepts LiveQuery columns as names and rows as objects', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/actions/act1', () => json(200, action())],
      [
        'GET',
        '/api/actions/act1/result',
        () =>
          json(200, {
            available: true,
            status: 'success',
            data_truncated: false,
            live_query: { columns: ['pid', 'name'], rows: [{ pid: 7, name: 'cron' }], row_count: 1 },
            data: null,
          }),
      ],
    ]);
    renderApp('/response/actions/act1');
    const table = await screen.findByRole('table', { name: 'Resultado do LiveQuery' });
    expect(within(table).getAllByRole('cell').map((c) => c.textContent)).toEqual(['7', 'cron']);
  });

  it('approval: explains four eyes and refuses self-approval in the UI', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/actions/act1', () => json(200, action({ app_id: 'CORE', kind: 'RunCommands', payload: { commands: ['collect_logs'] }, state: 'requested', requested_by: ME, result: {} }))],
    ]);
    renderApp('/response/actions/act1');
    expect(await screen.findByRole('heading', { name: 'Aprovação (quatro olhos)' })).toBeInTheDocument();
    expect(screen.getAllByText(/Regra dos quatro olhos/).length).toBeGreaterThan(0);
    expect(screen.getByRole('button', { name: 'Aprovar' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Cancelar ação' })).toBeEnabled();
  });

  it('approval by another admin; a server 403 four_eyes is shown in the dialog', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/actions/act1', () => json(200, action({ app_id: 'CORE', kind: 'RunCommands', payload: { commands: ['x'] }, state: 'requested', result: {} }))],
      ['POST', '/api/actions/act1/approve', () => apiError(403, 'four_eyes', 'an account created by the requester cannot approve their request')],
    ]);
    renderApp('/response/actions/act1');
    await user.click(await screen.findByRole('button', { name: 'Aprovar' }));
    const dialog = screen.getByRole('dialog', { name: 'Aprovar esta ação?' });
    await user.click(within(dialog).getByRole('button', { name: 'Aprovar' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/quatro olhos/);
    expect(within(dialog).getByRole('alert')).toHaveTextContent(/created by the requester/);
    expect(mock.to('POST', '/api/actions/act1/approve')).toHaveLength(1);
    await user.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('queue filters by state', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/actions', () => json(200, { items: [action({ state: 'queued', result: {} })], total: 1 })],
    ]);
    renderApp('/response?tab=actions');
    expect(await screen.findByRole('link', { name: 'LiveQuery (SQL)' })).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText('Estado exato'), 'failed');
    await screen.findByRole('link', { name: 'LiveQuery (SQL)' });
    expect(mock.to('GET', '/api/actions').at(-1)!.query.get('state')).toBe('failed');
  });
});

describe('Ações: estados da fila', () => {
  it('an empty queue says what fills it; an error offers to try again', async () => {
    installFetch([...sessionRoutes('viewer'), ['GET', '/api/actions', () => json(200, { items: [], total: 0 })]]);
    renderApp('/response?tab=actions');
    expect(await screen.findByText('Nenhuma ação enviada ainda')).toBeInTheDocument();
    cleanup();
    installFetch([...sessionRoutes('viewer'), ['GET', '/api/actions', () => json(503, { error: { code: 'x', message: 'y' } })]]);
    renderApp('/response?tab=actions');
    expect(await screen.findByRole('button', { name: 'Tentar de novo' })).toBeInTheDocument();
  });

  it('"Aguardando aprovação" is a toggle that keeps the four-eyes queue one click away', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/actions', () => json(200, { items: [action({ state: 'requested', result: {} })], total: 1 })],
    ]);
    renderApp('/response?tab=actions');
    const table = await screen.findByRole('table', { name: 'Fila de ações' });
    // A request waiting for a second administrator stands out in the list.
    expect(within(table).getAllByRole('row')[1]).toHaveClass('row-highlight');
    const pending = screen.getByRole('button', { name: 'Aguardando aprovação' });
    await user.click(pending);
    await vi.waitFor(() => expect(mock.to('GET', '/api/actions').at(-1)!.query.get('state')).toBe('requested'));
    expect(screen.getByRole('button', { name: 'Aguardando aprovação' })).toHaveAttribute('aria-pressed', 'true');
    await user.click(screen.getByRole('button', { name: 'Aguardando aprovação' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/actions').at(-1)!.query.get('state')).toBeNull());
  });
});

describe('Ações remotas em Auditoria e histórico', () => {
  it('old addresses keep working: the queue keeps its filters and a deep link opens the detail', async () => {
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/actions', () => json(200, { items: [action({ state: 'failed', result: {} })], total: 1 })],
      ['GET', '/api/actions/act1', () => json(200, action())],
      ['GET', '/api/actions/act1/result', () => json(200, { status: 'success', reason: null, message: null, data_truncated: false })],
    ]);
    const first = renderApp('/acoes?state=failed&device_id=d1');
    expect(await screen.findByRole('heading', { name: 'Auditoria e histórico', level: 1 })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Ações remotas' })).toHaveAttribute('aria-selected', 'true');
    // The viewer can only see the action history.
    expect(screen.getAllByRole('tab').map((t) => t.textContent)).toEqual(['Ações remotas']);
    const link = await screen.findByRole('link', { name: 'LiveQuery (SQL)' });
    expect(link).toHaveAttribute('href', '/response/actions/act1');
    const query = mock.to('GET', '/api/actions').at(-1)!.query;
    expect(query.get('state')).toBe('failed');
    expect(query.get('device_id')).toBe('d1');
    first.unmount();

    renderApp('/acoes/act1');
    expect(await screen.findByRole('heading', { name: 'LiveQuery (SQL)', level: 1 })).toBeInTheDocument();
    const crumbs = screen.getByRole('navigation', { name: 'Trilha de navegação' });
    expect(within(crumbs).getByRole('link', { name: 'Auditoria e histórico' })).toHaveAttribute('href', '/response');
    expect(within(crumbs).getByRole('link', { name: 'Ações remotas' })).toHaveAttribute('href', '/response?tab=actions');
  });
});
