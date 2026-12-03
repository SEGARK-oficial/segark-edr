import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { Suppression } from '../../api/content';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const counts = { block: 0, allow: 0, pending: 0 };

function entry(overrides: Partial<Suppression> = {}): Suppression {
  return {
    id: '22222222-2222-4222-8222-222222222222',
    scope: 'global',
    kind: 'rule',
    value: 'feeds.core:SUSP_Noisy',
    reason: 'auto-rollback signatures-feeds 42',
    source: 'auto_rollback',
    pack_id: null,
    created_at: '2026-11-02T10:00:00Z',
    removed_at: null,
    ...overrides,
  };
}

describe('Supressão de regras e hashes (kill-switch)', () => {
  it('a tenant admin sees only his tenant\'s entries (the API lists no platform-wide one) and suppresses a rule', async () => {
    const user = userEvent.setup();
    const mine = entry({ scope: 'tenant', source: 'manual', value: 'SUSP_Mine', reason: 'FP-12' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/reputation/hashes', () => json(200, { items: [], next_cursor: null, counts })],
      ['GET', '/api/content/suppressions', () => json(200, { items: [mine] })],
      [
        'POST',
        '/api/content/suppressions',
        (c) => json(201, entry({ id: '33333333-3333-4333-8333-333333333333', scope: 'tenant', source: 'manual', ...(c.body as object) })),
      ],
    ]);
    renderApp('/reputation?view=suppressions');
    const table = await screen.findByRole('table', { name: 'Supressões ativas' });
    expect(within(table).getByText('SUSP_Mine')).toBeInTheDocument();
    expect(within(table).queryByText('Todos os tenants')).toBeNull();
    // his own entry is his to remove; he cannot create platform-wide ones
    expect(within(table).getByRole('button', { name: 'Remover' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Todos os tenants')).toBeNull();

    const form = screen.getByRole('form', { name: 'Nova supressão' });
    const submit = within(form).getByRole('button', { name: 'Suprimir' });
    await user.type(within(form).getByLabelText('ID da regra'), 'bad id!');
    expect(submit).toBeDisabled();
    await user.clear(within(form).getByLabelText('ID da regra'));
    await user.type(within(form).getByLabelText('ID da regra'), 'SUSP_Other');
    // The reason is mandatory, and the suppression is confirmed with its reach in view.
    expect(submit).toBeDisabled();
    await user.type(within(form).getByLabelText('Motivo (fica na auditoria)'), 'FP-77');
    await user.click(submit);
    const confirm = await screen.findByRole('dialog', { name: 'Suprimir a regra SUSP_Other?' });
    expect(mock.to('POST', '/api/content/suppressions')).toHaveLength(0);
    expect(within(confirm).getByText('Esta organização')).toBeInTheDocument();
    await user.click(within(confirm).getByRole('button', { name: 'Suprimir' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/content/suppressions')).toHaveLength(1));
    expect(mock.to('POST', '/api/content/suppressions')[0].body).toEqual({
      kind: 'rule',
      value: 'SUSP_Other',
      reason: 'FP-77',
      scope: 'tenant',
    });
  });

  it('a platform administrator can suppress for every tenant and remove the global entry', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin', { is_platform_admin: true }),
      ['GET', '/api/reputation/hashes', () => json(200, { items: [], next_cursor: null, counts })],
      ['GET', '/api/content/suppressions', () => json(200, { items: [entry()] })],
      ['DELETE', /^\/api\/content\/suppressions\//, () => json(200, entry({ removed_at: '2026-11-02T11:00:00Z' }))],
    ]);
    renderApp('/reputation?view=suppressions');
    const table = await screen.findByRole('table', { name: 'Supressões ativas' });
    expect(screen.getByLabelText('Todos os tenants')).toBeInTheDocument();
    await user.click(within(table).getByRole('button', { name: 'Remover' }));
    await user.click(await screen.findByRole('button', { name: 'Remover supressão' }));
    await vi.waitFor(() => expect(mock.to('DELETE', /^\/api\/content\/suppressions\//)).toHaveLength(1));
  });
});
