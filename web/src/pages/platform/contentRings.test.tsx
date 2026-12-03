import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import type { ContentRings, RollbackRequest } from '../../api/content';
import { installFetch, json } from '../../test/mockFetch';
import { ContentRingsCard } from './ContentRings';

const request: RollbackRequest = {
  id: '44444444-4444-4444-8444-444444444444',
  pack: { id: 'p2', channel: 'signatures-feeds', sequence: 2 },
  slot: 'signatures-feeds',
  status: 'pending',
  hosts: 12,
  tenants: 4,
  offending: { 'feeds.core:Bad': { devices: 8, weighted: 3, tenants: 3 } },
  created_at: '2026-11-05T10:00:00Z',
  decided_at: null,
  decision_reason: '',
};

const rings: ContentRings = {
  rings: ['internal', 'broad'],
  items: [
    {
      ring: 'broad',
      slot: 'signatures-feeds',
      pack: null,
      since: null,
      pinned: false,
      gate: {
        source: 'internal',
        candidate: { id: 'p2', sequence: 2 },
        soak_hours: 0,
        elapsed_hours: 1,
        hosts: 1,
        min_hosts: 1,
        refused: 0,
        max_detect_pct: 2,
        worst_rule: null,
        detect_pct: 0,
        worst_tenants: 0,
        tenants_needed: 1,
        auto: true,
        passed: false,
        blockers: ['rollback_pending'],
      },
      notes: ['gate_blocked'],
    },
  ],
  auto: true,
  soak_hours: 0,
  max_detect_pct: 2,
  min_tenants: 3,
  rollbacks: [request],
};

it('shows the paused track and lets a platform admin dismiss the rollback request with a reason', async () => {
  const user = userEvent.setup();
  const dismiss = `/api/content/rollbacks/${request.id}/dismiss`;
  const mock = installFetch([
    ['GET', '/api/content/rings', () => json(200, rings)],
    ['POST', dismiss, () => json(200, { ...request, status: 'dismissed', decision_reason: 'surto real' })],
  ]);
  render(<ContentRingsCard />);
  const table = await screen.findByRole('table', { name: 'Pedidos de rollback de conteúdo' });
  expect(within(table).getByText('feeds.core:Bad')).toBeInTheDocument();
  expect(within(table).getByText(/8 hosts \(peso 3\) de 3 tenants/)).toBeInTheDocument();
  expect(screen.getByText('trilha pausada: pedido de rollback aguardando decisão')).toBeInTheDocument();
  await user.click(within(table).getByRole('button', { name: 'Descartar' }));
  const submit = screen.getByRole('button', { name: 'Descartar pedido' });
  expect(submit).toBeDisabled();
  await user.type(screen.getByLabelText('Motivo'), 'surto real');
  await user.click(submit);
  await waitFor(() => expect(mock.to('POST', dismiss)).toHaveLength(1));
  expect(mock.to('POST', dismiss)[0].body).toEqual({ reason: 'surto real' });
});

it('confirms the rollback through its own endpoint', async () => {
  const user = userEvent.setup();
  const confirm = `/api/content/rollbacks/${request.id}/confirm`;
  const mock = installFetch([
    ['GET', '/api/content/rings', () => json(200, rings)],
    ['POST', confirm, () => json(200, { ...request, status: 'confirmed' })],
  ]);
  render(<ContentRingsCard />);
  const table = await screen.findByRole('table', { name: 'Pedidos de rollback de conteúdo' });
  await user.click(within(table).getByRole('button', { name: 'Confirmar rollback' }));
  const dialog = await screen.findByRole('dialog');
  await user.click(within(dialog).getByRole('button', { name: 'Confirmar rollback' }));
  await waitFor(() => expect(mock.to('POST', confirm)).toHaveLength(1));
  expect(mock.to('POST', confirm)[0].body).toEqual({ reason: '' });
});
