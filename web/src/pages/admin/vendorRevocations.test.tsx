import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { expect, it } from 'vitest';
import { installFetch, json } from '../../test/mockFetch';
import { VendorRevocationsCard } from './VendorRevocations';

it('requires a fingerprint, reason, explicit confirmation and fresh MFA before revoking', async () => {
  const user = userEvent.setup();
  const url = '/api/updates/vendor-revocations';
  const mock = installFetch([
    ['GET', url, () => json(200, { items: [], limit: 256 })],
    ['POST', url, () => json(200, { created: true, policies_queued: 1 })],
  ]);
  render(<VendorRevocationsCard />);
  await screen.findByText('Nenhuma chave revogada neste tenant.');
  expect(screen.getByRole('button', { name: 'Revogar chave' })).toBeDisabled();
  await user.type(screen.getByLabelText('SHA-256 da chave pública Ed25519'), 'a'.repeat(64));
  await user.click(screen.getByRole('button', { name: 'Revogar chave' }));
  const submit = screen.getByRole('button', { name: 'Confirmar' });
  expect(submit).toBeDisabled();
  await user.type(screen.getByLabelText('Motivo da revogação'), 'comprometimento confirmado');
  await user.type(screen.getByLabelText(/Para confirmar, digite/), 'REVOGAR');
  expect(submit).toBeDisabled();
  await user.type(screen.getByLabelText('Código do autenticador (MFA)'), '123456');
  await user.click(submit);
  await waitFor(() => expect(mock.to('POST', url)).toHaveLength(1));
  expect(mock.to('POST', url)[0].body).toEqual({ fingerprint: 'a'.repeat(64), reason: 'comprometimento confirmado', mfa_code: '123456' });
});

it('sends the confirmations the operator ticked and flags revocations without an authorization', async () => {
  const user = userEvent.setup();
  const url = '/api/updates/vendor-revocations';
  const legacy = {
    id: 'r1',
    fingerprint: 'b'.repeat(64),
    reason: 'legacy row before the signed authorization',
    created_at: '2026-10-30T12:00:00Z',
    created_by: 'u1',
    authorized: false,
  };
  const mock = installFetch([
    ['GET', url, () => json(200, { items: [legacy, { ...legacy, id: 'r2', fingerprint: 'c'.repeat(64), authorized: true }], limit: 256 })],
    ['POST', url, () => json(200, { created: true, policies_queued: 1 })],
  ]);
  render(<VendorRevocationsCard />);
  expect(await screen.findByText(/Sem autorização: não entregue/)).toBeInTheDocument();
  expect(screen.getByText('Autorizada')).toBeInTheDocument();
  await user.type(screen.getByLabelText('SHA-256 da chave pública Ed25519'), 'a'.repeat(64));
  await user.click(screen.getByRole('checkbox', { name: /raiz fixada no agente que a plataforma não conhece/ }));
  await user.click(screen.getByRole('button', { name: 'Revogar chave' }));
  await user.type(screen.getByLabelText('Motivo da revogação'), 'reserva comprometida');
  await user.type(screen.getByLabelText(/Para confirmar, digite/), 'REVOGAR');
  await user.type(screen.getByLabelText('Código do autenticador (MFA)'), '123456');
  await user.click(screen.getByRole('button', { name: 'Confirmar' }));
  await waitFor(() => expect(mock.to('POST', url)).toHaveLength(1));
  expect(mock.to('POST', url)[0].body).toEqual({
    fingerprint: 'a'.repeat(64),
    reason: 'reserva comprometida',
    mfa_code: '123456',
    acknowledge: ['unknown_key'],
  });
});
