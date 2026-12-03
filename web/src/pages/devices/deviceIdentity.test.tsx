import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { Device, DeviceIdentity } from '../../api/types';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

function identity(over: Partial<DeviceIdentity> = {}): DeviceIdentity {
  return {
    proof_of_possession: true,
    state: 'ok',
    key_source: 'enroll',
    key_registered_at: '2026-11-01T10:00:00Z',
    public_key_prefix: 'ab12cd34ef56ab78',
    last_pop_at: '2026-11-01T12:00:00Z',
    baseline_set_at: '2026-11-01T10:00:00Z',
    baseline_seen_at: '2026-11-01T12:00:00Z',
    changed_seen_at: null,
    state_changed_at: null,
    last_pop_failure: null,
    last_pop_failure_at: null,
    components: { machine_id: true, product_uuid: false, macs: 2 },
    ...over,
  };
}

function routes(device: Device): Route[] {
  return [
    ['GET', `/api/devices/${device.id}`, () => json(200, device)],
    ['GET', `/api/devices/${device.id}/policy`, () => json(200, { effective: {}, announced_kinds: '', desired: null, applied: null, in_sync: true })],
    ['GET', `/api/devices/${device.id}/timeline`, () => json(200, { buckets: [] })],
    ['GET', '/api/actions', () => json(200, { items: [], total: 0 })],
  ];
}

describe('device identity (agent package D)', () => {
  it('shows the proof of possession and the baseline; a viewer gets no buttons', async () => {
    installFetch([...sessionRoutes('viewer'), ...routes(deviceFixture({ identity: identity() }))]);
    renderApp('/devices/d1?tab=diagnostics');
    const card = await screen.findByRole('region', { name: 'Identidade do dispositivo' });
    expect(within(card).getByText('Prova de posse ativa')).toBeInTheDocument();
    expect(within(card).getByText('Confere com a linha de base')).toBeInTheDocument();
    expect(within(card).getByText('machine-id, 2 MACs')).toBeInTheDocument();
    expect(within(card).getByText(/ab12cd34ef56ab78/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Redefinir identidade' })).not.toBeInTheDocument();
    expect(screen.queryByText('clone')).not.toBeInTheDocument();
  });

  it('a legacy agent shows that the session renews without proof', async () => {
    const legacy = identity({ proof_of_possession: false, key_source: null, public_key_prefix: null, components: null });
    installFetch([...sessionRoutes('admin'), ...routes(deviceFixture({ identity: legacy }))]);
    renderApp('/devices/d1?tab=diagnostics');
    expect(await screen.findByText('Sem prova de posse')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Redefinir identidade' })).not.toBeInTheDocument();
  });

  it('a clone is flagged in the header and the admin accepts the new hardware with a reason', async () => {
    const user = userEvent.setup();
    const cloned = deviceFixture({
      identity: identity({ state: 'cloned', changed_seen_at: '2026-11-01T12:05:00Z', last_pop_failure: 'pop_key_mismatch', last_pop_failure_at: '2026-11-01T12:06:00Z' }),
    });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(cloned),
      ['POST', '/api/devices/d1/identity', () => json(200, deviceFixture({ identity: identity() }))],
    ]);
    renderApp('/devices/d1?tab=diagnostics');
    expect(await screen.findByText('clone')).toBeInTheDocument();
    expect(screen.getByText('Clone: duas cópias vivas')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('410 (cloned)');
    expect(screen.getByText(/outra chave/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Aceitar nova impressão digital' }));
    const dialog = screen.getByRole('dialog');
    const confirm = within(dialog).getByRole('button', { name: 'Aceitar' });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox'), 'placa trocada');
    await user.click(confirm);
    expect(await screen.findByText('Nova linha de base aceita.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/devices/d1/identity')[0].body).toEqual({ action: 'rebaseline', reason: 'placa trocada' });
    expect(await screen.findByText('Confere com a linha de base')).toBeInTheDocument();
  });

  it('the admin resets the identity of a host that lost its key', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(deviceFixture({ identity: identity({ last_pop_failure: 'pop_key_mismatch' }) })),
      [
        'POST',
        '/api/devices/d1/identity',
        () => json(200, deviceFixture({ identity: identity({ proof_of_possession: false, public_key_prefix: null, key_source: null }) })),
      ],
    ]);
    renderApp('/devices/d1?tab=diagnostics');
    expect(screen.queryByRole('button', { name: 'Aceitar nova impressão digital' })).not.toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: 'Redefinir identidade' }));
    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByRole('textbox'), 'chave perdida no reinstall');
    await user.click(within(dialog).getByRole('button', { name: 'Redefinir' }));
    expect(await screen.findByText(/Identidade redefinida/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/devices/d1/identity')[0].body).toEqual({ action: 'reset', reason: 'chave perdida no reinstall' });
    expect(await screen.findByText('Sem prova de posse')).toBeInTheDocument();
  });
});
