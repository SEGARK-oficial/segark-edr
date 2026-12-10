import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { Peripheral } from '../../api/fleetControls';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { detail, summary, version } from '../../test/policyFixtures';
import { renderApp } from '../../test/render';

const peripheral = (o: Partial<Peripheral>): Peripheral => ({
  key: 'usb:0951:1666:001a',
  vid: '0951',
  pid: '1666',
  serial: '001A',
  instance_id: null,
  name: 'Kingston DataTraveler',
  category: 'removable_storage',
  platforms: ['windows'],
  hosts: 2,
  events: 5,
  blocked: 3,
  read_only: 0,
  audit: 0,
  not_enforced: 0,
  allowed: 0,
  requested: 2,
  last_result: 'requested',
  last_seen: '2026-12-10T12:00:00Z',
  last_device_id: 'd1',
  last_hostname: 'note-fin-042',
  last_user: 'ACME\\joana',
  ...o,
});

const KINGSTON = peripheral({});
const YUBIKEY = peripheral({ key: 'usb:1050:0407:', vid: '1050', pid: '0407', serial: null, name: 'YubiKey', category: 'usb_other', blocked: 0, requested: 0, allowed: 9, last_result: 'allowed' });
const PHONE = peripheral({ key: 'usb:04e8:6860:r58', vid: '04e8', pid: '6860', serial: 'R58', name: 'Galaxy', category: 'portable_devices', requested: 0, last_result: 'blocked' });

const USB_POLICY = summary({ id: 'dc1', name: 'USB financeiro', type: 'device_control', device_type: 'workstation', device_count: 31 });
const USB_CONTENT = { device_control: { v: 2, mode: 'enforce', defaults: {}, exceptions: [{ id: 'yubikey', vid: '1050', access: 'allow' }] } };

function routes(extra: Route[] = []): Route[] {
  return [
    ...sessionRoutes('admin'),
    ['GET', '/api/device-control/devices', () => json(200, { items: [KINGSTON, YUBIKEY, PHONE], from: 'a', to: 'b', truncated: false })],
    [
      'GET',
      '/api/policies',
      (call) => json(200, { items: call.query.get('device_type') === 'workstation' ? [USB_POLICY] : [] }),
    ],
    [
      'GET',
      '/api/devices/d1/effective-policies',
      () => json(200, { device_id: 'd1', hostname: 'note-fin-042', types: [{ type: 'device_control', policy: { id: 'dc1', name: 'USB financeiro', is_base: false } }] }),
    ],
    ...extra,
  ];
}

describe('USB e periféricos', () => {
  it('a block the agent could not apply is its own result, with the reason; a Windows arrival is not a decision', async () => {
    const user = userEvent.setup();
    const failed = peripheral({ key: 'usb:0781:5581:', vid: '0781', pid: '5581', serial: null, name: 'SanDisk', blocked: 0, requested: 0, not_enforced: 1, last_result: 'not_enforced' });
    const arrived = peripheral({ key: 'usb:046d:085e:', vid: '046d', pid: '085e', serial: null, name: 'Logitech BRIO', blocked: 0, requested: 0, last_result: '' });
    const event = (o: object) => ({
      observed_at: '2026-12-10T12:00:00Z', device_id: 'd1', hostname: 'note-01', platform: 'linux', category: 'removable_storage',
      vid: '0781', pid: '5581', serial: null, instance_id: '1-2', name: 'SanDisk', user: null, exception_id: null, access: null,
      mode: null, policy_rev: 'r1', key: 'usb:0781:5581:', layer: 'none', reason: null, ...o,
    });
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/device-control/devices', () => json(200, { items: [failed, arrived], from: 'a', to: 'b', truncated: false })],
      [
        'GET',
        '/api/device-control/events',
        () =>
          json(200, {
            items: [
              event({ event: 'would_block', result: 'not_enforced', reason: 'system_disk' }),
              event({ platform: 'windows', event: 'connected', result: '', layer: 'pnp', name: 'Logitech BRIO', key: 'usb:046d:085e:' }),
            ],
            next_cursor: null,
          }),
      ],
    ]);
    renderApp('/device-control');
    const table = await screen.findByRole('table');
    const totals = screen.getByRole('group', { name: 'Dispositivos por resultado' });
    expect(within(totals).getByRole('button', { name: /Não impostos/ })).toHaveTextContent('1');
    expect(within(table).getByText('Não imposto')).toBeInTheDocument();
    const brio = within(table).getByText('Logitech BRIO').closest('tr') as HTMLElement;
    expect(within(brio).getByText('Conectado')).toBeInTheDocument(); // only arrivals: no decision to show
    await user.click(screen.getByRole('tab', { name: 'Eventos' }));
    const events = await screen.findByRole('table', { name: /Eventos de USB/ });
    expect(within(events).getByText('é o disco do sistema')).toBeInTheDocument();
    expect(within(events).getByText('Conectado')).toBeInTheDocument();
  });

  it('each total filters the list to exactly what it counts', async () => {
    const user = userEvent.setup();
    installFetch(routes());
    const { router } = renderApp('/device-control');
    const table = await screen.findByRole('table');
    const totals = screen.getByRole('group', { name: 'Dispositivos por resultado' });
    const blocked = within(totals).getByRole('button', { name: /Bloqueados/ });
    expect(blocked).toHaveTextContent('2');
    expect(within(table).getAllByRole('row')).toHaveLength(4);
    await user.click(blocked);
    expect(blocked).toHaveAttribute('aria-pressed', 'true');
    expect(router.state.location.search).toContain('result=blocked');
    const rows = within(screen.getByRole('table')).getAllByRole('row').slice(1);
    expect(rows.map((r) => within(r).getByText(/Kingston|Galaxy|YubiKey/).textContent)).toEqual(['Kingston DataTraveler', 'Galaxy']);
    // pressing the active total again shows everything
    await user.click(blocked);
    expect(within(screen.getByRole('table')).getAllByRole('row')).toHaveLength(4);
  });

  it('releases a device seen on a host: the exception goes into the policy in force there, as a published version', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes([
        ['GET', '/api/policies/dc1', () => json(200, detail('device_control', { ...USB_POLICY, versions: [version(1, { state: 'published', content: USB_CONTENT })] }))],
        ['POST', '/api/policies/dc1/versions', () => json(201, version(2))],
        ['POST', '/api/policies/dc1/versions/2/publish', () => json(200, { ...version(2, { state: 'published' }), approval_required: false, devices_changed: 31 })],
      ]),
    );
    renderApp('/device-control');
    await user.click(await screen.findByRole('button', { name: 'Definir acesso: Kingston DataTraveler' }));
    const dialog = await screen.findByRole('dialog', { name: /Definir acesso: Kingston DataTraveler/ });
    // asked to be released: "Liberar" comes chosen, for this unit (serial), in the policy in force on the host
    expect(within(dialog).getByRole('radio', { name: /Liberar/ })).toBeChecked();
    expect(within(dialog).getByRole('radio', { name: /Só esta unidade/ })).toBeChecked();
    expect(await within(dialog).findByRole('combobox', { name: 'Política' })).toHaveValue('dc1');
    expect(within(dialog).getByText(/aplica em 31 dispositivos/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Publicar na política' }));
    expect(await screen.findByText(/Kingston DataTraveler: liberado em USB financeiro; 31 dispositivos atualizados/)).toBeInTheDocument();
    const body = mock.to('POST', '/api/policies/dc1/versions')[0].body as { content: typeof USB_CONTENT; note: string };
    expect(body.content.device_control.exceptions).toEqual([
      { id: 'yubikey', vid: '1050', access: 'allow' },
      { id: 'kingston-datatraveler', vid: '0951', pid: '1666', serial: '001A', access: 'allow', label: 'Kingston DataTraveler' },
    ]);
    expect(body.note).toMatch(/Exceção adicionada: Kingston DataTraveler liberado/);
    expect(mock.to('POST', '/api/policies/dc1/versions/2/publish')).toHaveLength(1);
  });

  it('refuses to publish on top of a draft nobody published (it would go out with the exception)', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes([
        [
          'GET',
          '/api/policies/dc1',
          () =>
            json(
              200,
              detail('device_control', {
                ...USB_POLICY,
                latest_version: 2,
                versions: [version(1, { state: 'published', content: USB_CONTENT }), version(2, { content: USB_CONTENT })],
              }),
            ),
        ],
      ]),
    );
    renderApp('/device-control');
    await user.click(await screen.findByRole('button', { name: 'Definir acesso: Galaxy' }));
    const dialog = await screen.findByRole('dialog', { name: /Galaxy/ });
    // a phone is not storage-only: read-only is offered only where it exists
    expect(within(dialog).getByRole('radio', { name: /Somente leitura/ })).not.toBeDisabled();
    await within(dialog).findByRole('combobox', { name: 'Política' });
    await user.click(within(dialog).getByRole('button', { name: 'Publicar na política' }));
    expect(await within(dialog).findByText(/versão 2 em rascunho, não publicada/)).toBeInTheDocument();
    await waitFor(() => expect(mock.to('POST', '/api/policies/dc1/versions')).toHaveLength(0));
  });

  it('read-only is not offered for a device that does not store files', async () => {
    const user = userEvent.setup();
    installFetch(routes());
    renderApp('/device-control');
    await user.click(await screen.findByRole('button', { name: 'Definir acesso: YubiKey' }));
    const dialog = await screen.findByRole('dialog', { name: /YubiKey/ });
    expect(within(dialog).getByRole('radio', { name: /Somente leitura/ })).toBeDisabled();
    // no serial: the model is the only scope, so the choice is not asked
    expect(within(dialog).queryByRole('group', { name: 'Vale para' })).toBeNull();
  });

  it('analysts see the devices but only administrators change access', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/device-control/devices', () => json(200, { items: [KINGSTON], from: 'a', to: 'b', truncated: false })],
    ]);
    renderApp('/device-control');
    expect(await screen.findByText('Kingston DataTraveler')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Definir acesso/ })).toBeNull();
    expect(screen.getByRole('link', { name: 'Eventos' })).toHaveAttribute('href', `/device-control?tab=events&key=${encodeURIComponent(KINGSTON.key)}`);
  });
});
