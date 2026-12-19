import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { EncryptionDevice, EncryptionFleet } from '../../api/fleetControls';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const dev = (o: Partial<EncryptionDevice>): EncryptionDevice => ({
  device_id: 'd1',
  hostname: 'note-01',
  os: 'windows',
  os_name: 'Windows 11 Pro',
  device_type: 'workstation',
  online: true,
  last_status_at: '2026-12-10T12:00:00Z',
  state: 'protected',
  attention: false,
  reasons: [],
  mode: 'enforce',
  compliant: true,
  tpm: 'ready',
  managed_by: 'none',
  escrow_verify: 'ok',
  reboot_pending: false,
  error: null,
  policy_error: null,
  volumes: [{ mount: 'C:', kind: 'os', protection: 'on', conversion: 'fully_encrypted', percent: 100, escrowed: true }],
  recovery_keys: 1,
  ...o,
});

const ITEMS = [
  dev({ device_id: 'd1', hostname: 'note-01' }),
  dev({ device_id: 'd2', hostname: 'note-02', state: 'unprotected', compliant: false, recovery_keys: 0 }),
  dev({ device_id: 'd3', hostname: 'note-03', attention: true, reasons: ['escrow_missing'], recovery_keys: 0 }),
];
const SUMMARY = { total: 3, protected: 2, pending: 0, unprotected: 1, not_supported: 0, not_reported: 0, attention: 1, escrow_missing: 1 };

function fleet(state: string | null): EncryptionFleet {
  const items = ITEMS.filter((d) => !state || (state === 'attention' ? d.attention : d.state === state));
  return { summary: SUMMARY, items, next_cursor: null };
}

describe('Criptografia', () => {
  it('the totals come from the server and each one asks the server for the list it counts', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/disk-encryption/devices', (call) => json(200, fleet(call.query.get('state')))],
    ]);
    const { router } = renderApp('/encryption');
    // the totals group shows "—" until the answer arrives: wait for the data, not for the group
    expect(await screen.findByText(/3 dispositivos ativos/)).toBeInTheDocument();
    const totals = screen.getByRole('group', { name: 'Estado da criptografia' });
    const unprotected = within(totals).getByRole('button', { name: /Desprotegidos/ });
    expect(unprotected).toHaveTextContent('1');
    expect(within(totals).getByRole('button', { name: /Pedem atenção/ })).toHaveTextContent('1 sem senha guardada');
    await user.click(unprotected);
    expect(router.state.location.search).toBe('?state=unprotected');
    expect(mock.to('GET', '/api/disk-encryption/devices').at(-1)?.query.get('state')).toBe('unprotected');
    const rows = within(await screen.findByRole('table', { name: /desprotegido/ })).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(1);
    expect(within(rows[0]).getByRole('link', { name: 'note-02' })).toHaveAttribute('href', '/devices/d2?tab=controls');
  });

  it('says when a protected Windows disk has no recovery password kept', async () => {
    installFetch([...sessionRoutes('viewer'), ['GET', '/api/disk-encryption/devices', () => json(200, fleet(null))]]);
    renderApp('/encryption');
    const row = (await screen.findByRole('link', { name: 'note-03' })).closest('tr') as HTMLElement;
    expect(within(row).getByText('senha de recuperação não guardada')).toBeInTheDocument();
    expect(within(row).getByText('Não guardada')).toBeInTheDocument();
  });

  it('the RF-DC01 case: an unarmed system volume says why (boot configuration) and what the agent read', async () => {
    const held = dev({
      device_id: 'd9',
      hostname: 'rf-dc01',
      device_type: 'server',
      state: 'unprotected',
      compliant: false,
      attention: true,
      reasons: ['boot_config_unknown'],
      recovery_keys: 0,
      volumes: [
        {
          mount: 'C:',
          kind: 'os',
          protection: 'off',
          conversion: 'fully_decrypted',
          percent: 0,
          escrowed: false,
          reason: 'boot_config_unknown',
          blocked: 'boot_config_unknown',
          boot_detail: 'leitura da BCD falhou: OpenStore: 0x80041006',
        },
      ],
    });
    const locate = dev({
      device_id: 'd10',
      hostname: 'rf-wks02',
      state: 'unprotected',
      attention: true,
      reasons: ['boot_config_locate'],
      volumes: [{ mount: 'C:', kind: 'os', protection: 'off', conversion: 'fully_decrypted', percent: 0, escrowed: false, reason: 'boot_config_locate' }],
    });
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/disk-encryption/devices', () => json(200, { summary: SUMMARY, items: [held, locate], next_cursor: null })],
    ]);
    renderApp('/encryption');
    const row = (await screen.findByRole('link', { name: 'rf-dc01' })).closest('tr') as HTMLElement;
    const unknown = 'Configuração de boot não confirmada: o agente não armou por segurança';
    // the attention reason and the volume both say it, in words; the agent's read goes along
    expect(within(row).getAllByText(unknown)).toHaveLength(2);
    expect(within(row).getByText('leitura da BCD falhou: OpenStore: 0x80041006')).toBeInTheDocument();
    expect(within(row).queryByText('boot_config_unknown')).not.toBeInTheDocument();
    const other = (await screen.findByRole('link', { name: 'rf-wks02' })).closest('tr') as HTMLElement;
    expect(within(other).getAllByText(/Entrada de boot por busca \(locate\): rode bcdboot C:\\Windows/)).toHaveLength(2);
  });

  it('the help desk finds a recovery password by its key ID and an administrator reveals it there', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('admin'),
      [
        'GET',
        '/api/recovery-keys',
        () =>
          json(200, [
            { id: 'k7', volume_id: 'v', mount: 'C:', protector_id: 'p', key_id: '1A2B3C4D', created_at: null, state: 'active', revealed_at: null, revealed_by: null, device_id: 'd7', device_hostname: 'notebook-07' },
          ]),
      ],
    ]);
    renderApp('/encryption?tab=keys');
    const form = await screen.findByRole('form', { name: 'Buscar senha pela ID da chave' });
    await user.type(within(form).getByLabelText(/ID da chave/), '1a2b3c4d');
    await user.click(within(form).getByRole('button', { name: 'Buscar' }));
    await user.click(await screen.findByRole('button', { name: 'Revelar a senha de C: em notebook-07' }));
    expect(await screen.findByRole('dialog')).toHaveTextContent(/notebook-07/);
    expect(screen.getByRole('link', { name: /Ver quem revelou senhas/ })).toHaveAttribute(
      'href',
      '/audit?action=device.recovery_key.reveal',
    );
  });

  it('viewers see the fleet but not the recovery passwords', async () => {
    installFetch([...sessionRoutes('viewer'), ['GET', '/api/disk-encryption/devices', () => json(200, fleet(null))]]);
    renderApp('/encryption?tab=keys');
    expect(await screen.findByText(/papel de respondedor|respondedor/i)).toBeInTheDocument();
    expect(screen.queryByRole('form', { name: 'Buscar senha pela ID da chave' })).toBeNull();
  });
});
