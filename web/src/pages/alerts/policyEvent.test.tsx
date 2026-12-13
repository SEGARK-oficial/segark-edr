import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Alert } from '../../api/types';
import { alertFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

function detail(alert: Alert) {
  return { ...alert, notes: [], history: [], raw: {} };
}

const accessRequest = alertFixture(31, {
  title: 'Pedido de liberação de dispositivo: SanDisk Ultra',
  severity: 'medium',
  source: 'policy',
  category: 'device_control',
  policy_id: 'DEVICE-CONTROL-ACCESS-REQUESTED',
  mitre: null,
  summary: null,
  details: {
    module: 'device_control',
    event: {
      module: 'device_control',
      action: 'access_requested',
      device_name: 'SanDisk Ultra',
      device_vid: '0781',
      device_pid: '5581',
      device_serial: '4C530001',
      device_category: 'removable_storage',
      device_access: 'block',
      device_user: 'ACME\\maria',
      device_policy_rev: 'r9',
    },
  },
});

const decryption = alertFixture(32, {
  title: 'Descriptografia iniciada em C:',
  severity: 'high',
  source: 'policy',
  category: 'disk_encryption',
  policy_id: 'disk_encryption.decryption_started',
  mitre: ['T1486'],
  summary: null,
  details: {
    module: 'disk_encryption',
    // the Windows row (backend tests/test_control_alerts.py win_disk)
    event: {
      module: 'disk_encryption',
      action: 'decryption_started',
      detail: 'decryption_started C:',
      disk_volume_id: '{os-guid}',
      disk_mount: 'C:',
      disk_volume_kind: 'os',
      disk_protector_id: '{1A2B3C4D}',
      disk_mode: 'enforce',
      disk_policy_rev: 'r3',
      reason: 'manage-bde',
    },
  },
});

const firewallError = alertFixture(34, {
  title: 'Política de firewall com erro no dispositivo',
  severity: 'medium',
  source: 'platform',
  category: 'firewall',
  policy_id: 'firewall.error',
  summary: null,
  details: { module: 'firewall', event: { state: 'error', mode: 'enforce', rev: 'r7', conflicts: '0', lastError: 'nft: falhou' } },
});

const networkBlockStale = alertFixture(35, {
  title: 'Bloqueio de rede sem atualização no dispositivo',
  severity: 'medium',
  source: 'platform',
  category: 'network_block',
  policy_id: 'network_block.stale',
  summary: null,
  details: { module: 'network_block', event: { state: 'stale', mode: 'enforce', dynamicMode: 'audit', rev: 'r3' } },
});

const linuxBlocked = alertFixture(33, {
  title: 'Dispositivo bloqueado',
  severity: 'low',
  source: 'policy',
  category: 'device_control',
  summary: null,
  details: {
    module: 'device_control',
    event: { event_type: 'blocked', category: 'removable_storage', vendor_id: '0781', product_id: '5581', serial: 'X1', name: 'Cruzer', policy_rev: 'r2', seq: 7, producer: 'p1' },
  },
});

describe('Alertas das políticas de controle', () => {
  it('access_requested: a clear "Pedido de liberação" with links to the device policy', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a31', () => json(200, detail(accessRequest))]]);
    renderApp('/alerts/a31');
    const card = (await screen.findByRole('heading', { name: 'Pedido de liberação' })).closest('section') as HTMLElement;
    const note = within(card).getByRole('note');
    expect(note).toHaveTextContent('ACME\\maria pediu, pelo aviso na área de trabalho, a liberação de SanDisk Ultra (VID 0781 PID 5581)');
    expect(within(note).getByRole('link', { name: 'Ver a política do dispositivo' })).toHaveAttribute('href', '/devices/d1?tab=policies');
    expect(within(note).getByRole('link', { name: 'Políticas de controle de dispositivos' })).toHaveAttribute(
      'href',
      '/policies?type=device_control',
    );
    expect(within(card).getByText('Pedido de liberação do usuário')).toBeInTheDocument();
    expect(within(card).getByText('Armazenamento removível (pendrive, disco USB, cartão SD)')).toBeInTheDocument();
    expect(within(card).getByText('Bloquear')).toBeInTheDocument();
    expect(within(card).getByText('4C530001')).toBeInTheDocument();
    expect(within(card).getByText('r9')).toBeInTheDocument();
    // header badge
    expect(screen.getAllByText('Pedido de liberação').some((el) => el.classList.contains('badge-info'))).toBe(true);
  });

  it('disk encryption: the volume, protector and reason', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a32', () => json(200, detail(decryption))]]);
    renderApp('/alerts/a32');
    const card = (await screen.findByRole('heading', { name: 'Evento da política de controle' })).closest('section') as HTMLElement;
    expect(within(card).queryByRole('note')).toBeNull();
    expect(within(card).getByText('Criptografia de disco')).toBeInTheDocument();
    expect(within(card).getByText('Descriptografia iniciada')).toBeInTheDocument();
    expect(within(card).getByText('C:')).toBeInTheDocument();
    expect(within(card).getByText('{os-guid}')).toBeInTheDocument();
    expect(within(card).getByText('{1A2B3C4D}')).toBeInTheDocument();
    expect(within(card).getByText('manage-bde')).toBeInTheDocument();
    expect(within(card).getByText('Sistema')).toBeInTheDocument();
    expect(within(card).getByText('Imposição')).toBeInTheDocument();
    expect(within(card).getByText('r3')).toBeInTheDocument();
  });

  it('firewall (platform alert from the status): the event comes from the policy id', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a34', () => json(200, detail(firewallError))]]);
    renderApp('/alerts/a34');
    const card = (await screen.findByRole('heading', { name: 'Evento da política de controle' })).closest('section') as HTMLElement;
    expect(within(card).getByText('Política de firewall com erro')).toBeInTheDocument();
    expect(within(card).getByText('error')).toBeInTheDocument();
    expect(within(card).getByText('nft: falhou')).toBeInTheDocument();
    expect(within(card).queryByText('Conflitos')).toBeNull();
  });

  it('bloqueio de rede (platform alert from the status): its own event names, never the firewall ones', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a35', () => json(200, detail(networkBlockStale))]]);
    renderApp('/alerts/a35');
    const card = (await screen.findByRole('heading', { name: 'Evento da política de controle' })).closest('section') as HTMLElement;
    expect(within(card).getByText('Bloqueio de rede')).toBeInTheDocument();
    expect(within(card).getByText('Bloqueio de rede sem atualização')).toBeInTheDocument();
    expect(within(card).getByText('stale')).toBeInTheDocument();
    expect(within(card).getByText('Só auditoria')).toBeInTheDocument();
    expect(within(card).queryByText(/firewall/i)).toBeNull();
  });

  it('Linux device_control feed columns; no card for other alerts; list badges', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a33', () => json(200, detail(linuxBlocked))],
      ['GET', '/api/alerts/a1', () => json(200, detail(alertFixture(1)))],
    ]);
    const { router } = renderApp('/alerts/a33');
    const card = (await screen.findByRole('heading', { name: 'Evento da política de controle' })).closest('section') as HTMLElement;
    expect(within(card).getByText('Dispositivo bloqueado')).toBeInTheDocument();
    expect(within(card).getByText('0781 / 5581')).toBeInTheDocument();
    expect(within(card).getByText('Cruzer')).toBeInTheDocument();
    expect(within(card).getByText('r2')).toBeInTheDocument();
    await router.navigate('/alerts/a1');
    expect(await screen.findByRole('heading', { name: alertFixture(1).title, level: 1 })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Evento da política de controle' })).toBeNull();
  });

  it('list: the category and the access request are badges', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', () => json(200, { items: [accessRequest, decryption], next_cursor: null })],
    ]);
    renderApp('/alerts');
    const req = (await screen.findByRole('link', { name: accessRequest.title })).closest('tr') as HTMLElement;
    expect(within(req).getByText('Pedido de liberação')).toHaveClass('badge-info');
    const dec = screen.getByRole('link', { name: decryption.title }).closest('tr') as HTMLElement;
    expect(within(dec).getByText('Criptografia de disco')).toHaveClass('badge-neutral');
  });
});
