import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { DeviceActivityItem } from '../../api/types';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const LINUX = deviceFixture({ os: 'linux', hostname: 'web-01' } as object);

function notice(overrides: Partial<DeviceActivityItem> = {}): DeviceActivityItem {
  return {
    id: 'n1',
    device_id: 'd1',
    kind: 'install_window',
    policy_id: 'SENSOR-INSTALL-WINDOW',
    title: 'Janela de instalação autorizada aberta',
    observed_at: '2026-12-19T10:00:00Z',
    created_at: '2026-12-19T10:00:02Z',
    source: 'detection',
    external_id: 'boot-1',
    event_id: 'e1',
    alert_id: null,
    details: 'estado=aberta janela de instalação autorizada aberta: pid=66896 op=promote versão=3.3.0 unit=sensor-promote.service',
    window: { state: 'aberta', installer_pid: '66896', operation: 'promote', version: '3.3.0', unit: 'sensor-promote.service' },
    update_in_progress: 'update_now',
    ...overrides,
  };
}

const STOP = notice({
  id: 'n2',
  kind: 'authorized_stop',
  policy_id: 'SENSOR-STOPPING',
  title: 'Parada autorizada do agente: agentd por systemd (atualização publicada pela plataforma)',
  observed_at: '2026-12-19T10:00:05Z',
  window: undefined,
  update_in_progress: undefined,
  stop: { component: 'agentd', authorized: 'true', authorization_check: 'platform_update' },
});

const timeline = ['GET', '/api/devices/d1/timeline', () => json(200, { buckets: [] })] as const;

describe('Dispositivo: atividade do agente (avisos do ciclo de vida, fora da fila de detecções)', () => {
  it('lists the install window and the confirmed stops on the timeline tab, and pages to older ones', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/devices/d1', () => json(200, LINUX)],
      [...timeline],
      ['GET', '/api/devices/d1/behavior', () => json(200, { available: false, counts: [], items: [], notice: '', engine: {} })],
      [
        'GET',
        '/api/devices/d1/activity',
        (call) =>
          call.query.get('cursor')
            ? json(200, { items: [notice({ id: 'n3', title: 'Janela de instalação autorizada fechada', window: { state: 'fechada', reason: 'instalador_saiu' }, update_in_progress: '' })], next_cursor: null })
            : json(200, { items: [STOP, notice()], next_cursor: 'c1' }),
      ],
    ]);
    renderApp('/devices/d1?tab=events');
    const card = (await screen.findByRole('heading', { name: 'Atividade do agente' })).closest('section, .card') as HTMLElement;
    expect(within(card).getByText(/não na fila de detecções/)).toBeInTheDocument();
    expect(await within(card).findByText(STOP.title)).toBeInTheDocument();
    expect(within(card).getByText('componente agentd · Confere com uma atualização publicada pela plataforma')).toBeInTheDocument();
    expect(within(card).getByText('Janela de instalação autorizada aberta')).toBeInTheDocument();
    expect(within(card).getByText('operação promote · versão 3.3.0 · sensor-promote.service')).toBeInTheDocument();
    expect(within(card).getAllByText('Parada autorizada')).toHaveLength(1);
    await user.click(within(card).getByRole('button', { name: 'Mostrar mais antigos' }));
    expect(await within(card).findByText('Janela de instalação autorizada fechada')).toBeInTheDocument();
    expect(
      within(card).getByText('fechou: o instalador terminou · sem atualização da plataforma em andamento'),
    ).toBeInTheDocument();
    expect(within(card).queryByRole('button', { name: 'Mostrar mais antigos' })).not.toBeInTheDocument();
    const asked = mock.calls.filter((c) => c.path === '/api/devices/d1/activity');
    expect(asked.map((c) => c.query.get('cursor'))).toEqual([null, 'c1']);
  });

  it('says so when the agent recorded nothing', async () => {
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/devices/d1', () => json(200, LINUX)],
      [...timeline],
      ['GET', '/api/devices/d1/behavior', () => json(200, { available: false, counts: [], items: [], notice: '', engine: {} })],
      ['GET', '/api/devices/d1/activity', () => json(200, { items: [], next_cursor: null })],
    ]);
    renderApp('/devices/d1?tab=events');
    expect(await screen.findByText('Nenhuma atividade do agente registrada.')).toBeInTheDocument();
  });
});
