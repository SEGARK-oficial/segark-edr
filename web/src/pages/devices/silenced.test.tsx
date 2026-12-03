import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Device } from '../../api/types';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { silencedSinceText } from './SilencedNotice';

function routes(device: Device): Route[] {
  return [
    ['GET', `/api/devices/${device.id}`, () => json(200, device)],
    ['GET', `/api/devices/${device.id}/policy`, () => json(200, { effective: {}, announced_kinds: '', desired: null, applied: null, in_sync: true })],
    ['GET', `/api/devices/${device.id}/timeline`, () => json(200, { buckets: [] })],
    ['GET', '/api/actions', () => json(200, { items: [], total: 0 })],
  ];
}

describe('sensor silenciado (device page)', () => {
  it('a silenced server shows the timestamp and alert link in one notice', async () => {
    const since = new Date();
    since.setMinutes(since.getMinutes() - 15, 0, 0);
    const device = deviceFixture({
      online: false,
      silenced: true,
      silenced_since: since.toISOString(),
      silenced_kind: 'server',
      silence_alert_id: 'a77',
    });
    installFetch([...sessionRoutes('viewer'), ...routes(device)]);
    renderApp('/devices/d1');
    const hhmm = since.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
    const notice = await screen.findByRole('alert');
    expect(notice).toHaveTextContent(`Sensor silenciado desde ${hhmm}`);
    expect(within(notice).getByRole('link', { name: 'Abrir o alerta SENSOR-SILENCED' })).toHaveAttribute('href', '/alerts/a77');
    expect(screen.getAllByText(/Sensor silenciado desde/)).toHaveLength(1);
  });

  it('a device that is not silenced shows neither', async () => {
    installFetch([...sessionRoutes('viewer'), ...routes(deviceFixture())]);
    renderApp('/devices/d1');
    expect(await screen.findByRole('heading', { name: 'web-01', level: 1 })).toBeInTheDocument();
    expect(screen.queryByText('Silenciado')).not.toBeInTheDocument();
    expect(screen.queryByText(/Sensor silenciado desde/)).not.toBeInTheDocument();
  });

  it('the time carries the date when the silence did not start today', () => {
    const now = new Date('2026-11-06T15:00:00');
    expect(silencedSinceText('2026-11-06T14:05:00', now)).toMatch(/^14:05$/);
    expect(silencedSinceText('2026-11-05T23:10:00', now)).toMatch(/^23:10 de 05\/11$/);
    expect(silencedSinceText(null, now)).toBe('');
  });
});
