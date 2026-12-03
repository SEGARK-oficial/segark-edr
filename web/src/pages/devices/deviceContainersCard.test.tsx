import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { DeviceContainerSummary } from '../../api/containers';
import type { ContainerIsolationSummary } from '../../api/types';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const HOST: ContainerIsolationSummary = { capability: true, supported: true, reason: null, isolated_count: 1, container_host: true };

function summary(overrides: Partial<DeviceContainerSummary> = {}): DeviceContainerSummary {
  return {
    window_days: 7,
    seen: 12,
    running: 9,
    isolated: 1,
    pending: 0,
    detections: 3,
    last_seen: '2026-11-22T12:00:00Z',
    runtimes: [{ value: 'docker', count: 10 }, { value: 'containerd', count: 2 }],
    images: [
      { image: 'nginx:1.27', repository: 'nginx', tag: '1.27', containers: 6, running: 5 },
      { image: null, repository: null, tag: null, containers: 1, running: 0 },
    ],
    image_count: 4,
    namespaces: [{ value: 'prod', count: 8 }],
    pods: [{ namespace: 'prod', pod: 'web-7f9c', containers: 2 }],
    truncated: false,
    datalake_available: true,
    data_incomplete: false,
    container_isolation: HOST,
    ...overrides,
  };
}

function deviceRoutes(device: ReturnType<typeof deviceFixture>, body = summary()): Route[] {
  return [
    ...sessionRoutes('viewer'),
    ['GET', '/api/devices/d1', () => json(200, device)],
    ['GET', '/api/devices/d1/containers/summary', () => json(200, body)],
    ['GET', '/api/actions', () => json(200, { items: [], total: 0 })],
  ];
}

describe('Dispositivo: cartão Contêineres da visão geral', () => {
  it('appears on a container host with the counts, the runtimes, the top images and the links', async () => {
    installFetch(deviceRoutes(deviceFixture({ os: 'linux', container_isolation: HOST })));
    renderApp('/devices/d1');
    const card = await screen.findByRole('region', { name: 'Contêineres' });
    await within(card).findByText('Em execução');
    expect(card).toHaveTextContent('Em execução9');
    expect(card).toHaveTextContent('Vistos em 7 dias12');
    expect(within(card).getByText('1 contêiner isolado')).toBeInTheDocument();
    expect(card).toHaveTextContent('Docker10');
    expect(card).toHaveTextContent('Imagens mais usadas (de 4)');
    expect(within(card).getByRole('link', { name: 'nginx:1.27' })).toHaveAttribute('href', '/containers?tab=images&q=nginx%3A1.27');
    expect(card).toHaveTextContent('(imagem desconhecida)');
    expect(card).toHaveTextContent('prod/web-7f9c');
    expect(within(card).getByRole('link', { name: 'Ver todos' })).toHaveAttribute('href', '/devices/d1?tab=containers');
  });

  it('does not appear on a host without containers, nor on Windows', async () => {
    const mock = installFetch(deviceRoutes(deviceFixture({ os: 'linux', container_isolation: { ...HOST, isolated_count: 0, container_host: false } })));
    const first = renderApp('/devices/d1');
    await screen.findByRole('heading', { name: 'web-01' });
    expect(screen.queryByRole('region', { name: 'Contêineres' })).toBeNull();
    expect(mock.to('GET', '/api/devices/d1/containers/summary')).toHaveLength(0);
    first.unmount();

    installFetch(deviceRoutes(deviceFixture({ os: 'windows', os_name: 'Windows Server 2022', container_isolation: HOST })));
    renderApp('/devices/d1');
    await screen.findByRole('heading', { name: 'web-01' });
    expect(screen.queryByRole('region', { name: 'Contêineres' })).toBeNull();
  });
});
