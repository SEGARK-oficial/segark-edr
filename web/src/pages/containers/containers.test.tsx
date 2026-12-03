import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { ContainerImage, ContainerImages, FleetContainer, FleetContainers } from '../../api/containers';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { imageContainersHref } from '../../lib/routes';
import { containerQuery, imageQuery } from './ContainersPage';

const CID = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const CID2 = 'fe'.repeat(32);
const SUPPORT = { capability: true, supported: true, locked: false, reason: null };

function container(overrides: Partial<FleetContainer> = {}): FleetContainer {
  return {
    container_id: CID,
    short_id: CID.slice(0, 12),
    name: 'web',
    image: 'nginx:1.27',
    runtime: 'docker',
    pod: 'web-7f9c',
    namespace: 'prod',
    first_seen: '2026-11-22T10:00:00Z',
    last_seen: '2026-11-22T12:00:00Z',
    running: true,
    detections: 0,
    state: 'not_isolated',
    isolation: null,
    device_id: 'd1',
    hostname: 'node-a',
    device: { hostname: 'node-a', os: 'linux', state: 'active', container_isolation: SUPPORT },
    ...overrides,
  };
}

function page(items: FleetContainer[], overrides: Partial<FleetContainers> = {}): FleetContainers {
  return {
    items,
    total: items.length,
    limit: 50,
    offset: 0,
    window_days: 7,
    truncated: false,
    datalake_available: true,
    data_incomplete: false,
    facets: {
      runtime: [{ value: 'docker', count: 1 }, { value: 'cri-o', count: 1 }],
      namespace: [{ value: 'prod', count: 2 }],
      state: [
        { value: 'isolated', count: 1 },
        { value: 'pending', count: 0 },
        { value: 'not_isolated', count: 1 },
      ],
      running: [
        { value: 'true', count: 1 },
        { value: 'false', count: 1 },
      ],
    },
    ...overrides,
  };
}

function image(overrides: Partial<ContainerImage> = {}): ContainerImage {
  return {
    image: 'nginx:1.27',
    repository: 'nginx',
    tag: '1.27',
    digest: null,
    containers: 2,
    running: 1,
    hosts: 2,
    first_seen: '2026-11-20T10:00:00Z',
    last_seen: '2026-11-22T12:00:00Z',
    isolated: 0,
    detections: 0,
    runtimes: ['cri-o', 'docker'],
    ...overrides,
  };
}

function images(items: ContainerImage[], unknown: ContainerImage | null = null): ContainerImages {
  return {
    items,
    total: items.length,
    limit: 50,
    offset: 0,
    unknown,
    window_days: 7,
    truncated: false,
    datalake_available: true,
    data_incomplete: false,
  };
}

function routes(role: 'viewer' | 'responder', list: () => FleetContainers, imgs: () => ContainerImages = () => images([])): Route[] {
  return [
    ...sessionRoutes(role),
    ['GET', '/api/containers', () => json(200, list())],
    ['GET', '/api/container-images', () => json(200, imgs())],
  ];
}

describe('Contêineres da frota', () => {
  it('is in the navigation and lists the containers with host, runtime, pod, state, isolation and detections', async () => {
    const isolated = container({
      container_id: CID2,
      short_id: CID2.slice(0, 12),
      name: 'api',
      image: 'registry.example/team/api:2.1',
      runtime: 'containerd',
      pod: 'api-55d',
      namespace: 'payments',
      running: false,
      detections: 2,
      state: 'isolated',
      device_id: 'd2',
      hostname: 'node-b',
      isolation: { container_id: CID2, state: 'isolated', source: 'policy', exclusions: [] },
    });
    installFetch(routes('responder', () => page([container(), isolated])));
    renderApp('/containers');
    expect(await screen.findByRole('heading', { name: 'Contêineres', level: 1 })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Contêineres' })).toHaveAttribute('href', '/containers');
    const table = await screen.findByRole('table', { name: 'Contêineres da frota' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('web');
    expect(rows[0]).toHaveTextContent(CID.slice(0, 12));
    expect(rows[0]).toHaveTextContent('Docker');
    expect(rows[0]).toHaveTextContent('prod/web-7f9c');
    expect(rows[0]).toHaveTextContent('em execução');
    expect(within(rows[0]).getByRole('link', { name: 'node-a' })).toHaveAttribute('href', '/devices/d1?tab=containers');
    expect(within(rows[0]).getByRole('link', { name: 'nginx:1.27' })).toHaveAttribute('href', '/containers?image=nginx%3A1.27');
    expect(within(rows[0]).getByRole('button', { name: 'Isolar contêiner' })).toBeInTheDocument();
    expect(rows[1]).toHaveTextContent('parado');
    expect(rows[1]).toHaveTextContent('Isolado');
    expect(rows[1]).toHaveTextContent('política');
    expect(rows[1]).toHaveTextContent('2');
    expect(within(rows[1]).getByRole('link', { name: 'node-b' })).toHaveAttribute('href', '/devices/d2?tab=containers');
    expect(within(rows[1]).getByRole('button', { name: 'Liberar contêiner' })).toBeInTheDocument();
    expect(screen.getByText(/2 contêineres nos últimos 7 dias/)).toBeInTheDocument();
  });

  it('keeps the filters in the URL and sends them to the API', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes('viewer', () => page([container()])));
    renderApp('/containers?image=nginx%3A1.27&namespace=prod&running=true&days=30&sort=host');
    await screen.findByRole('table', { name: 'Contêineres da frota' });
    const first = mock.to('GET', '/api/containers')[0].query;
    expect(Object.fromEntries(first)).toMatchObject({ image: 'nginx:1.27', namespace: 'prod', running: 'true', days: '30', sort: 'host' });
    expect(screen.getByText('Imagem: nginx:1.27')).toBeInTheDocument();
    expect(screen.getByText('Namespace: prod')).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: 'Isolado' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/containers').at(-1)!.query.get('state')).toBe('isolated'));
    await user.type(screen.getByRole('searchbox', { name: 'Buscar contêineres' }), 'node-b');
    await user.click(screen.getByRole('button', { name: 'Buscar' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/containers').at(-1)!.query.get('q')).toBe('node-b'));
    await user.click(screen.getByRole('button', { name: 'Remover filtro Imagem: nginx:1.27' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/containers').at(-1)!.query.has('image')).toBe(false));
    expect(containerQuery(new URLSearchParams('state=bogus&running=maybe&days=99&sort=random'))).toEqual({ days: 7 });
    expect(imageQuery(new URLSearchParams('q=nginx&runtime=docker&sort=hosts'))).toEqual({ days: 7, q: 'nginx', runtime: 'docker', sort: 'hosts' });
  });

  it('groups by namespace on request, and a viewer gets no row action', async () => {
    const user = userEvent.setup();
    const bare = container({ container_id: CID2, short_id: CID2.slice(0, 12), name: 'cron', pod: null, namespace: null });
    installFetch(routes('viewer', () => page([container(), bare])));
    renderApp('/containers');
    const table = await screen.findByRole('table', { name: 'Contêineres da frota' });
    expect(within(table).queryByRole('button', { name: /contêiner/ })).toBeNull();
    await user.click(screen.getByRole('checkbox', { name: 'Agrupar por namespace' }));
    const headers = within(table).getAllByRole('rowheader');
    expect(headers.map((h) => h.textContent)).toEqual([
      expect.stringContaining('prod'),
      expect.stringContaining('Fora do Kubernetes (sem namespace)'),
    ]);
    window.localStorage.clear();
  });

  it('explains an empty fleet, and an unavailable data lake', async () => {
    installFetch(routes('viewer', () => page([])));
    const first = renderApp('/containers');
    expect(await screen.findByText('Nenhum contêiner visto na frota nos últimos 7 dias')).toBeInTheDocument();
    expect(screen.getByText(/eventos de ciclo de vida de contêiner que os agentes Linux enviam/)).toBeInTheDocument();
    first.unmount();

    installFetch(routes('viewer', () => page([container({ state: 'isolated' })], { data_incomplete: true, datalake_available: false })));
    renderApp('/containers');
    expect(await screen.findByText(/O data lake está indisponível/)).toBeInTheDocument();
  });

  it('the images tab lists repository and tag, and an image opens its containers', async () => {
    const user = userEvent.setup();
    const team = image({
      image: 'registry.example/team/api:2.1',
      repository: 'registry.example/team/api',
      tag: '2.1',
      containers: 1,
      running: 1,
      hosts: 1,
      isolated: 1,
      detections: 2,
      runtimes: ['containerd'],
    });
    const unknown = image({ image: null, repository: null, tag: null, containers: 1, hosts: 1, runtimes: [] });
    const mock = installFetch(routes('viewer', () => page([container()]), () => images([image(), team], unknown)));
    renderApp('/containers?tab=images');
    expect(await screen.findByRole('tab', { name: 'Imagens' })).toHaveAttribute('aria-selected', 'true');
    const table = await screen.findByRole('table', { name: 'Imagens de contêiner da frota' });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent('nginx');
    expect(rows[0]).toHaveTextContent('1.27');
    expect(rows[0]).toHaveTextContent('CRI-O, Docker');
    expect(rows[1]).toHaveTextContent('registry.example/team/api');
    expect(within(rows[1]).getByTitle('Contêineres desta imagem com a rede isolada agora')).toHaveTextContent('1');
    expect(within(rows[2]).getByRole('link', { name: '(imagem desconhecida)' })).toHaveAttribute('href', '/containers?image=-');
    await user.click(within(rows[1]).getByRole('link', { name: 'registry.example/team/api' }));
    expect(await screen.findByRole('tab', { name: 'Contêineres' })).toHaveAttribute('aria-selected', 'true');
    await vi.waitFor(() => expect(mock.to('GET', '/api/containers').at(-1)!.query.get('image')).toBe('registry.example/team/api:2.1'));
    expect(screen.getByText('Imagem: registry.example/team/api:2.1')).toBeInTheDocument();
    expect(imageContainersHref(null, 30)).toBe('/containers?image=-&days=30');
  });
});
