import { screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { fleetDevicesHref, type FleetCounts, type FleetTarget, type FleetUpdates } from '../../api/fleet';
import type { RingGate } from '../../api/updates';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { convergence, segments, unknownSplit } from './FleetUpdatesPage';

function counts(o: Partial<FleetCounts> = {}): FleetCounts {
  return {
    devices: 0,
    states: { outdated: 0, current: 0, ahead: 0, unknown: 0 },
    failing: 0,
    staged: 0,
    deferred: { window: 0, scheduled: 0, paused: 0 },
    modes: { auto: 0, scheduled: 0, paused: 0, unreported: 0 },
    silent: 0,
    not_following: 0,
    last_reported_at: '2026-11-20T10:58:00Z',
    ...o,
  };
}

function target(name: string, version: string | null, o: Partial<FleetTarget> = {}): FleetTarget {
  return {
    target: name,
    os: name.startsWith('windows') ? 'windows' : 'linux',
    release: version ? { id: `r-${version}`, version, channel: 'stable' } : null,
    since: version ? '2026-11-18T09:00:00Z' : null,
    pinned: false,
    downgrade_until: null,
    notes: [],
    held: null,
    ...counts(),
    ...o,
  };
}

const GATE: RingGate = {
  source: 'piloto',
  candidate: { id: 'c', version: '3.3.0' },
  soak_hours: 48,
  elapsed_hours: 31.2,
  hosts: 12,
  healthy: 11,
  healthy_pct: 91.7,
  required_pct: 95,
  min_hosts: 1,
  rolled_back: 0,
  auto: true,
  passed: false,
  blockers: ['soaking', 'unhealthy'],
};

function fleet(): FleetUpdates {
  const geral = counts({
    devices: 20,
    states: { outdated: 5, current: 12, ahead: 1, unknown: 2 },
    failing: 2,
    staged: 1,
    deferred: { window: 2, scheduled: 1, paused: 0 },
    modes: { auto: 14, scheduled: 5, paused: 0, unreported: 1 },
    silent: 3,
    not_following: 1,
  });
  return {
    generated_at: '2026-11-20T11:00:00Z',
    default: 'geral',
    rings: [
      {
        name: 'piloto',
        position: 0,
        is_default: false,
        description: 'Recebe a versão nova primeiro',
        soak_hours: 48,
        min_healthy_pct: 95,
        auto_progress: true,
        groups: ['ti'],
        targets: [target('x86_64', '3.3.0', counts({ devices: 4, states: { outdated: 0, current: 4, ahead: 0, unknown: 0 } }))],
        ...counts({ devices: 4, states: { outdated: 0, current: 4, ahead: 0, unknown: 0 } }),
      },
      {
        name: 'geral',
        position: 1,
        is_default: true,
        description: null,
        soak_hours: 72,
        min_healthy_pct: 95,
        auto_progress: false,
        groups: [],
        targets: [
          target('x86_64', '3.2.0', { ...geral, notes: ['gate_blocked'], held: GATE }),
          target('windows-x86_64', null, { ...counts({ devices: 2, states: { outdated: 0, current: 0, ahead: 0, unknown: 2 } }), notes: ['awaiting_base'] }),
        ],
        ...counts({ ...geral, devices: 22, states: { ...geral.states, unknown: 4 } }),
      },
    ],
    totals: counts({ ...geral, devices: 26, states: { outdated: 5, current: 16, ahead: 1, unknown: 4 } }),
  };
}

describe('Atualizações da frota', () => {
  it('shows per ring and platform what is offered, where the hosts are and what holds the next version', async () => {
    installFetch([...sessionRoutes('viewer'), ['GET', '/api/updates/fleet', () => json(200, fleet())]]);
    renderApp('/updates');
    const geral = await screen.findByRole('region', { name: 'Anel geral' });
    expect(within(geral).getByText('padrão')).toBeInTheDocument();
    expect(within(geral).getByText(/Todos os grupos sem anel próprio/)).toBeInTheDocument();
    const linux = within(geral).getByRole('group', { name: 'Linux x86_64 no anel geral' });
    expect(within(linux).getByText('3.2.0')).toBeInTheDocument();
    // the bar says the same thing in words, the failing hosts apart from the ones merely behind
    expect(within(linux).getByRole('img')).toHaveAccessibleName(
      'Linux x86_64 no anel geral: 12 na versão oferecida, 3 atrás, 2 com falha, 1 à frente, 2 sem versão informada (67% dos que informaram a versão estão na oferecida)',
    );
    // every count opens exactly the hosts it counted: active, same ring, same release target (not only the OS)
    const cell = '/devices?state=active&ring=geral&target=x86_64';
    expect(within(linux).getByRole('link', { name: '12 na versão oferecida' })).toHaveAttribute('href', `${cell}&update=current`);
    // "atrás" leaves the failing hosts out, and "com falha" opens only them (never the same list twice)
    expect(within(linux).getByRole('link', { name: '3 atrás' })).toHaveAttribute('href', `${cell}&update=outdated&update_check=ok`);
    expect(within(linux).getByRole('link', { name: '2 com falha' })).toHaveAttribute('href', `${cell}&update_check=bad`);
    expect(within(linux).getByRole('link', { name: '1 à frente' })).toHaveAttribute('href', `${cell}&update=ahead`);
    expect(within(linux).getByRole('link', { name: '3 sem contato com o agente' })).toHaveAttribute('href', `${cell}&online=false`);
    expect(within(linux).getByText(/1 com a versão baixada, aguardando instalar/)).toBeInTheDocument();
    expect(within(linux).getByText(/3 adiando: 2 pela janela local, 1 fora da agenda/)).toBeInTheDocument();
    expect(within(linux).getByText(/1 com agente antigo segue o catálogo padrão/)).toBeInTheDocument();
    expect(within(linux).getByText(/Política: 14 automática · 5 com agenda · 0 pausada · 1 não informam/)).toBeInTheDocument();
    // what is holding the next version back, in words
    expect(linux).toHaveTextContent(
      '3.3.0 aguarda no anel piloto: em observação, saúde abaixo do mínimo (31 h de 48 h) · 11 de 12 dispositivos saudáveis no anel piloto',
    );
    // a ring that offers nothing for a platform says why, and its hosts are not "behind"
    const windows = within(geral).getByRole('group', { name: 'Windows x86_64 no anel geral' });
    expect(within(windows).getByText('sem versão')).toBeInTheDocument();
    expect(windows).toHaveTextContent('Sem versão oferecida: o anel é novo e recebe a versão do anel anterior quando ele passar no portão');
    expect(within(windows).getByRole('link', { name: '2 sem versão oferecida pelo anel' })).toHaveAttribute(
      'href',
      '/devices?state=active&ring=geral&target=windows-x86_64&update=unknown',
    );
    // the first ring: its groups, nothing pending
    const piloto = screen.getByRole('region', { name: 'Anel piloto' });
    expect(within(piloto).getByText('ti')).toBeInTheDocument();
    expect(within(piloto).getByText('Nada pendente para este anel')).toBeInTheDocument();
    expect(within(piloto).getByRole('link', { name: '4 dispositivos' })).toHaveAttribute('href', '/devices?state=active&ring=piloto');
    expect(piloto).toHaveTextContent('4 de 4 que informaram a versão estão na oferecida');
    // the whole fleet first: the same 26 hosts, each in exactly one tile, each tile opening what it counts
    expect(screen.getByText('dispositivos na versão oferecida')).toBeInTheDocument();
    expect(screen.getByText(/73% dos 22 que informaram a versão · 26 dispositivos ativos em 2 anéis/)).toBeInTheDocument();
    const tiles = screen.getByRole('list', { name: 'Dispositivos por estado de atualização' });
    const tile = (name: RegExp) => within(tiles).getByRole('link', { name });
    expect(tile(/^16 Na versão oferecida/)).toHaveAttribute('href', '/devices?state=active&update=current');
    expect(tile(/^1 À frente da oferecida/)).toHaveAttribute('href', '/devices?state=active&update=ahead');
    expect(tile(/^3 Atrás da oferecida/)).toHaveAttribute('href', '/devices?state=active&update=outdated&update_check=ok');
    expect(tile(/^2 Atualização falhando/)).toHaveAttribute('href', '/devices?state=active&update_check=bad');
    expect(tile(/^4 Sem versão informada 2 sem o agente informar · 2 em anel sem versão oferecida/)).toHaveAttribute(
      'href',
      '/devices?state=active&update=unknown',
    );
    const sum = within(tiles)
      .getAllByRole('link')
      .reduce((n, el) => n + Number(el.querySelector('.fu-tile-value')!.textContent), 0);
    expect(sum).toBe(26);
    // contact is a state of its own: apart from the tiles, and it says it overlaps them
    expect(within(tiles).queryByText(/Sem contato/)).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: /^3 Sem contato com o agente .*também contados ao lado/ })).toHaveAttribute(
      'href',
      '/devices?state=active&online=false',
    );
    // the catalog stays in Plataforma, for those who run it
    expect(screen.queryByRole('link', { name: 'Anéis e versões' })).not.toBeInTheDocument();
  });

  it('is in the menu for every role, and platform administrators get the way to the rings', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('admin', { is_platform_admin: true }), ['GET', '/api/updates/fleet', () => json(200, fleet())]]);
    renderApp('/');
    await user.click(await screen.findByRole('link', { name: 'Atualizações' }));
    expect(await screen.findByRole('region', { name: 'Anel geral' })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Anéis e versões' })).toHaveAttribute('href', '/platform?section=versions');
  });

  it('the device list takes the ring as a filter, shown as a removable chip', async () => {
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/devices', () => json(200, { items: [], total: 0 })],
      ['GET', '/api/devices/facets', () => json(200, { total: 0, facets: {} })],
    ]);
    renderApp(fleetDevicesHref({ ring: 'piloto', target: 'aarch64', update: 'outdated' }));
    expect(await screen.findByText('Anel de atualização: piloto')).toBeInTheDocument();
    expect(screen.getByText('Alvo de versão: Linux aarch64')).toBeInTheDocument();
    expect(screen.getByText('Verificação de atualização: sem falha')).toBeInTheDocument();
    // The chips come from the address: they can be on screen before the requests leave.
    await waitFor(() => expect(mock.to('GET', '/api/devices/facets')).not.toHaveLength(0));
    const call = mock.to('GET', '/api/devices')[0];
    expect(['state', 'ring', 'target', 'update', 'update_check'].map((k) => call.query.get(k))).toEqual(['active', 'piloto', 'aarch64', 'outdated', 'ok']);
    expect(mock.to('GET', '/api/devices/facets')[0].query.get('ring')).toBe('piloto');
  });

  it('helpers: a failing host is counted once; the rate counts only the offered version, over those that reported one', () => {
    const c = counts({ devices: 10, states: { outdated: 4, current: 3, ahead: 1, unknown: 2 }, failing: 3 });
    expect(segments(c)).toEqual({ current: 3, outdated: 1, failing: 3, ahead: 1, unknown: 2 });
    expect(convergence(c)).toEqual({ pct: 38, on: 3, of: 8 }); // ahead is not "on it"
    expect(convergence(counts({ devices: 2, states: { outdated: 0, current: 0, ahead: 0, unknown: 2 } }))).toBeNull();
    expect(unknownSplit(fleet())).toEqual({ noOffer: 2, unreported: 2 });
    expect(fleetDevicesHref({})).toBe('/devices?state=active');
  });
});
