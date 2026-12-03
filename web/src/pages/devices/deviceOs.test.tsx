import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

/**
 * The device page of a Linux host never shows what only the Windows agent reports (ETW, FIM, WFP isolation,
 * MSI updater), and the page of a Windows host never shows the Linux sensor's (eBPF, log sources,
 * sensor-responder, BPF-LSM, systemd). The health checks are what the backend sends today for each platform
 * (device_health.evaluate): placeholders of the other system included.
 */

const COMMON_CHECKS = [
  { key: 'presence', state: 'ok', codes: ['online'], metrics: {} },
  { key: 'status', state: 'ok', codes: ['status_recent'], metrics: {} },
  { key: 'datafeed', state: 'ok', codes: ['datafeed_ok'], metrics: {} },
  { key: 'policy', state: 'ok', codes: ['policy_applied'], metrics: {} },
  { key: 'update', state: 'ok', codes: ['update_ok'], metrics: {} },
  { key: 'tls_pins', state: 'ok', codes: ['tls_pins_config'], metrics: {} },
  { key: 'crashes', state: 'ok', codes: ['no_crashes'], metrics: {} },
  { key: 'clock', state: 'ok', codes: ['clock_ok'], metrics: {} },
];

const LINUX_HEALTH = {
  state: 'good',
  reasons: [],
  evaluated_at: '2026-11-06T12:00:00Z',
  checks: [
    ...COMMON_CHECKS,
    { key: 'sensor', state: 'ok', codes: ['sensor_connected'], metrics: { state: 'connected', programsAttached: 159 } },
    { key: 'log_sources', state: 'ok', codes: ['log_sources_ok'], metrics: { sources: 4, active: 4 } },
    { key: 'responder', state: 'ok', codes: ['responder_connected'], metrics: { responderMode: 'responder', responderState: 'connected' } },
    { key: 'integrity', state: 'ok', codes: ['integrity_ok'], metrics: {} },
    { key: 'services', state: 'ok', codes: ['services_ok'], metrics: { sensorRestarts: 0 } },
    { key: 'self_heal', state: 'ok', codes: ['self_heal_ok'], metrics: {} },
    {
      key: 'anti_tamper',
      state: 'ok',
      codes: ['anti_tamper_active'],
      metrics: { antiTamperMode: 'enforce', antiTamperMechanism: 'bpf_lsm', antiTamperState: 'active' },
    },
  ],
};

const WINDOWS_HEALTH = {
  state: 'good',
  reasons: [],
  evaluated_at: '2026-11-06T12:00:00Z',
  checks: [
    ...COMMON_CHECKS,
    // What the backend emits for a Windows agent that sends none of the Linux elements.
    { key: 'sensor', state: 'off', codes: ['sensor_not_applicable'], metrics: {} },
    { key: 'log_sources', state: 'off', codes: ['log_sources_off'], metrics: {} },
    { key: 'responder', state: 'off', codes: ['responder_unreported'], metrics: {} },
    { key: 'integrity', state: 'off', codes: ['integrity_unreported'], metrics: {} },
    { key: 'services', state: 'off', codes: ['services_unreported'], metrics: {} },
    { key: 'self_heal', state: 'off', codes: ['self_heal_unreported'], metrics: {} },
    { key: 'anti_tamper', state: 'off', codes: ['anti_tamper_unreported'], metrics: {} },
    { key: 'windows_runtime', state: 'ok', codes: ['windows_runtime_ok'], metrics: { coverage: 'runtime' } },
    { key: 'isolation', state: 'ok', codes: ['isolation_off'], metrics: { isolationState: 'off', isolationBackend: 'none' } },
    { key: 'fim', state: 'ok', codes: ['fim_active'], metrics: { fimState: 'active' } },
  ],
};

const UPDATE = {
  state: 'current',
  installed_version: '3.1.0',
  target_version: '3.1.0',
  ring: 'default',
  ring_source: 'default',
  reported_at: '2026-11-06T11:00:00Z',
  last_check_at: '2026-11-06T11:00:00Z',
  last_result: 'no_change',
  health: { key: 'update', state: 'ok', codes: ['update_ok'], metrics: {} },
};

const LINUX = deviceFixture({
  hostname: 'DTNITADOCKER01',
  os: 'linux',
  os_name: 'Ubuntu 26.04',
  kernel_version: '6.17.0',
  agent_version: '3.1.0-dev.316',
  is_server: true,
  health: LINUX_HEALTH,
  update: UPDATE,
  status: { sensorMode: { state: 'degraded', reasons: 'kernel_btf', since: '1793000000' } },
} as object);

const WINDOWS = deviceFixture({
  hostname: 'WIN-SRV-01',
  os: 'windows',
  os_name: 'Windows Server 2022',
  kernel_version: '10.0.20348',
  agent_version: '3.1.0',
  is_server: true,
  health: WINDOWS_HEALTH,
  update: UPDATE,
  // A degraded <sensorMode> never comes from a Windows agent: even if the snapshot had one, no eBPF row.
  status: {
    sensorMode: { state: 'degraded', reasons: 'kernel_btf', since: '1793000000' },
    capabilities: { schema: '1', responseV1: 'true' },
  },
} as object);

function routes(device: object & { id: string }): Route[] {
  return [
    ['GET', `/api/devices/${device.id}`, () => json(200, device)],
    ['GET', '/api/actions', () => json(200, { items: [], total: 0 })],
    ['GET', '/api/collected-files', () => json(200, { items: [], total: 0 })],
  ];
}

async function checkNames(): Promise<string[]> {
  const user = userEvent.setup();
  await user.click(screen.getByRole('tab', { name: 'Diagnóstico' }));
  const more = screen.queryByText(/^(Verificações de saúde|Demais verificações) \(/);
  if (more) await user.click(more);
  return Array.from(screen.getByRole('region', { name: 'Saúde do agente' }).querySelectorAll('.check-head strong'),
    (check) => check.textContent ?? '');
}

describe('Dispositivo por sistema operacional', () => {
  it('Linux: eBPF, log sources, responder and BPF-LSM; nothing of the Windows agent', async () => {
    installFetch([...sessionRoutes('responder'), ...routes(LINUX)]);
    renderApp('/devices/d1');
    expect(await screen.findByRole('heading', { name: 'DTNITADOCKER01', level: 1 })).toBeInTheDocument();

    const names = await checkNames();
    expect(names).toEqual(
      expect.arrayContaining(['Sensor eBPF', 'Fontes de log', 'Serviço de resposta (root)', 'Autoproteção (BPF-LSM)']),
    );
    expect(names).not.toContain('Componentes e coleta do Windows');
    expect(names).not.toContain('Integridade de arquivos (FIM)');
    expect(names).not.toContain('Isolamento de rede (imposição)');

    // The Windows Server FIM tab only on Windows.
    expect(screen.queryByRole('tab', { name: 'Integridade (FIM)' })).not.toBeInTheDocument();
    // The Linux installer's degraded mode is a Linux fact.
    await userEvent.setup().click(screen.getByRole('tab', { name: 'Visão geral' }));
    const summary = screen.getByRole('region', { name: 'Identificação e estado' });
    expect(within(summary).getByText('Sensor eBPF')).toBeInTheDocument();
    expect(within(summary).getByText('Kernel')).toBeInTheDocument();
    expect(within(summary).queryByText('Build do Windows')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Atualizar agora' })).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('tab', { name: 'Diagnóstico' }));
    expect(screen.getByRole('button', { name: 'Atualizar agora' })).toBeInTheDocument();
    await userEvent.setup().click(screen.getByText('Ações do dispositivo', { exact: true }));
    expect(screen.getByRole('button', { name: 'Varredura agora' })).toBeInTheDocument();
  });

  it('Windows: runtime, FIM and isolation checks; no eBPF, log sources, sensor-responder or BPF-LSM', async () => {
    installFetch([...sessionRoutes('responder'), ...routes(WINDOWS)]);
    renderApp('/devices/d1');
    expect(await screen.findByRole('heading', { name: 'WIN-SRV-01', level: 1 })).toBeInTheDocument();

    const names = await checkNames();
    expect(names).toEqual(
      expect.arrayContaining(['Componentes e coleta do Windows', 'Isolamento de rede (imposição)', 'Integridade de arquivos (FIM)']),
    );
    for (const linuxOnly of [
      'Sensor eBPF',
      'Fontes de log',
      'Serviço de resposta (root)',
      'Serviços do agente',
      'Integridade do agente',
      'Autorreparo do agente',
      'Proteção contra adulteração',
      'Autoproteção (BPF-LSM)',
    ]) {
      expect(names).not.toContain(linuxOnly);
    }
    expect(screen.queryByText(/eBPF/)).not.toBeInTheDocument();
    expect(screen.queryByText(/sensor-updater\.timer|systemd|sensor-responder/)).not.toBeInTheDocument();

    expect(screen.getByRole('tab', { name: 'Integridade (FIM)' })).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('tab', { name: 'Visão geral' }));
    const summary = screen.getByRole('region', { name: 'Identificação e estado' });
    await userEvent.setup().click(within(summary).getByText('Mais detalhes'));
    expect(within(summary).getByText('Build do Windows')).toBeInTheDocument();
    expect(within(summary).queryByText('Kernel')).not.toBeInTheDocument();
    // The Windows agent updates through its MSI updater (the platform refuses CORE/UpdateNow) and scans only
    // when it announces it.
    expect(screen.queryByRole('button', { name: 'Atualizar agora' })).not.toBeInTheDocument();
    await userEvent.setup().click(screen.getByText('Ações do dispositivo', { exact: true }));
    expect(screen.queryByRole('button', { name: 'Varredura agora' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Isolar host' })).toBeInTheDocument();
  });

  it('Windows advanced response excludes duplicate containment and uses the Windows scan options', async () => {
    const user = userEvent.setup();
    const device = { ...WINDOWS, status: { capabilities: { schema: '1', responseV1: 'true', scan: 'true' } } };
    installFetch([...sessionRoutes('responder'), ...routes(device)]);
    renderApp('/devices/d1');
    await user.click(await screen.findByText('Ações do dispositivo', { exact: true }));
    await user.click(screen.getByRole('button', { name: 'Outras ações' }));
    const form = await screen.findByRole('form', { name: 'Executar ação no dispositivo' });
    const select = within(form).getByLabelText('Ação');
    const options = within(select).getAllByRole('option').map((o) => (o as HTMLOptionElement).value);
    expect(options).toEqual(expect.arrayContaining(['scan', 'kill', 'delete', 'upload', 'download']));
    expect(options).not.toContain('livequery');
    expect(options).not.toContain('diagnostics');

    await user.selectOptions(select, 'scan');
    expect(within(form).queryByLabelText(/Caminhos/)).not.toBeInTheDocument();
    expect(within(form).getByText(/quick ou rapida/)).toBeInTheDocument();

    await user.selectOptions(select, 'kill');
    expect(within(form).queryByLabelText(/bootId/)).not.toBeInTheDocument();
    expect(within(form).queryByText(/\/proc/)).not.toBeInTheDocument();

    expect(options).not.toContain('release');
    expect(options).not.toContain('isolate');
  });

  it('Linux response tab: scan paths, bootId and the netfilter isolation', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('responder'), ...routes(LINUX)]);
    renderApp('/devices/d1');
    await user.click(await screen.findByText('Ações do dispositivo', { exact: true }));
    await user.click(screen.getByRole('button', { name: 'Outras ações' }));
    const form = await screen.findByRole('form', { name: 'Executar ação no dispositivo' });
    const select = within(form).getByLabelText('Ação');
    await user.selectOptions(select, 'scan');
    expect(within(form).getByLabelText(/Caminhos/)).toBeInTheDocument();
    await user.selectOptions(select, 'kill');
    expect(within(form).getByLabelText(/bootId/)).toBeInTheDocument();
    expect(within(form).queryByText(/FILETIME/)).not.toBeInTheDocument();
    expect(within(select).queryByRole('option', { name: /Liberar isolamento/ })).not.toBeInTheDocument();
  });

  it('the list filters by platform with readable names', async () => {
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices', () => json(200, { items: [LINUX, { ...WINDOWS, id: 'd2' }], total: 2 })],
      [
        'GET',
        '/api/devices/facets',
        () =>
          json(200, {
            total: 2,
            facets: {
              health: [],
              online: [],
              state: [],
              isolation: [],
              os: [
                { value: 'Ubuntu 26.04', count: 1 },
                { value: 'Windows Server 2022', count: 1 },
              ],
              platform: [
                { value: 'linux', count: 1 },
                { value: 'windows', count: 1 },
              ],
              group: [],
              agent_version: [],
              update: [],
              tag: [],
            },
          }),
      ],
    ]);
    const user = userEvent.setup();
    renderApp('/devices');
    expect(await screen.findByText('Inventário e saúde da proteção em endpoints Windows e Linux.')).toBeInTheDocument();
    const facet = await screen.findByRole('region', { name: 'Plataforma' });
    await user.click(within(facet).getByLabelText(/Windows/));
    await screen.findByText('Plataforma: Windows');
    expect(mock.to('GET', '/api/devices').at(-1)!.query.get('platform')).toBe('windows');
  });
});
