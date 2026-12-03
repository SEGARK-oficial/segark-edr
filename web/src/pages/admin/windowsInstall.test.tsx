import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { AgentRelease, InstallLinkCreated, InstallStatus, WindowsInstallStatus } from '../../api/install';
import type { ResponseActionInfo } from '../../api/liveResponse';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sequence, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

// A fake link secret, in parts so secret scanners skip it.
const LINK_SECRET = ['oil_', 'V2luZG93cy1saW5rLXNlY3JldC1zaG93bi1vbmNlLTAwMDA'].join('');
const PIN = 'a'.repeat(64);
const PUB = '3b'.repeat(32);
// Fake key ids built from parts so the secret scan does not read them as API keys.
const KEY_CURRENT = '01'.repeat(8);
const KEY_RESERVE = 'fe'.repeat(8);
const MSI = 'OpenEDRAgent-1.0.0-windows-x86_64.msi';
const MSIEXEC = `msiexec /i ${MSI} OPENEDR_SERVER=https://edr.example.com:9080 OPENEDR_PIN=${PIN} OPENEDR_TOKEN=${LINK_SECRET} /qn /l*v openedr-install.log`;
const POWERSHELL = `$p = Start-Process -FilePath msiexec.exe -ArgumentList @('/i', '${MSI}', 'OPENEDR_SERVER=https://edr.example.com:9080', 'OPENEDR_PIN=${PIN}', 'OPENEDR_TOKEN=${LINK_SECRET}', '/qn', '/l*v', 'openedr-install.log') -Wait -PassThru -NoNewWindow; exit $p.ExitCode`;

const token = {
  id: 't1',
  name: 'estacoes',
  prefix: 'oet_win123',
  group: 'windows',
  tags: {},
  max_uses: null,
  uses: 0,
  allow_session_reauth: false,
  expires_at: '2099-01-01T00:00:00Z',
  revoked: false,
  created_at: '2026-10-25T10:00:00Z',
};

const windowsReady: WindowsInstallStatus = {
  target: 'windows-x86_64',
  site_ready: true,
  release: {
    id: 'w1',
    version: '1.0.0',
    channel: 'stable',
    source: 'github',
    sha256: 'ab'.repeat(32),
    size: 9_000_000,
    msi: true,
    msi_name: MSI,
    msi_sha256: 'cd'.repeat(32),
    msi_size: 12_582_912,
  },
  selection_notes: [],
  install_provision_key: {
    configured: true,
    current: { role: 'current', key_id: KEY_CURRENT, public_key_hex: PUB },
    reserve: [{ role: 'reserve', key_id: KEY_RESERVE, public_key_hex: '4c'.repeat(32) }],
    ci_value: `${PUB},${'4c'.repeat(32)}`,
    problems: [],
  },
  ready: true,
  gaps: [],
};

const status = (windows: WindowsInstallStatus): InstallStatus => ({
  ready: false,
  gateway_url: 'https://edr.example.com:9080',
  pins: 2,
  management_cidrs: [],
  update_anchors: false,
  releases: [],
  release_keys: 1,
  gaps: [{ code: 'no_release', severity: 'blocking', message: 'no agent release' }],
  windows,
});

const windowsRelease: AgentRelease = {
  id: 'w1',
  version: '1.0.0',
  arch: 'windows-x86_64',
  target: 'windows-x86_64',
  os: 'windows',
  sha256: 'ab'.repeat(32),
  size: 9_000_000,
  manifest_sha256: 'cd'.repeat(32),
  installer_sha256: 'ef'.repeat(32),
  release_key: '12'.repeat(32),
  mode: 'windows',
  files: 7,
  units: [],
  binaries: ['sscm.exe', 'sensor-agentd.exe'],
  configs: [],
  uploaded_at: '2026-10-25T09:00:00Z',
  withdrawn_at: null,
  active: true,
  channel: 'stable',
  source: 'upload',
  source_ref: null,
  published_at: null,
  promoted: true,
  promoted_at: '2026-10-25T09:00:00Z',
  msi_sha256: null,
  msi_size: null,
  msi_name: null,
};

const created: InstallLinkCreated = {
  id: 'l9',
  name: 'estações lote 1',
  enrollment_token_id: 't1',
  enrollment_token_name: 'estacoes',
  enrollment_token_prefix: 'oet_win123',
  created_at: '2026-10-25T10:00:00Z',
  expires_at: '2026-10-28T10:00:00Z',
  revoked_at: null,
  max_uses: null,
  uses: 0,
  last_used_at: null,
  last_used_ip: null,
  status: 'active',
  url: `https://edr.example.com:9080/install/${LINK_SECRET}.sh`,
  commands: { curl: 'curl …', wget: 'wget …' },
  windows: { msiexec: MSIEXEC, powershell: POWERSHELL, msi: MSI, msi_available: true },
  note: 'shown once',
};

function routes(extra: Route[] = [], windows = windowsReady, platformAdmin = false): Route[] {
  return [
    ...extra,
    ...sessionRoutes('admin', { is_platform_admin: platformAdmin }),
    ['GET', '/api/enrollment-tokens', () => json(200, { items: [token] })],
    ['GET', '/api/install/status', () => json(200, status(windows))],
    ['GET', '/api/install-links', () => json(200, { items: [] })],
    ['GET', '/api/agent-releases', () => json(200, { items: [windowsRelease] })],
    ['GET', '/api/agent-releases/selection', () => json(200, { items: [] })],
    ['GET', '/api/agent-releases/sync', () => json(200, { configured: false, service_running: false })],
  ];
}

async function chooseWindows(user: ReturnType<typeof userEvent.setup>) {
  renderApp('/install');
  const group = await screen.findByRole('radiogroup', { name: 'Sistema operacional' });
  await user.click(within(group).getByLabelText('Windows'));
}

describe('Instalação: agente Windows', () => {
  it('switches to Windows: release, MSI and the public provisioning key; Linux-only cards hidden', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    installFetch(routes());
    renderApp('/install');
    expect(await screen.findByText('Prontidão do instalador')).toBeInTheDocument();
    await user.click(within(screen.getByRole('radiogroup', { name: 'Sistema operacional' })).getByLabelText('Windows'));
    const card = (await screen.findByText('Agente Windows')).closest('section, .card') as HTMLElement;
    expect(within(card).getByText(MSI)).toBeInTheDocument();
    expect(within(card).getByText(PUB)).toBeInTheDocument();
    expect(within(card).getByText(KEY_CURRENT)).toBeInTheDocument();
    expect(screen.queryByText('Prontidão do instalador')).not.toBeInTheDocument();
    expect(screen.queryByText(/Pacote do site/)).not.toBeInTheDocument();
    await user.click(within(card).getByRole('button', { name: 'Copiar chaves públicas' }));
    expect(writeText).toHaveBeenCalledWith(`${PUB},${'4c'.repeat(32)}`);
    // Windows is ready (the Linux side is not): generating is not blocked by the Linux gaps.
    expect(screen.queryByText(/Resolva as pendências bloqueantes/)).not.toBeInTheDocument();
  });

  it('shows the msiexec line once, with the PowerShell variant, and forgets it when hidden', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const mock = installFetch(
      routes([
        ['POST', '/api/install-links', () => json(201, created)],
        ['GET', '/api/install-links', sequence(() => json(200, { items: [] }), () => json(200, { items: [{ ...created, url: undefined, commands: undefined, windows: undefined }] }))],
      ]),
    );
    await chooseWindows(user);
    const form = await screen.findByRole('form', { name: 'Gerar comando de instalação' });
    await user.selectOptions(within(form).getByLabelText('Token de registro'), 't1');
    await user.type(within(form).getByLabelText('Nome do link'), 'estações lote 1');
    await user.click(within(form).getByRole('button', { name: 'Gerar comando de instalação' }));
    expect(mock.to('POST', '/api/install-links')).toHaveLength(1);
    const region = await screen.findByRole('region', { name: 'Instalação Windows “estações lote 1”' });
    expect(within(region).getByText(/Exibido uma única vez/)).toBeInTheDocument();
    const box = within(region).getByLabelText('Comando de instalação Windows (msiexec)');
    expect(box).toHaveValue(MSIEXEC);
    expect((box as HTMLTextAreaElement).value).toMatch(/OPENEDR_SERVER=https:\/\/.* OPENEDR_PIN=[0-9a-f]{64} OPENEDR_TOKEN=oil_/);
    await user.click(within(region).getByRole('button', { name: 'Copiar comando' }));
    expect(writeText).toHaveBeenCalledWith(MSIEXEC);
    await user.click(within(region).getByLabelText('PowerShell'));
    expect(within(region).getByLabelText('Comando de instalação Windows (powershell)')).toHaveValue(POWERSHELL);
    expect(within(region).getByText(/GPO \/ Intune/)).toBeInTheDocument();
    await user.click(within(region).getByRole('button', { name: 'Já copiei, ocultar' }));
    expect(screen.queryByRole('region', { name: /Instalação Windows/ })).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain(LINK_SECRET);
    expect(screen.queryByDisplayValue(new RegExp(LINK_SECRET))).not.toBeInTheDocument();
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(LINK_SECRET);
  });

  it('downloads the MSI of the selected release', async () => {
    const user = userEvent.setup();
    const createObjectURL = vi.fn(() => 'blob:https://console.test/msi');
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() });
    const mock = installFetch(
      routes([
        [
          'GET',
          '/api/agent-releases/windows-msi',
          () =>
            new Response(new Uint8Array([0xd0, 0xcf, 0x11, 0xe0]), {
              status: 200,
              headers: { 'content-type': 'application/x-msi', 'content-disposition': `attachment; filename="${MSI}"` },
            }),
        ],
      ]),
    );
    await chooseWindows(user);
    await user.click(await screen.findByRole('button', { name: 'Baixar MSI' }));
    await waitFor(() => expect(mock.to('GET', '/api/agent-releases/windows-msi')).toHaveLength(1));
    await waitFor(() => expect(createObjectURL).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/MSI baixado/)).toBeInTheDocument();
  });

  it('lists what is missing in Portuguese and blocks the msiexec line while not ready', async () => {
    const user = userEvent.setup();
    const pending: WindowsInstallStatus = {
      ...windowsReady,
      release: { ...windowsReady.release!, msi: false, msi_name: null, msi_sha256: null, msi_size: null },
      install_provision_key: { configured: false, current: null, reserve: [], ci_value: null, problems: [] },
      ready: false,
      gaps: [
        { code: 'no_windows_msi', severity: 'info', message: 'no MSI' },
        { code: 'install_provision_key_not_configured', severity: 'warning', message: 'no key' },
      ],
    };
    installFetch(routes([], pending));
    await chooseWindows(user);
    const gaps = await screen.findByRole('list', { name: 'Pendências do agente Windows' });
    expect(within(gaps).getByText(/ainda não tem o MSI/)).toBeInTheDocument();
    expect(within(gaps).getByText(/OPENEDR_SIGNER_INSTALL_PROVISION_KEY/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Baixar MSI' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Gerar comando de instalação' })).toBeDisabled();
    expect(screen.getByText(/Não configurada: gere com/)).toBeInTheDocument();
  });

  it('lets a platform administrator upload the MSI of a Windows release', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes([['POST', '/api/agent-releases/w1/msi', () => json(200, { ...windowsRelease, msi_name: MSI })]], windowsReady, true),
    );
    renderApp('/install');
    const table = await screen.findByRole('table', { name: 'Versões do agente' });
    const row = within(table).getByText('windows-x86_64').closest('tr') as HTMLElement;
    expect(within(row).getByText('sem MSI')).toBeInTheDocument();
    const input = within(row).getByLabelText('MSI da versão 1.0.0');
    await user.upload(input, new File([new Uint8Array([0xd0, 0xcf])], MSI, { type: 'application/x-msi' }));
    await user.click(within(row).getByRole('button', { name: 'Enviar MSI' }));
    await waitFor(() => expect(mock.to('POST', '/api/agent-releases/w1/msi')).toHaveLength(1));
    expect(await screen.findByText('MSI da versão 1.0.0 enviado.')).toBeInTheDocument();
  });
});

const WINDOWS_CATALOG: ResponseActionInfo[] = [
  { app_id: 'ISOLATION', kind: 'Isolation', min_role: 'responder', needs_approval: false, available: true, unavailable_reason: null, note: null, platforms: ['linux', 'windows'] },
  { app_id: 'CORE', kind: 'Cancel', min_role: 'responder', needs_approval: false, available: true, unavailable_reason: null, note: null, platforms: ['linux', 'windows'] },
];

describe('Ações de resposta num dispositivo Windows', () => {
  it('asks the catalog for the device platform and offers only what the Windows agent runs', async () => {
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/devices/d1', () => json(200, deviceFixture({ os: 'windows', os_name: 'Windows 11 IoT Enterprise LTSC' }))],
      ['GET', '/api/live-response/status', () => json(200, { configured: true, mfa_required: true, user_mfa_enabled: true, can_start: true, unavailable_reason: null, max_session_s: 3600, idle_timeout_s: 900, token_ttl_s: 300 })],
      ['GET', '/api/response-actions', () => json(200, { items: WINDOWS_CATALOG })],
      ['GET', '/api/devices/d1/quarantine', () => json(200, { window_days: 30, removed: { restored: 0, deleted: 0 }, items: [] })],
      ['GET', '/api/devices/d1/terminal-sessions', () => json(200, { items: [], total: 0 })],
      ['GET', '/api/terminal-sessions', () => json(200, { items: [], total: 0 })],
    ]);
    renderApp('/devices/d1/live-response');
    const form = await screen.findByRole('form', { name: 'Executar ação de resposta' });
    // Asked for this device: the server narrows the Windows subset to the capabilities its agent announces.
    await waitFor(() => expect(mock.to('GET', '/api/response-actions').at(-1)?.query.get('device_id')).toBe('d1'));
    const select = within(form).getByLabelText('Ação de resposta');
    expect(within(select).getByRole('option', { name: /Isolar host da rede/ })).toBeEnabled();
    expect(within(select).getByRole('option', { name: /Varredura agora/ })).toBeDisabled();
    expect(within(select).getByRole('option', { name: /Limpar ameaças/ })).toBeDisabled();
    expect(within(form).getByText(/Dispositivo Windows/)).toBeInTheDocument();
  });
});
