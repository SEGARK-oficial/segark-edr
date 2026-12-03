import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type {
  AgentRelease,
  InstallLink,
  InstallLinkCreated,
  InstallStatus,
  ReleaseSelection,
  ReleaseSyncStatus,
} from '../../api/install';
import { apiError, installFetch, json, sequence, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { DEFAULT_TOKEN_NAME, linkHours, pickDefaultToken } from './QuickInstall';

// A fake link ("foobar-secret-shown-once-only" in base64), in parts so secret scanners skip it.
const LINK_SECRET = ['oil_', 'Zm9vYmFyLXNlY3JldC1zaG93bi1vbmNlLW9ubHktMDAwMDA'].join('');
const INSTALL_URL = `https://edr.example.com:9080/install/${LINK_SECRET}.sh`;
const PINS = 'sha256//wJ0VsGTTxVSnHL9kNWAzi/WrR+jr9x1SzE3gmsJXZZc=;sha256//iztgauOyYHHY1keVYwbJbNA7B0h9Kytoyopbld8ubTE=';
const CURL = `C=$(mktemp) && F=$(mktemp) && printf '%s\\n' '-----BEGIN CERTIFICATE-----' 'MIIB' '-----END CERTIFICATE-----' > "$C" && curl --proto '=https' --tlsv1.2 -fsS --retry 5 --cacert "$C" --pinnedpubkey '${PINS}' -o "$F" '${INSTALL_URL}' && sudo sh "$F"; R=$?; rm -f "$C" "$F"; (exit $R)`;
const WGET = `C=$(mktemp) && F=$(mktemp) && printf '%s\\n' '-----BEGIN CERTIFICATE-----' 'MIIB' '-----END CERTIFICATE-----' > "$C" && wget -q --https-only --ca-certificate="$C" --pinnedpubkey='${PINS}' -O "$F" '${INSTALL_URL}' && sudo sh "$F"; R=$?; rm -f "$C" "$F"; (exit $R)`;

const token = {
  id: 't1',
  name: 'servidores-web',
  prefix: 'oet_abc123',
  group: 'web',
  tags: { env: 'prod' },
  max_uses: null,
  uses: 0,
  allow_session_reauth: false,
  expires_at: '2099-01-01T00:00:00Z',
  revoked: false,
  created_at: '2026-10-21T20:00:00Z',
};
const revokedToken = { ...token, id: 't2', name: 'antigo', prefix: 'oet_old000', revoked: true };

const ready: InstallStatus = {
  ready: true,
  gateway_url: 'https://edr.example.com:9080',
  pins: 2,
  management_cidrs: [],
  update_anchors: false,
  releases: [{ arch: 'aarch64', version: '3.1.0', mode: 'systemd' }],
  release_keys: 1,
  gaps: [
    { code: 'ed25519_updates', severity: 'info', message: 'automatic updates: Ed25519 catalog per architecture' },
    { code: 'isolation_resolved_on_host', severity: 'info', message: 'resolved on host' },
  ],
};

const link: InstallLink = {
  id: 'l1',
  name: 'lote 1',
  enrollment_token_id: 't1',
  enrollment_token_name: 'servidores-web',
  enrollment_token_prefix: 'oet_abc123',
  created_at: '2026-10-22T10:00:00Z',
  expires_at: '2026-10-25T10:00:00Z',
  revoked_at: null,
  max_uses: 10,
  uses: 3,
  last_used_at: '2026-10-22T11:00:00Z',
  last_used_ip: '203.0.113.7',
  status: 'active',
};

const created: InstallLinkCreated = { ...link, uses: 0, last_used_at: null, last_used_ip: null, url: INSTALL_URL, commands: { curl: CURL, wget: WGET }, note: 'shown once' };

const release: AgentRelease = {
  id: 'r1',
  version: '3.1.0',
  arch: 'aarch64',
  sha256: 'ab'.repeat(32),
  size: 5_242_880,
  manifest_sha256: 'cd'.repeat(32),
  installer_sha256: 'ef'.repeat(32),
  release_key: '12'.repeat(32),
  mode: 'systemd',
  files: 18,
  units: ['sensor-agentd.service'],
  binaries: ['sensor-agentd', 'sensor-installer'],
  configs: [],
  uploaded_at: '2026-10-22T09:00:00Z',
  withdrawn_at: null,
  active: true,
  selected: true,
  rings: ['broad'],
  installed: { hosts: 9, of: 12, reporting: 11, last_reported_at: '2026-10-22T11:30:00Z' },
  channel: 'stable',
  source: 'upload',
  source_ref: null,
  published_at: null,
  promoted: true,
  promoted_at: '2026-10-22T09:00:00Z',
};

// Imported from the agent's CI: a newer stable build waiting for promotion and a beta build.
const imported: AgentRelease = {
  ...release,
  id: 'r3',
  version: '3.2.0',
  sha256: 'cd'.repeat(32),
  source: 'github',
  source_ref: 'SEGARK-oficial/segark-edr-agent@v3.2.0',
  published_at: '2026-10-22T11:00:00Z',
  promoted: false,
  promoted_at: null,
  active: false,
};
const beta: AgentRelease = {
  ...imported,
  id: 'r4',
  version: '3.3.0-dev.7.gabc1234',
  sha256: 'ef'.repeat(32),
  channel: 'beta',
  source_ref: 'SEGARK-oficial/segark-edr-agent@3.3.0-dev.7.gabc1234',
  promoted: true,
  promoted_at: '2026-10-22T11:05:00Z',
};

const selections: ReleaseSelection[] = [
  {
    arch: 'aarch64',
    channel: 'stable',
    mode: 'latest',
    release_id: null,
    auto_promote: false,
    configured: false,
    updated_at: null,
    active_release: { id: 'r1', version: '3.1.0', channel: 'stable', source: 'upload' },
    notes: ['awaiting_promotion'],
  },
  {
    arch: 'x86_64',
    channel: 'stable',
    mode: 'latest',
    release_id: null,
    auto_promote: false,
    configured: false,
    updated_at: null,
    active_release: null,
    notes: [],
  },
];

const syncStatus: ReleaseSyncStatus = {
  configured: true,
  source: 'github',
  source_name: 'SEGARK-oficial/segark-edr-agent',
  interval_s: 3600,
  service_seen_at: '2026-10-22T12:00:00Z',
  service_running: true,
  running: false,
  requested_at: null,
  next_run_at: '2026-10-22T13:00:00Z',
  last_started_at: '2026-10-22T11:59:00Z',
  last_finished_at: '2026-10-22T12:00:00Z',
  last_outcome: 'partial',
  last_error: null,
  counts: { imported: 2, skipped: 4, rejected: 1, failed: 0, pruned: 0 },
  rejections: [
    {
      release: 'SEGARK-oficial/segark-edr-agent@v3.1.9',
      asset: 'release.json',
      reason: 'release.json signature does not verify with any configured release key',
    },
  ],
};

function routes(extra: Route[] = [], platformAdmin = false): Route[] {
  return [
    ...extra,
    ...sessionRoutes('admin', { is_platform_admin: platformAdmin }),
    ['GET', '/api/enrollment-tokens', () => json(200, { items: [token, revokedToken] })],
    ['GET', '/api/install/status', () => json(200, ready)],
    ['GET', '/api/install-links', () => json(200, { items: [link] })],
    ['GET', '/api/agent-releases', () => json(200, { items: [release] })],
    ['GET', '/api/agent-releases/selection', () => json(200, { items: selections })],
    ['GET', '/api/agent-releases/sync', () => json(200, syncStatus)],
  ];
}

describe('Instalação: comando de instalação', () => {
  it('generates the command once (curl and wget), with TLS pinned, and forgets it when hidden', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const mock = installFetch(
      routes([
        ['POST', '/api/install-links', () => json(201, created)],
        ['GET', '/api/install-links', sequence(() => json(200, { items: [] }), () => json(200, { items: [link] }))],
      ]),
    );
    renderApp('/install');
    const form = await screen.findByRole('form', { name: 'Gerar comando de instalação' });
    // Only usable tokens are offered.
    const select = within(form).getByLabelText('Token de registro');
    await within(select).findByRole('option', { name: /servidores-web/ });
    expect(within(select).queryByText(/antigo/)).not.toBeInTheDocument();
    await user.selectOptions(select, 't1');
    await user.type(within(form).getByLabelText('Nome do link'), 'lote 1');
    const hours = within(form).getByLabelText('Validade (horas, 1–720)');
    await user.tripleClick(hours);
    await user.keyboard('24');
    await user.type(within(form).getByLabelText('Máximo de downloads (vazio = 1, o padrão)'), '10');
    await user.click(within(form).getByRole('button', { name: 'Gerar comando de instalação' }));

    expect(mock.to('POST', '/api/install-links')[0].body).toEqual({
      enrollment_token_id: 't1',
      name: 'lote 1',
      expires_in_hours: 24,
      max_uses: 10,
    });
    const region = await screen.findByRole('region', { name: 'Comando de instalação “lote 1”' });
    expect(within(region).getByText(/Exibido uma única vez/)).toBeInTheDocument();
    const box = within(region).getByLabelText('Comando de instalação (curl)');
    expect(box).toHaveValue(CURL);
    expect((box as HTMLTextAreaElement).value).toContain('--pinnedpubkey');
    expect((box as HTMLTextAreaElement).value).not.toMatch(/\s-k\s|--insecure|\|\s*sh/);
    await user.click(within(region).getByRole('button', { name: 'Copiar comando' }));
    expect(writeText).toHaveBeenCalledWith(CURL);
    await user.click(within(region).getByLabelText('wget (GNU)'));
    expect(within(region).getByLabelText('Comando de instalação (wget)')).toHaveValue(WGET);
    // The list was reloaded with the new link (without its secret).
    expect(await screen.findByText('lote 1')).toBeInTheDocument();

    await user.click(within(region).getByRole('button', { name: 'Já copiei, ocultar' }));
    expect(screen.queryByRole('region', { name: /Comando de instalação/ })).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain(LINK_SECRET);
    expect(screen.queryByDisplayValue(new RegExp(LINK_SECRET))).not.toBeInTheDocument();
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(LINK_SECRET);
  });

  it('shows the readiness gaps in Portuguese and blocks generation while not ready', async () => {
    const notReady: InstallStatus = {
      ...ready,
      ready: false,
      releases: [],
      gaps: [{ code: 'no_release', severity: 'blocking', message: 'no agent release uploaded' }],
    };
    installFetch(routes([['GET', '/api/install/status', () => json(200, notReady)]]));
    renderApp('/install');
    const gaps = await screen.findByRole('list', { name: 'Pendências do instalador' });
    expect(within(gaps).getByText(/Nenhuma versão do agente foi enviada/)).toBeInTheDocument();
    expect(within(gaps).getByText('Bloqueia')).toBeInTheDocument();
    expect(screen.getByText('Não está pronto')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Gerar comando de instalação' })).toBeDisabled();
  });

  it('says hosts update through the Ed25519 catalog, with no SDD3-anchor warning', async () => {
    installFetch(routes());
    renderApp('/install');
    const gaps = await screen.findByRole('list', { name: 'Pendências do instalador' });
    expect(within(gaps).getByText(/Atualização automática: catálogo Ed25519 por arquitetura/)).toBeInTheDocument();
    expect(within(gaps).queryByText(/Sem âncoras de confiança SDD3/)).not.toBeInTheDocument();
    expect(within(gaps).getAllByText('Informação').length).toBeGreaterThan(0);
  });

  it('reads antimalware at install from the active payloads: per-arch warning or the enabled note', async () => {
    const partial: InstallStatus = {
      ...ready,
      gaps: [
        {
          code: 'no_antimalware_config',
          severity: 'warning',
          arch: 'x86_64',
          message: 'the x86_64 payload (3.0.0) does not ship av-engine.json and av-content-keys.json',
        },
      ],
    };
    installFetch(routes([['GET', '/api/install/status', () => json(200, partial)]]));
    const { unmount } = renderApp('/install');
    let gaps = await screen.findByRole('list', { name: 'Pendências do instalador' });
    expect(within(gaps).getByText(/O pacote x86_64 não traz av-engine.json e av-content-keys.json/)).toBeInTheDocument();
    expect(within(gaps).getByText('Atenção')).toBeInTheDocument();
    unmount();

    const enabled: InstallStatus = {
      ...ready,
      gaps: [{ code: 'antimalware_enabled', severity: 'info', content: '7000', message: 'antimalware enabled at install (content 7000)' }],
    };
    installFetch(routes([['GET', '/api/install/status', () => json(200, enabled)]]));
    renderApp('/install');
    gaps = await screen.findByRole('list', { name: 'Pendências do instalador' });
    expect(within(gaps).getByText('Antimalware ativado na instalação (conteúdo 7000).')).toBeInTheDocument();
    expect(within(gaps).getByText('Informação')).toBeInTheDocument();
    expect(within(gaps).queryByText(/instalado desligado/)).not.toBeInTheDocument();
  });

  it('shows the server reason when the link is refused', async () => {
    const user = userEvent.setup();
    installFetch(routes([['POST', '/api/install-links', () => apiError(409, 'token_unusable', 'the enrollment token is revoked, expired or exhausted')]]));
    renderApp('/install');
    const form = await screen.findByRole('form', { name: 'Gerar comando de instalação' });
    await within(form).findByRole('option', { name: /servidores-web/ });
    await user.selectOptions(within(form).getByLabelText('Token de registro'), 't1');
    await user.type(within(form).getByLabelText('Nome do link'), 'x');
    await user.click(within(form).getByRole('button', { name: 'Gerar comando de instalação' }));
    expect(await within(form).findByText(/the enrollment token is revoked/)).toBeInTheDocument();
  });
});

describe('Instalação: links, versões, script e desinstalação', () => {
  it('lists links with their status and revokes one after confirmation', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes([
        ['POST', '/api/install-links/l1/revoke', () => json(200, { ...link, status: 'revoked' })],
        ['GET', '/api/install-links', sequence(() => json(200, { items: [link] }), () => json(200, { items: [{ ...link, status: 'revoked' }] }))],
      ]),
    );
    renderApp('/install');
    const table = await screen.findByRole('table', { name: 'Links de instalação' });
    const row = within(table).getByText('lote 1').closest('tr') as HTMLElement;
    expect(within(row).getByText('3 / 10')).toBeInTheDocument();
    expect(within(row).getByText('203.0.113.7')).toBeInTheDocument();
    expect(within(row).getByText('Válido')).toBeInTheDocument();
    await user.click(within(row).getByRole('button', { name: 'Revogar' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Revogar' }));
    await waitFor(() => expect(mock.to('POST', '/api/install-links/l1/revoke')).toHaveLength(1));
    expect(await within(table).findByText('Revogado')).toBeInTheDocument();
  });

  it('a selected release that no ring offers is "selecionada", and a link shows the plan it installs', async () => {
    const pinnedElsewhere: AgentRelease = {
      ...release,
      id: 'r9',
      version: '3.3.0',
      selected: true,
      rings: [],
      active: false,
      installed: { hosts: 0, of: 12, reporting: 11, last_reported_at: null },
    };
    const offered: AgentRelease = { ...release, selected: false };
    const plan = {
      ring: 'broad',
      is_default: true,
      source: 'default',
      targets: [
        { target: 'aarch64', release: { id: 'r1', version: '3.1.0', channel: 'stable', sha256: 'ab'.repeat(32), size: 1 }, pinned: true, reason: null },
        { target: 'x86_64', release: null, pinned: true, reason: 'pinned_missing' },
        { target: 'windows-x86_64', release: null, pinned: false, reason: 'no_release' },
      ],
    };
    installFetch(
      routes([
        ['GET', '/api/agent-releases', () => json(200, { items: [pinnedElsewhere, offered] })],
        ['GET', '/api/install/status', () => json(200, { ...ready, plan })],
      ]),
    );
    renderApp('/install');
    const table = await screen.findByRole('table', { name: 'Versões do agente' });
    const selected = within(table).getByText('3.3.0').closest('tr') as HTMLElement;
    expect(within(selected).getByText('Selecionada')).toBeInTheDocument();
    expect(within(selected).queryByText('Oferecida')).not.toBeInTheDocument();
    expect(within(selected).getByText('nenhum host informa esta versão', { exact: false })).toBeInTheDocument();
    const row = within(table).getByText('3.1.0').closest('tr') as HTMLElement;
    expect(within(row).getByText('Oferecida')).toBeInTheDocument();
    // the readiness card carries the resolved plan: ring, version and digest, and why a target has none
    const readiness = (await screen.findByRole('heading', { name: 'Prontidão do instalador' })).closest('section') as HTMLElement;
    expect(within(readiness).getByText('fixada no anel')).toBeInTheDocument();
    expect(within(readiness).getByText('o anel está fixado em uma versão que não existe mais')).toBeInTheDocument();
    expect(within(readiness).queryByText('Windows x86_64')).not.toBeInTheDocument();
  });

  it('tenant admins see the releases but cannot upload or withdraw', async () => {
    installFetch(routes());
    renderApp('/install');
    const table = await screen.findByRole('table', { name: 'Versões do agente' });
    // offered (to which ring) and installed (on how many hosts, of how many) are shown apart, never as "em uso"
    expect(within(table).queryByText('Em uso')).not.toBeInTheDocument();
    expect(within(table).getByText('Oferecida')).toBeInTheDocument();
    expect(within(within(table).getByLabelText('Anéis que oferecem a versão 3.1.0')).getByText('broad')).toBeInTheDocument();
    expect(within(table).getByRole('img', { name: 'Instalada em 9 de 12 hosts (75%)' })).toBeInTheDocument();
    expect(within(table).getByTitle('12 hosts ativos desta arquitetura; 1 ainda não informaram a versão')).toBeInTheDocument();
    expect(within(table).getByText('5.0 MiB', { exact: false })).toBeInTheDocument();
    expect(within(table).queryByRole('button', { name: 'Retirar' })).not.toBeInTheDocument();
    expect(screen.queryByRole('form', { name: 'Enviar versão do agente' })).not.toBeInTheDocument();
    expect(screen.getByText(/Somente administradores da plataforma/)).toBeInTheDocument();
  });

  it('platform admins upload a signed payload as multipart and withdraw a release', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes(
        [
          ['POST', '/api/agent-releases', () => json(201, { ...release, id: 'r2', version: '3.2.0' })],
          ['POST', '/api/agent-releases/r1/withdraw', () => json(200, { ...release, withdrawn_at: '2026-10-22T12:00:00Z', active: false })],
        ],
        true,
      ),
    );
    renderApp('/install');
    const form = await screen.findByRole('form', { name: 'Enviar versão do agente' });
    const file = new File([new Uint8Array([0x1f, 0x8b, 1, 2])], 'payload-3.2.0-aarch64.tar.gz', { type: 'application/gzip' });
    await user.upload(within(form).getByLabelText('Pacote assinado (.tar.gz)'), file);
    await user.click(within(form).getByRole('button', { name: 'Enviar e verificar' }));
    await waitFor(() => expect(mock.to('POST', '/api/agent-releases')).toHaveLength(1));
    const sent = mock.to('POST', '/api/agent-releases')[0].body as FormData;
    expect(sent).toBeInstanceOf(FormData);
    expect((sent.get('file') as File).name).toBe('payload-3.2.0-aarch64.tar.gz');
    expect(await screen.findByText(/Versão 3.2.0 \(aarch64\) verificada e publicada/)).toBeInTheDocument();

    const table = screen.getByRole('table', { name: 'Versões do agente' });
    await user.click(within(table).getByRole('button', { name: 'Retirar' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Retirar' }));
    await waitFor(() => expect(mock.to('POST', '/api/agent-releases/r1/withdraw')).toHaveLength(1));
  });

  it('explains a refused payload with the server reason', async () => {
    const user = userEvent.setup();
    installFetch(
      routes([['POST', '/api/agent-releases', () => apiError(400, 'invalid_release', 'the manifest signature does not verify with any configured release key')]], true),
    );
    renderApp('/install');
    const form = await screen.findByRole('form', { name: 'Enviar versão do agente' });
    await user.upload(within(form).getByLabelText('Pacote assinado (.tar.gz)'), new File([new Uint8Array([1])], 'p.tar.gz'));
    await user.click(within(form).getByRole('button', { name: 'Enviar e verificar' }));
    expect(await within(form).findByText(/signature does not verify/)).toBeInTheDocument();
  });

  it('previews the script and shows the uninstall command', async () => {
    const user = userEvent.setup();
    const script = '#!/bin/sh\n# SEGARK EDR thin installer\nprintf \'%s\' \'PREVIEW-ONLY-NOT-A-CREDENTIAL\' > "$WORK/enroll.token"\n';
    installFetch(routes([['GET', '/api/install/preview', () => new Response(script, { status: 200, headers: { 'content-type': 'text/plain; charset=utf-8' } })]]));
    renderApp('/install');
    await user.click(await screen.findByRole('button', { name: 'Pré-visualizar o script' }));
    const pre = await screen.findByLabelText('Conteúdo do script de instalação');
    expect(pre.textContent).toContain('SEGARK EDR thin installer');
    expect(pre.textContent).toContain('PREVIEW-ONLY-NOT-A-CREDENTIAL');
    await user.click(screen.getByRole('button', { name: 'Fechar' }));
    expect(screen.queryByLabelText('Conteúdo do script de instalação')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Comando de desinstalação').textContent).toBe('sudo /opt/sensor-spl/bin/sensor-installer uninstall');
    expect(screen.getByText(/--purge/)).toBeInTheDocument();
  });
});

describe('Instalação: canais, seleção, importação do CI e instalador completo', () => {
  it('shows the channel, the source and the promotion state, and promotes imported releases', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes(
        [
          ['GET', '/api/agent-releases', () => json(200, { items: [beta, imported, release] })],
          ['POST', '/api/agent-releases/r3/promote', () => json(200, { ...imported, promoted: true, active: true })],
          ['POST', '/api/agent-releases/r4/promote', () => json(200, { ...beta, channel: 'stable' })],
        ],
        true,
      ),
    );
    renderApp('/install');
    const table = await screen.findByRole('table', { name: 'Versões do agente' });
    const row = within(table).getByText('3.2.0').closest('tr') as HTMLElement;
    expect(within(row).getByText('Estável')).toBeInTheDocument();
    expect(within(row).getByText('CI (GitHub)')).toBeInTheDocument();
    expect(within(row).getByText('SEGARK-oficial/segark-edr-agent@v3.2.0')).toBeInTheDocument();
    expect(within(row).getByText('Aguardando promoção')).toBeInTheDocument();
    expect(within(row).getByText('publicada no CI')).toBeInTheDocument();
    const uploaded = within(table).getByText('3.1.0').closest('tr') as HTMLElement;
    expect(within(uploaded).getByText('Envio manual')).toBeInTheDocument();
    expect(within(uploaded).getByText('Oferecida')).toBeInTheDocument();
    expect(within(uploaded).queryByRole('button', { name: 'Promover' })).not.toBeInTheDocument();

    await user.click(within(row).getByRole('button', { name: 'Promover' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('candidata do canal Estável');
    await user.click(within(dialog).getByRole('button', { name: 'Promover' }));
    await waitFor(() => expect(mock.to('POST', '/api/agent-releases/r3/promote')).toHaveLength(1));
    expect(mock.to('POST', '/api/agent-releases/r3/promote')[0].body).toEqual({});
    expect(await screen.findByText(/Versão 3.2.0 \(aarch64\) promovida/)).toBeInTheDocument();

    const betaRow = within(table).getByText('3.3.0-dev.7.gabc1234').closest('tr') as HTMLElement;
    expect(within(betaRow).getByText('Beta')).toBeInTheDocument();
    await user.click(within(betaRow).getByRole('button', { name: 'Promover a estável' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Promover a estável' }));
    await waitFor(() => expect(mock.to('POST', '/api/agent-releases/r4/promote')).toHaveLength(1));
    expect(mock.to('POST', '/api/agent-releases/r4/promote')[0].body).toEqual({ channel: 'stable' });
  });

  it('edits the selection of one architecture after an in-page confirmation', async () => {
    const user = userEvent.setup();
    const saved: ReleaseSelection = {
      ...selections[0],
      mode: 'pinned',
      release_id: 'r1',
      auto_promote: true,
      configured: true,
      updated_at: '2026-10-22T12:30:00Z',
      notes: [],
    };
    const mock = installFetch(
      routes(
        [
          ['GET', '/api/agent-releases', () => json(200, { items: [imported, release] })],
          ['PUT', '/api/agent-releases/selection', () => json(200, saved)],
        ],
        true,
      ),
    );
    renderApp('/install');
    const arm = await screen.findByRole('region', { name: 'Seleção aarch64' });
    expect(within(arm).getByText('3.1.0')).toBeInTheDocument();
    expect(within(arm).getByText(/há versão mais nova aguardando promoção/)).toBeInTheDocument();
    expect(within(screen.getByRole('region', { name: 'Seleção x86_64' })).getByText('nenhuma versão')).toBeInTheDocument();
    const save = within(arm).getByRole('button', { name: 'Salvar seleção' });
    expect(save).toBeDisabled(); // nothing changed yet
    await user.selectOptions(within(arm).getByLabelText('Modo'), 'pinned');
    expect(save).toBeDisabled(); // pinned needs a release
    const pin = within(arm).getByLabelText('Versão fixada');
    expect(within(pin).getAllByRole('option').map((o) => o.textContent)).toEqual([
      'Escolha…',
      '3.2.0 (Estável)',
      '3.1.0 (Estável)',
    ]);
    await user.selectOptions(pin, 'r1');
    await user.click(within(arm).getByLabelText(/Promover automaticamente/));
    await user.click(save);
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('Canal Estável, versão fixada 3.1.0, promoção automática ligada.');
    expect(mock.to('PUT', '/api/agent-releases/selection')).toHaveLength(0); // only after confirming
    await user.click(within(dialog).getByRole('button', { name: 'Salvar' }));
    await waitFor(() => expect(mock.to('PUT', '/api/agent-releases/selection')).toHaveLength(1));
    expect(mock.to('PUT', '/api/agent-releases/selection')[0].body).toEqual({
      arch: 'aarch64',
      channel: 'stable',
      mode: 'pinned',
      release_id: 'r1',
      auto_promote: true,
    });
    expect(await screen.findByText(/Seleção de aarch64 salva: em uso 3.1.0/)).toBeInTheDocument();
  });

  it('tenant admins see the selection and the import status read-only', async () => {
    installFetch(routes());
    renderApp('/install');
    const arm = await screen.findByRole('region', { name: 'Seleção aarch64' });
    expect(within(arm).queryByRole('button', { name: 'Salvar seleção' })).not.toBeInTheDocument();
    expect(within(arm).getByText(/Canal Estável, mais recente, promoção automática desligada/)).toBeInTheDocument();
    expect(screen.getByText('A seleção só é alterada por administradores da plataforma.')).toBeInTheDocument();
    await screen.findByText('Serviço ativo');
    expect(screen.queryByRole('button', { name: 'Sincronizar agora' })).not.toBeInTheDocument();
  });

  it('shows the last import (result, counts, refusals) and asks for a run now', async () => {
    const user = userEvent.setup();
    const requested = { ...syncStatus, requested_at: '2026-10-22T12:10:00Z' };
    const mock = installFetch(
      routes(
        [
          ['POST', '/api/agent-releases/sync', () => json(202, requested)],
          ['GET', '/api/agent-releases/sync', sequence(() => json(200, syncStatus), () => json(200, requested))],
        ],
        true,
      ),
    );
    renderApp('/install');
    expect(await screen.findByText('Serviço ativo')).toBeInTheDocument();
    expect(screen.getByText('SEGARK-oficial/segark-edr-agent')).toBeInTheDocument();
    expect(screen.getByText('Concluída com recusas')).toBeInTheDocument();
    const counts = screen.getByRole('list', { name: 'Resultado da última sincronização' });
    expect(counts.textContent).toContain('2 importadas');
    expect(counts.textContent).toContain('1 recusadas');
    const refused = screen.getByRole('list', { name: 'Versões recusadas ou com falha' });
    expect(refused.textContent).toContain('signature does not verify');
    await user.click(screen.getByRole('button', { name: 'Sincronizar agora' }));
    await waitFor(() => expect(mock.to('POST', '/api/agent-releases/sync')).toHaveLength(1));
    expect(await screen.findByText(/Sincronização pedida: o serviço release-sync começa/)).toBeInTheDocument();
    expect(await screen.findByText(/aguardando o serviço/)).toBeInTheDocument();
  });

  it('shows the configuration warning of an ignored index token', async () => {
    const warning =
      'OPENEDR_AGENT_RELEASE_INDEX_TOKEN é ignorada para o servidor de distribuição SEGARK; a licença vem de Administração → Licença';
    const dist: ReleaseSyncStatus = { ...syncStatus, source: 'index', source_name: 'dist.example.test', warnings: [warning] };
    installFetch(routes([['GET', '/api/agent-releases/sync', () => json(200, dist)]], true));
    renderApp('/install');
    const list = await screen.findByRole('list', { name: 'Avisos de configuração do release-sync' });
    expect(list.textContent).toContain(warning);
  });

  it('explains a missing source or a silent service', async () => {
    const off: ReleaseSyncStatus = { configured: false, service_running: false, service_seen_at: null, counts: {} };
    installFetch(routes([['GET', '/api/agent-releases/sync', () => json(200, off)]], true));
    renderApp('/install');
    expect(await screen.findByText('Serviço release-sync sem sinal')).toBeInTheDocument();
    expect(screen.getByText(/Nenhuma origem configurada/)).toBeInTheDocument();
    expect(screen.getByText('Nenhuma sincronização concluída ainda.')).toBeInTheDocument();
  });

  it('downloads the full installer of an active link after confirmation', async () => {
    const user = userEvent.setup();
    const createObjectURL = vi.fn(() => 'blob:https://console.test/full');
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    const mock = installFetch(
      routes([
        [
          'GET',
          '/api/install-links/l1/full-installer',
          () =>
            new Response(new Uint8Array([0x23, 0x21, 0x2f, 0x62, 0x69, 0x6e]), {
              status: 200,
              headers: {
                'content-type': 'application/octet-stream',
                'content-disposition': 'attachment; filename="openedr-install-full-acme.sh"',
              },
            }),
        ],
        [
          'GET',
          '/api/install-links',
          () => json(200, { items: [link, { ...link, id: 'l2', name: 'antigo', status: 'revoked' }] }),
        ],
      ]),
    );
    renderApp('/install');
    const table = await screen.findByRole('table', { name: 'Links de instalação' });
    const revoked = within(table).getByText('antigo').closest('tr') as HTMLElement;
    expect(within(revoked).queryByRole('button', { name: 'Baixar instalador completo' })).not.toBeInTheDocument();
    const row = within(table).getByText('lote 1').closest('tr') as HTMLElement;
    await user.click(within(row).getByRole('button', { name: 'Baixar instalador completo' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog.textContent).toContain('uso único');
    expect(mock.to('GET', '/api/install-links/l1/full-installer')).toHaveLength(0);
    await user.click(within(dialog).getByRole('button', { name: 'Baixar' }));
    await waitFor(() => expect(mock.to('GET', '/api/install-links/l1/full-installer')).toHaveLength(1));
    await waitFor(() => expect(createObjectURL).toHaveBeenCalledTimes(1));
    expect(await screen.findByText(/Instalador completo baixado/)).toBeInTheDocument();
  });
});

describe('Instalação: comando em um clique', () => {
  const now = Date.parse('2026-10-30T12:00:00Z');
  const defaultToken = {
    ...token,
    id: 'tdef',
    name: DEFAULT_TOKEN_NAME,
    group: null,
    tags: null,
    expires_at: '2027-10-30T12:00:00Z',
  };

  it('picks the default token only while it is usable and far from expiry; the link never outlives it', () => {
    expect(pickDefaultToken([token, defaultToken], now)?.id).toBe('tdef');
    expect(pickDefaultToken([{ ...defaultToken, revoked: true }], now)).toBeNull();
    expect(pickDefaultToken([{ ...defaultToken, max_uses: 3, uses: 3 }], now)).toBeNull();
    expect(pickDefaultToken([{ ...defaultToken, expires_at: '2026-11-10T12:00:00Z' }], now)).toBeNull(); // < 30 days left
    expect(pickDefaultToken([token], now)).toBeNull(); // other tokens are never used implicitly
    // A token named like the default but shaped otherwise (made by hand) is never reused.
    for (const shaped of [
      { ...defaultToken, group: 'web' },
      { ...defaultToken, tags: { env: 'prod' } },
      { ...defaultToken, max_uses: 50 },
      { ...defaultToken, allow_session_reauth: true },
    ]) {
      expect(pickDefaultToken([shaped], now)).toBeNull();
    }
    expect(pickDefaultToken([{ ...defaultToken, tags: {} }], now)?.id).toBe('tdef');
    expect(linkHours(defaultToken, now)).toBe(720);
    expect(linkHours({ ...defaultToken, expires_at: '2026-11-01T12:00:00Z' }, now)).toBe(48);
  });

  it('one click creates the default token when there is none, then the link, and shows the command once', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes([
        ['GET', '/api/enrollment-tokens', () => json(200, { items: [token] })],
        ['POST', '/api/enrollment-tokens', () => json(201, { ...defaultToken, token: 'oet_never_shown' })],
        // As the API answers a link created without a limit since the security review: one download.
        ['POST', '/api/install-links', () => json(201, { ...created, name: 'Comando Linux', max_uses: 1 })],
      ]),
    );
    renderApp('/install');
    const card = await screen.findByRole('region', { name: 'Instalar o agente no Linux' });
    const obtain = within(card).getByRole('button', { name: 'Obter o comando de instalação' });
    await waitFor(() => expect(obtain).toBeEnabled());
    await user.click(obtain);
    const region = await within(card).findByRole('region', { name: 'Comando de instalação “Comando Linux”' });
    expect(within(region).getByLabelText('Comando de instalação (curl)')).toHaveValue(CURL);
    // The default token has no limit of its own (the API would bound it to 100 and the card would never reuse it).
    expect(mock.to('POST', '/api/enrollment-tokens')[0].body).toEqual({ name: DEFAULT_TOKEN_NAME, expires_in_days: 365, max_uses: null });
    const body = mock.to('POST', '/api/install-links')[0].body as { enrollment_token_id: string; name: string; expires_in_hours: number; max_uses: number };
    expect(body.enrollment_token_id).toBe('tdef');
    expect(body.name).toMatch(/^Comando Linux · /);
    expect(body.expires_in_hours).toBeGreaterThan(700);
    expect(body.max_uses).toBe(1);
    // The warning and the footer say the same thing: one download, never "sem limite".
    expect(within(region).getByText(/ou até 1 download\./)).toBeInTheDocument();
    expect(within(card).getByText(/para até 1 download\./)).toBeInTheDocument();
    expect(card.textContent).not.toMatch(/sem limite/);
    // The enrollment token's own secret is never displayed.
    expect(screen.queryByText(/oet_never_shown/)).not.toBeInTheDocument();
  });

  it('invalidates every one-click command at once (revokes the default token)', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes([
        [
          'GET',
          '/api/enrollment-tokens',
          sequence(
            () => json(200, { items: [token, defaultToken] }),
            () => json(200, { items: [token, { ...defaultToken, revoked: true }] }),
          ),
        ],
        ['POST', '/api/enrollment-tokens/tdef/revoke', () => json(200, { ...defaultToken, revoked: true })],
      ]),
    );
    renderApp('/install');
    const card = await screen.findByRole('region', { name: 'Instalar o agente no Linux' });
    expect(within(card).getByText(/Cada comando instala um host: vale para 1 download, por até 30 dias/)).toBeInTheDocument();
    expect(card.textContent).not.toMatch(/sem limite/);
    // the destructive action is not beside the install task: it has its own card, saying what it reaches
    expect(within(card).queryByRole('button', { name: 'Invalidar todos os comandos já gerados' })).not.toBeInTheDocument();
    const manage = await screen.findByRole('region', { name: 'Comandos de um clique já gerados' });
    await user.click(within(manage).getByRole('button', { name: 'Invalidar todos os comandos já gerados' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Invalidar comandos' }));
    await waitFor(() => expect(mock.to('POST', '/api/enrollment-tokens/tdef/revoke')).toHaveLength(1));
    // Only the default token: the tenant's other tokens are never touched; nothing left to invalidate.
    expect(mock.to('POST', '/api/enrollment-tokens/t1/revoke')).toHaveLength(0);
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Invalidar todos os comandos já gerados' })).not.toBeInTheDocument(),
    );
  });

  it('a refused link never leaves extra default tokens: the retry reuses the one just created', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes([
        ['GET', '/api/enrollment-tokens', () => json(200, { items: [token] })],
        ['POST', '/api/enrollment-tokens', () => json(201, { ...defaultToken, token: 'oet_never_shown' })],
        [
          'POST',
          '/api/install-links',
          sequence(
            () => apiError(429, 'rate_limited'),
            () => json(201, { ...created, name: 'Comando Linux' }),
          ),
        ],
      ]),
    );
    renderApp('/install');
    const card = await screen.findByRole('region', { name: 'Instalar o agente no Linux' });
    const obtain = within(card).getByRole('button', { name: 'Obter o comando de instalação' });
    await waitFor(() => expect(obtain).toBeEnabled());
    const listsBefore = mock.to('GET', '/api/enrollment-tokens').length;
    await user.click(obtain);
    await within(card).findByRole('alert');
    // The token list reloads after the failure (the token exists even though the link failed).
    await waitFor(() => expect(mock.to('GET', '/api/enrollment-tokens').length).toBeGreaterThan(listsBefore));
    await user.click(within(card).getByRole('button', { name: 'Obter o comando de instalação' }));
    await within(card).findByRole('region', { name: 'Comando de instalação “Comando Linux”' });
    expect(mock.to('POST', '/api/enrollment-tokens')).toHaveLength(1);
    const links = mock.to('POST', '/api/install-links').map((c) => (c.body as { enrollment_token_id: string }).enrollment_token_id);
    expect(links).toEqual(['tdef', 'tdef']);
  });

  it('reuses the default token on the next click and offers the msiexec line for Windows', async () => {
    const user = userEvent.setup();
    const windowsCreated = {
      ...created,
      name: 'Comando Windows',
      windows: { msiexec: 'msiexec /i openedr.msi OPENEDR_TOKEN=x /qn', powershell: 'ps', msi: '/msi', msi_available: true },
    };
    const mock = installFetch(
      routes([
        ['GET', '/api/enrollment-tokens', () => json(200, { items: [token, defaultToken] })],
        [
          'GET',
          '/api/install/status',
          () =>
            json(200, {
              ...ready,
              windows: {
                target: 'windows-x86_64',
                site_ready: true,
                release: null,
                selection_notes: [],
                install_provision_key: { configured: true, current: { role: 'current', key_id: 'k1', public_key_hex: '4b'.repeat(32) }, reserve: [], ci_value: '', problems: [] },
                ready: true,
                gaps: [],
              },
            }),
        ],
        ['POST', '/api/install-links', () => json(201, windowsCreated)],
      ]),
    );
    renderApp('/install');
    await user.click(await screen.findByRole('radio', { name: 'Windows' }));
    const card = await screen.findByRole('region', { name: 'Instalar o agente no Windows' });
    const obtain = within(card).getByRole('button', { name: 'Obter o comando de instalação' });
    await waitFor(() => expect(obtain).toBeEnabled());
    await user.click(obtain);
    expect(await within(card).findByRole('region', { name: /Instalação Windows/ })).toHaveTextContent(/Exibido uma única vez/);
    expect(within(card).getByText(/para até 10 instalações\./)).toBeInTheDocument(); // the footer reads the link it got
    expect(mock.to('POST', '/api/enrollment-tokens')).toHaveLength(0);
    expect((mock.to('POST', '/api/install-links')[0].body as { enrollment_token_id: string }).enrollment_token_id).toBe('tdef');
  });

  it('stays disabled while the installer has blocking gaps', async () => {
    installFetch(routes([['GET', '/api/install/status', () => json(200, { ...ready, ready: false })]]));
    renderApp('/install');
    const card = await screen.findByRole('region', { name: 'Instalar o agente no Linux' });
    expect(await within(card).findByText(/Resolva as pendências bloqueantes/)).toBeInTheDocument();
    expect(within(card).getByRole('button', { name: 'Obter o comando de instalação' })).toBeDisabled();
  });
});

describe('Versões do agente: retenção e avisos da importação', () => {
  const withdrawn = (id: string, version: string, hosts: number): AgentRelease => ({
    ...release,
    id,
    version,
    source: 'github',
    withdrawn_at: '2026-11-19T10:00:00Z',
    active: false,
    selected: false,
    rings: [],
    installed: { hosts, of: 12, reporting: 11, last_reported_at: '2026-10-22T11:30:00Z' },
  });

  it('folds the withdrawn versions no host runs, keeps the ones that still have hosts, and says why', async () => {
    const user = userEvent.setup();
    installFetch(
      routes([
        ['GET', '/api/agent-releases', () => json(200, { items: [release, withdrawn('r8', '3.0.5', 0), withdrawn('r9', '3.0.4', 2)], keep: 5 })],
      ]),
    );
    renderApp('/install');
    const table = await screen.findByRole('table', { name: 'Versões do agente' });
    expect(within(table).getByText('3.1.0')).toBeInTheDocument();
    expect(within(table).getByText('3.0.4')).toBeInTheDocument(); // withdrawn, but 2 hosts still report it
    expect(within(table).queryByText('3.0.5')).not.toBeInTheDocument();
    expect(screen.getByText(/guarda as 5 versões mais recentes de cada arquitetura, canal e origem/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Mostrar 1 versão retirada sem hosts' }));
    expect(within(table).getByText('3.0.5')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Ocultar as versões retiradas' })).toHaveAttribute('aria-expanded', 'true');
  });

  it('tells a refusal from a release waiting for the signed timestamp, and counts the old ones outside the window', async () => {
    const status = {
      ...syncStatus,
      counts: { imported: 0, skipped: 6, rejected: 1, failed: 1, pruned: 0, outside_window: 4 },
      rejections: [
        {
          release: 'https://dl.example/v1/r/v3.2.0-dev.400/release.json',
          asset: 'release.json',
          reason: "release.json is not in the index's signed timestamp.json (yet)",
          kind: 'failed' as const,
        },
        {
          release: 'https://dl.example/v1/r/v3.2.0-dev.396/release.json',
          asset: 'payload.tar.gz',
          reason: 'manifest.sig does not verify',
          kind: 'rejected' as const,
          known: 'since 2026-11-19T10:00:00Z',
        },
      ],
    };
    installFetch(routes([['GET', '/api/agent-releases/sync', () => json(200, status)]], true));
    renderApp('/install');
    const list = await screen.findByRole('list', { name: 'Versões recusadas ou com falha' });
    const [waiting, refused] = within(list).getAllByRole('listitem');
    expect(within(waiting).getByText('Aguardando assinatura')).toBeInTheDocument();
    expect(within(refused).getByText('Recusada')).toBeInTheDocument();
    expect(refused).toHaveTextContent('já recusada antes, com as regras desta versão da plataforma');
    expect(screen.getByText(/4 versões antigas do índice estão fora da janela assinada/)).toBeInTheDocument();
  });
});
