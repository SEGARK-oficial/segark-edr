import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { AgentCatalog, PlatformKeys } from '../../api/updates';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sequence, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

/** The value of a KeyValue row (`<dt>label</dt><dd>value</dd>`) inside `scope`. */
function kvValue(scope: HTMLElement, labelText: string): string | null | undefined {
  return within(scope).getByText(labelText, { selector: 'dt' }).parentElement?.querySelector('dd')?.textContent;
}

const FP = 'ab12'.repeat(16);

function keysFixture(overrides: Partial<PlatformKeys> = {}): PlatformKeys {
  const key = (purpose: 'action' | 'policy' | 'update', role: 'current' | 'reserve', n: number) => ({
    purpose,
    purpose_text: `${purpose} text`,
    role,
    key_id: `${purpose}-20261022-0000000${n}`,
    public_key_hex: 'c'.repeat(64),
    fingerprint: n === 1 && purpose === 'update' ? FP : `${n}`.repeat(64),
    created_at: '2026-10-22',
    location: role === 'current' ? `deploy/.env (OPENEDR_SIGNER_${purpose.toUpperCase()}_KEY)` : 'seed offline',
  });
  return {
    source: 'signer-keys.json',
    exported_at: '2026-10-22T00:00:00Z',
    keys: [key('action', 'current', 1), key('action', 'reserve', 2), key('update', 'current', 1), key('update', 'reserve', 2)],
    problems: [],
    key_set: 'k'.repeat(64),
    backup_confirmed: false,
    acknowledgement: null,
    last_acknowledgement: null,
    ...overrides,
  };
}

const catalog = (status: string, extra: Partial<AgentCatalog> = {}): AgentCatalog => ({
  id: `c-${status}`,
  status,
  sha256: 'd'.repeat(64),
  iat: 1792627200,
  exp: 1793232000,
  kid: 'update-20261022-00000001',
  error: null,
  created_at: '2026-10-22T00:00:00Z',
  signed_at: status === 'signed' ? '2026-10-22T00:00:01Z' : null,
  packages: [
    { name: 'agent', kind: 'agent_payload', version: '3.2.0', arch: 'x86_64', path: 'a.tar.gz', sha256: 'a'.repeat(64), size: 10 },
    { name: 'av-content-signatures', kind: 'av_content', version: '2026.10.22.42', sequence: 42, path: 'b.savc', sha256: 'b'.repeat(64), size: 5 },
  ],
  ...extra,
});

function platformRoutes(keys: Route[2]): Route[] {
  return [
    ...sessionRoutes('admin', { is_platform_admin: true }),
    ['GET', '/api/tenants', () => json(200, { items: [] })],
    ['GET', '/api/updates/packages', () => json(200, { items: [] })],
    ['GET', '/api/updates/catalog', () => json(200, { catalog: null })],
    [
      'GET',
      '/api/updates/agent-catalogs',
      () =>
        json(200, {
          items: [
            { arch: 'x86_64', catalog: catalog('signed') },
            { arch: 'aarch64', catalog: catalog('failed', { error: 'the updater refuses the catalog: x', packages: [] }) },
          ],
        }),
    ],
    [
      'GET',
      '/api/updates/content-packs',
      () =>
        json(200, {
          items: [
            {
              id: 'p1',
              channel: 'signatures',
              sequence: 42,
              version: '2026.10.22.42',
              min_engine: 3,
              sha256: 'b'.repeat(64),
              size: 5,
              release_version: '3.2.0',
              source: 'github',
              source_ref: 'org/repo@v3.2.0',
              imported_at: '2026-10-22T00:00:00Z',
              withdrawn_at: null,
              offered: true,
            },
          ],
        }),
    ],
    ['GET', '/api/platform/keys', keys],
  ];
}

describe('Plataforma: atualização automática e chaves', () => {
  it('shows each architecture catalog, its signature status and the content packs', async () => {
    installFetch(platformRoutes(() => json(200, keysFixture({ backup_confirmed: true }))));
    renderApp('/platform');
    const table = await screen.findByRole('table', { name: 'Catálogos de atualização por arquitetura' });
    const rows = within(table).getAllByRole('row');
    expect(within(rows[1]).getByText('x86_64')).toBeInTheDocument();
    expect(within(rows[1]).getByText('Assinado')).toBeInTheDocument();
    expect(within(rows[1]).getByText('av-content-signatures')).toBeInTheDocument();
    expect(within(rows[1]).getByText(/sequência 42/)).toBeInTheDocument();
    expect(within(rows[2]).getByText('Recusado pelo assinador')).toBeInTheDocument();
    expect(within(rows[2]).getByText(/refuses the catalog/)).toBeInTheDocument();
    await userEvent.setup().click(await screen.findByText('Pacotes de conteúdo importados'));
    const packs = await screen.findByRole('table', { name: 'Pacotes de conteúdo AV' });
    expect(within(packs).getByText('No catálogo')).toBeInTheDocument();
    expect(within(packs).getByText('signatures')).toBeInTheDocument();
  });

  it('withdraws a content pack only after the in-page confirmation', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...platformRoutes(() => json(200, keysFixture({ backup_confirmed: true }))),
      ['POST', '/api/updates/content-packs/p1/withdraw', () => json(200, { id: 'p1', withdrawn_at: '2026-10-23T00:00:00Z', offered: false })],
    ]);
    renderApp('/platform');
    await userEvent.setup().click(await screen.findByText('Pacotes de conteúdo importados'));
    const packs = await screen.findByRole('table', { name: 'Pacotes de conteúdo AV' });
    await user.click(within(packs).getByRole('button', { name: 'Retirar' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveTextContent('Retirar o conteúdo signatures sequência 42?');
    expect(dialog).toHaveTextContent(/passam a oferecer o anterior do canal/);
    expect(dialog).toHaveTextContent(/o agente nunca instala uma sequência menor/);
    await user.click(within(dialog).getByRole('button', { name: 'Voltar' }));
    expect(mock.to('POST', '/api/updates/content-packs/p1/withdraw')).toHaveLength(0);
    await user.click(within(packs).getByRole('button', { name: 'Retirar' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Retirar pacote' }));
    expect(await screen.findByText('Conteúdo signatures 42 retirado.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/updates/content-packs/p1/withdraw')).toHaveLength(1);
    await vi.waitFor(() => expect(mock.to('GET', '/api/updates/content-packs').length).toBeGreaterThanOrEqual(2));
  });

  it('lists the public keys and records the offline backup only when both statements are confirmed', async () => {
    const user = userEvent.setup();
    const confirmed = keysFixture({
      backup_confirmed: true,
      acknowledgement: { acknowledged_at: '2026-10-22T10:00:00Z', acknowledged_by: 'root', key_set: 'k'.repeat(64) },
    });
    const mock = installFetch([
      ...platformRoutes(sequence(() => json(200, keysFixture()))),
      ['POST', '/api/platform/keys/backup-ack', () => json(201, confirmed)],
    ]);
    // the link of earlier versions (Portuguese path and hash) still opens the keys
    renderApp('/plataforma#chaves');
    const banner = await screen.findByRole('alert', { name: 'Backup das chaves da plataforma pendente' });
    expect(banner).toHaveTextContent(/Guarde offline as chaves da plataforma/);
    const keys = screen.getByRole('table', { name: /Chaves de assinatura da plataforma/ });
    expect(within(keys).getByText('ab12 ab12 ab12 ab12 ab12 ab12 ab12 ab12…')).toHaveAttribute('title', FP);
    expect(within(keys).getAllByText('Catálogo de atualização')).toHaveLength(2);
    expect(within(keys).getAllByText('Em uso')).toHaveLength(2);
    expect(within(keys).getByText(/OPENEDR_SIGNER_UPDATE_KEY/)).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/PRIVATE KEY/);
    const confirm = within(banner).getByRole('button', { name: 'Confirmar backup offline' });
    expect(confirm).toBeDisabled();
    await user.click(within(banner).getByRole('checkbox', { name: /deploy\/.env/ }));
    expect(confirm).toBeDisabled();
    await user.click(within(banner).getByRole('checkbox', { name: /recuperação de desastre/ }));
    await user.click(confirm);
    expect(await screen.findByText(/Backup das chaves confirmado/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/platform/keys/backup-ack')[0].body).toEqual({ env_offline: true, dr_backup: true });
    await vi.waitFor(() =>
      expect(screen.queryByRole('alert', { name: 'Backup das chaves da plataforma pendente' })).not.toBeInTheDocument(),
    );
    expect(screen.getByText('Backup confirmado')).toBeInTheDocument();
  });

  it('reminds platform administrators on other pages until the backup is confirmed', async () => {
    installFetch([
      ...sessionRoutes('admin', { is_platform_admin: true }),
      ['GET', '/api/platform/keys', () => json(200, keysFixture())],
      ['GET', '/api/devices', () => json(200, { items: [], total: 0 })],
      ['GET', '/api/devices/facets', () => json(200, { total: 0, facets: {} })],
    ]);
    renderApp('/devices');
    const notice = await screen.findByText(/ainda não têm backup offline confirmado/);
    expect(within(notice).getByRole('link')).toHaveAttribute('href', '/platform?section=keys');
  });

  it('never asks a tenant administrator about the platform keys', async () => {
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/devices', () => json(200, { items: [], total: 0 })],
      ['GET', '/api/devices/facets', () => json(200, { total: 0, facets: {} })],
    ]);
    renderApp('/devices');
    // The empty list's text changed with the next-step empty state (no filters: nothing enrolled yet).
    await screen.findByText('Nenhum dispositivo registrado ainda');
    expect(mock.to('GET', '/api/platform/keys')).toHaveLength(0);
  });
});

describe('Dispositivos: atualização', () => {
  const outdated = {
    state: 'outdated',
    installed_version: '3.1.0',
    target_version: '3.2.0',
    pending_version: '3.2.0',
    last_result: 'failed:promote_downgrade',
  };

  it('flags outdated devices in the list and filters by update state', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      [
        'GET',
        '/api/devices',
        () =>
          json(200, {
            items: [
              deviceFixture({ update: outdated } as object),
              deviceFixture({ id: 'd2', hostname: 'db-01', update: { ...outdated, state: 'current', installed_version: '3.2.0' } } as object),
              deviceFixture({ id: 'd3', hostname: 'db-02', update: { ...outdated, state: 'ahead', installed_version: '3.3.0' } } as object),
            ],
            total: 3,
          }),
      ],
      [
        'GET',
        '/api/devices/facets',
        () =>
          json(200, {
            total: 2,
            facets: {
              update: [
                { value: 'outdated', count: 1 },
                { value: 'current', count: 1 },
                { value: 'unknown', count: 0 },
              ],
            },
          }),
      ],
    ]);
    renderApp('/devices');
    const table = await screen.findByRole('table', { name: 'Lista de dispositivos' });
    const badge = within(table).getByText('desatualizado');
    expect(badge).toHaveAttribute('title', 'Instalada 3.1.0; selecionada 3.2.0');
    expect(within(table).getAllByText('desatualizado')).toHaveLength(1);
    expect(within(table).getByText('à frente')).toHaveAttribute('title', 'Instalada 3.3.0; selecionada 3.2.0');
    const panel = screen.getByRole('complementary', { name: 'Filtros de dispositivos' });
    await user.click(await within(panel).findByRole('checkbox', { name: 'Desatualizado' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/devices').at(-1)!.query.get('update')).toBe('outdated'));
    expect(mock.to('GET', '/api/devices/facets').at(-1)!.query.get('update')).toBe('outdated');
    expect(screen.getByText('Atualização: Desatualizado')).toBeInTheDocument();
  });

  it('shows the update card on the device page', async () => {
    const device = deviceFixture({
      update: {
        ...outdated,
        content_sequence: 42,
        content: { hashes: 7, signatures: 42 },
        last_check_at: '2026-10-26T16:00:00Z',
        last_error: 'network',
        last_error_at: '2026-10-26T08:00:00Z',
        reported_at: '2026-10-26T16:00:05Z',
      },
    } as object);
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', `/api/devices/${device.id}`, () => json(200, device)],
    ]);
    renderApp(`/devices/${device.id}?tab=diagnostics`);
    const card = await screen.findByRole('region', { name: 'Atualização' });
    expect(within(card).getByText('Desatualizado')).toBeInTheDocument();
    expect(within(card).getByText('3.1.0')).toBeInTheDocument();
    expect(within(card).getAllByText('3.2.0')).toHaveLength(2); // selected and pending
    expect(within(card).getByText('signatures 42 · hashes 7')).toBeInTheDocument();
    expect(within(card).getByText(/falhou: versão menor que a instalada/)).toBeInTheDocument();
    expect(within(card).getByText(/rede: nenhum caminho até a plataforma/)).toBeInTheDocument();
  });

  it('says which behavior-rules pack the ring offers and why a newer one is held back', async () => {
    const rules = (behavior_rules: object) => deviceFixture({ update: { ...outdated, reported_at: '2026-10-26T16:00:05Z', behavior_rules } } as object);
    const cases: [object, string][] = [
      [
        { ring: 'broad', abi: 2, offered: { sequence: 102, min_engine: 2 }, held: null },
        'sequência 102 · escala 2',
      ],
      [
        { ring: 'broad', abi: 1, offered: { sequence: 101, min_engine: 1 }, held: { sequence: 102, min_engine: 2, reason: 'agent' } },
        'sequência 101 · a 102 pede escala 2 e este agente anuncia 1',
      ],
      [
        { ring: 'broad', abi: 2, offered: null, held: { sequence: 102, min_engine: 2, reason: 'ring' } },
        'nada ofertado (fica no pacote que tem) · a 102 pede escala 2 e outro agente do anel anuncia menos',
      ],
    ];
    for (const [delivery, text] of cases) {
      const device = rules(delivery);
      installFetch([...sessionRoutes('viewer'), ['GET', `/api/devices/${device.id}`, () => json(200, device)]]);
      const { unmount } = renderApp(`/devices/${device.id}?tab=diagnostics`);
      const card = await screen.findByRole('region', { name: 'Atualização' });
      expect(within(card).getByText('Regras comportamentais (canal)')).toBeInTheDocument();
      expect(within(card).getByText(text)).toBeInTheDocument();
      unmount();
    }
    // sem pacote do canal (ou Windows): a linha não aparece
    const device = deviceFixture({ update: { ...outdated, reported_at: '2026-10-26T16:00:05Z' } } as object);
    installFetch([...sessionRoutes('viewer'), ['GET', `/api/devices/${device.id}`, () => json(200, device)]]);
    renderApp(`/devices/${device.id}?tab=diagnostics`);
    const card = await screen.findByRole('region', { name: 'Atualização' });
    expect(within(card).queryByText('Regras comportamentais (canal)')).not.toBeInTheDocument();
  });

  it('explains a host ahead of the selection', async () => {
    const device = deviceFixture({
      update: { ...outdated, state: 'ahead', installed_version: '3.3.0', pending_version: null, last_result: 'no_change', reported_at: '2026-10-26T16:00:05Z' },
    } as object);
    installFetch([...sessionRoutes('viewer'), ['GET', `/api/devices/${device.id}`, () => json(200, device)]]);
    renderApp(`/devices/${device.id}?tab=diagnostics`);
    const card = await screen.findByRole('region', { name: 'Atualização' });
    expect(within(card).getByText('À frente da selecionada')).toBeInTheDocument();
    expect(card).toHaveTextContent(/só instala uma versão menor com a autorização de downgrade/);
  });

  it('says when an older agent never reported its update state', async () => {
    const device = deviceFixture({
      update: { state: 'unknown', installed_version: null, target_version: '3.2.0', pending_version: null, last_result: null, reported_at: null },
    } as object);
    installFetch([...sessionRoutes('viewer'), ['GET', `/api/devices/${device.id}`, () => json(200, device)]]);
    renderApp(`/devices/${device.id}?tab=diagnostics`);
    const card = await screen.findByRole('region', { name: 'Atualização' });
    expect(within(card).getByText('O agente ainda não informou o estado da atualização.')).toBeInTheDocument();
    expect(within(card).queryByText('Mais detalhes da atualização')).not.toBeInTheDocument();
    expect(within(card).getByText('Desconhecido')).toBeInTheDocument();
    expect(within(card).queryByRole('button', { name: 'Atualizar agora' })).toBeNull(); // viewer
  });

  it('"Atualizar agora" from the update card (responder) sends CORE/UpdateNow with a routine reason and the comment', async () => {
    const user = userEvent.setup();
    const device = deviceFixture({ update: { ...outdated, reported_at: '2026-10-26T16:00:05Z' } } as object);
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', `/api/devices/${device.id}`, () => json(200, device)],
      ['POST', `/api/devices/${device.id}/actions`, () => json(201, { id: 'a1', state: 'queued' })],
    ]);
    renderApp(`/devices/${device.id}?tab=diagnostics`);
    const card = await screen.findByRole('region', { name: 'Atualização' });
    await user.click(within(card).getByRole('button', { name: 'Atualizar agora' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveTextContent(/Pedidos repetidos em menos de 5 minutos são agrupados/);
    // Routine action: no mandatory reason, an optional comment (lib/actionReason.ts).
    expect(within(dialog).queryByLabelText(/Motivo/)).toBeNull();
    await user.type(within(dialog).getByLabelText(/Comentário \(opcional/), 'conteúdo atrasado');
    await user.click(within(dialog).getByRole('button', { name: 'Atualizar agora' }));
    expect(await screen.findByText(/Atualização pedida ao agente/)).toBeInTheDocument();
    expect(mock.to('POST', `/api/devices/${device.id}/actions`)[0].body).toEqual({
      app_id: 'CORE',
      kind: 'UpdateNow',
      payload: {},
      reason: 'Atualização do agente sob demanda (rotina, pelo console). Comentário: conteúdo atrasado',
    });
  });

  it('"Atualizar agora" in bulk from the device list', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      [
        'GET',
        '/api/devices',
        () => json(200, { items: [deviceFixture(), deviceFixture({ id: 'd2', hostname: 'db-01' })], total: 2 }),
      ],
      ['GET', '/api/devices/facets', () => json(200, { total: 2, facets: {} })],
      ['POST', '/api/devices/bulk-actions', () => json(201, { created: [{ id: 'x1' }, { id: 'x2' }], skipped: [] })],
    ]);
    renderApp('/devices');
    await screen.findByRole('link', { name: 'db-01' });
    await user.click(screen.getByRole('checkbox', { name: 'Selecionar todos desta página' }));
    const bar = screen.getByRole('region', { name: 'Ações em lote' });
    await user.click(within(bar).getByRole('button', { name: 'Atualizar agora' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveTextContent('Atualizar agora 2 dispositivos?');
    // Confirm only: the comment is optional and empty here.
    await user.click(within(dialog).getByRole('button', { name: 'Atualizar agora' }));
    expect(await screen.findByText(/Atualização enviada a 2 dispositivos\./)).toBeInTheDocument();
    expect(mock.to('POST', '/api/devices/bulk-actions')[0].body).toEqual({
      device_ids: ['d1', 'd2'],
      app_id: 'CORE',
      kind: 'UpdateNow',
      payload: {},
      reason: 'Atualização do agente sob demanda (rotina, pelo console)',
    });
  });

  it('"nunca verificou" in red in the list and on the card (the F12 field defect)', async () => {
    const never = {
      state: 'outdated',
      installed_version: '3.2.0',
      target_version: '3.2.0',
      pending_version: null,
      last_result: null,
      last_check_at: null,
      reported_at: '2026-10-26T16:00:05Z',
      health: { state: 'bad', codes: ['update_never_checked'] },
    };
    const device = deviceFixture({ update: never } as object);
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/devices', () => json(200, { items: [device], total: 1 })],
      ['GET', '/api/devices/facets', () => json(200, { total: 1, facets: {} })],
      ['GET', `/api/devices/${device.id}`, () => json(200, device)],
    ]);
    renderApp('/devices');
    const table = await screen.findByRole('table', { name: 'Lista de dispositivos' });
    expect(within(table).getByText('nunca verificou')).toHaveClass('badge-danger');
    expect(within(table).queryByText('desatualizado')).toBeNull();
    await userEvent.setup().click(within(table).getByRole('link', { name: device.hostname }));
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Abrir diagnóstico' }));
    const card = await screen.findByRole('region', { name: 'Atualização' });
    expect(within(card).getByText('Nunca verificou')).toBeInTheDocument();
    expect(card).toHaveTextContent(/Nunca verificou atualizações \(mais de 2 h depois do registro\)/);
    expect(within(card).getAllByText('nunca verificou')[0]).toHaveClass('text-danger'); // "Última verificação"
  });

  it('update health from an Onda 4 agent: failures, catalog reads, installs and the product schedule', async () => {
    const device = deviceFixture({
      update: {
        ...outdated,
        state: 'outdated',
        last_check_at: '2026-10-26T16:00:00Z',
        reported_at: '2026-10-26T16:00:05Z',
        last_success_at: '2026-10-26T10:00:00Z',
        fail_streak: 5,
        install_fail_streak: 1,
        product_mode: 'scheduled',
        health: { state: 'bad', codes: ['update_failing'] },
      },
    } as object);
    installFetch([...sessionRoutes('viewer'), ['GET', `/api/devices/${device.id}`, () => json(200, device)]]);
    renderApp(`/devices/${device.id}?tab=diagnostics`);
    const card = await screen.findByRole('region', { name: 'Atualização' });
    expect(card).toHaveTextContent(/4 ou mais verificações de atualização seguidas com falha/);
    expect(card).toHaveTextContent(/O host não está recebendo atualizações/);
    expect(within(card).getByText('5')).toHaveClass('text-danger');
    expect(within(card).getByText('1')).not.toHaveClass('text-danger');
    expect(within(card).getByText('Agendada pela política')).toBeInTheDocument();
    expect(within(card).getByText('Última leitura do catálogo')).toBeInTheDocument();
    expect(within(card).queryByText('Produto adiado', { selector: 'dt' })).not.toBeInTheDocument();
    expect(within(card).queryByText('Atualizar agora', { selector: 'dt' })).not.toBeInTheDocument();
  });

  it.each([
    ['pending', null, 'pendente', null],
    ['done', null, 'concluído', null],
    ['coalesced', null, 'concluído (junto com a verificação recente)', null],
    ['pending', 'window', 'adiado (janela)', 'janela local do host (updater.json)'],
    ['paused', 'paused', 'pausado pela política', 'pausado pela política'],
    ['expired', 'scheduled', 'expirado', 'fora da agenda da política'],
  ])('"Atualizar agora" %s with product deferred %s', async (updateNow, deferred, nowText, deferredText) => {
    const device = deviceFixture({
      update: {
        ...outdated,
        state: 'current',
        last_check_at: '2026-10-26T16:00:00Z',
        reported_at: '2026-10-26T16:00:05Z',
        product_mode: 'auto',
        product_deferred: deferred,
        update_now: updateNow,
        health: { state: 'ok', codes: ['update_ok'] },
      },
    } as object);
    installFetch([...sessionRoutes('viewer'), ['GET', `/api/devices/${device.id}`, () => json(200, device)]]);
    renderApp(`/devices/${device.id}?tab=diagnostics`);
    const card = await screen.findByRole('region', { name: 'Atualização' });
    expect(kvValue(card, 'Atualizar agora')).toBe(nowText);
    const line = within(card).getByText('Atualizar agora').parentElement?.querySelector('dd > span');
    if (updateNow === 'expired') expect(line).toHaveClass('text-danger');
    else expect(line).not.toHaveClass('text-danger');
    if (deferredText) expect(kvValue(card, 'Produto adiado')).toBe(deferredText);
    else expect(within(card).queryByText('Produto adiado', { selector: 'dt' })).not.toBeInTheDocument();
  });
});

describe('Anéis de atualização (contrato §16)', () => {
  const ringsFixture = {
    default: 'broad',
    max_downgrade_hours: 72,
    groups: [],
    items: [
      {
        name: 'canary',
        position: 0,
        is_default: false,
        soak_hours: 24,
        min_healthy_pct: 95,
        auto_progress: false,
        description: null,
        devices: 1,
        arches: [
          {
            arch: 'x86_64',
            release: { id: 'r2', version: '4.1.0', channel: 'stable' },
            since: '2026-10-24T00:00:00Z',
            pinned: false,
            downgrade_until: null,
            gate: null,
            notes: [],
          },
        ],
      },
      {
        name: 'broad',
        position: 1,
        is_default: true,
        soak_hours: 24,
        min_healthy_pct: 95,
        auto_progress: false,
        description: null,
        devices: 3,
        arches: [
          {
            arch: 'x86_64',
            release: { id: 'r1', version: '4.0.0', channel: 'stable' },
            since: '2026-10-20T00:00:00Z',
            pinned: false,
            downgrade_until: null,
            gate: {
              source: 'canary',
              candidate: { id: 'r2', version: '4.1.0' },
              soak_hours: 24,
              elapsed_hours: 30,
              hosts: 2,
              healthy: 1,
              healthy_pct: 50,
              required_pct: 95,
              rolled_back: 1,
              auto: false,
              passed: false,
              blockers: ['unhealthy', 'rolled_back'],
            },
            notes: ['gate_blocked'],
          },
        ],
      },
    ],
  };

  it('shows each ring, its release and why the next release is held; forcing is explicit', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...platformRoutes(() => json(200, keysFixture({ backup_confirmed: true }))),
      ['GET', '/api/updates/rings', () => json(200, ringsFixture)],
      ['GET', '/api/agent-releases', () => json(200, { items: [] })],
      ['POST', '/api/updates/rings/broad/x86_64/promote', () => json(200, ringsFixture)],
    ]);
    renderApp('/platform?section=versions');
    const broad = await screen.findByRole('region', { name: 'Anel broad' });
    expect(within(broad).getByText('Padrão')).toBeInTheDocument();
    expect(broad).toHaveTextContent(/1\/2 hosts saudáveis \(50 %, exige 95 %\)/);
    expect(broad).toHaveTextContent(/saúde abaixo do mínimo, instalação revertida no anel anterior/);
    await user.click(within(broad).getByRole('button', { name: 'Forçar promoção' }));
    const dialog = screen.getByRole('dialog');
    expect(dialog).toHaveTextContent(/fica na auditoria/);
    // audit M1: forcing asks for a reason and a fresh MFA code
    expect(within(dialog).getByRole('button', { name: 'Forçar' })).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox', { name: /Motivo/ }), 'canary hosts are fine');
    await user.type(within(dialog).getByLabelText(/Código do autenticador/), '123456');
    await user.click(within(dialog).getByRole('button', { name: 'Forçar' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/updates/rings/broad/x86_64/promote')).toHaveLength(1));
    expect(mock.to('POST', '/api/updates/rings/broad/x86_64/promote')[0].body).toEqual({
      force: true,
      reason: 'canary hosts are fine',
      mfa_code: '123456',
    });
  });

  it('a pending downgrade waits for another administrator, who approves it with a fresh code', async () => {
    const user = userEvent.setup();
    const pending = structuredClone(ringsFixture);
    Object.assign(pending.items[1].arches[0], {
      pinned: true,
      gate: null,
      notes: [],
      downgrade_request: {
        hours: 12,
        reason: 'rollback of 4.1.0',
        requested_by: 'u1',
        requested_at: '2026-10-24T00:00:00Z',
        expires_at: '2026-10-25T00:00:00Z',
        approved_by: null,
      },
    });
    const mock = installFetch([
      ...platformRoutes(() => json(200, keysFixture({ backup_confirmed: true }))),
      ['GET', '/api/updates/rings', () => json(200, pending)],
      ['GET', '/api/agent-releases', () => json(200, { items: [] })],
      ['POST', '/api/updates/rings/broad/x86_64/downgrade/approve', () => json(200, ringsFixture)],
    ]);
    renderApp('/platform?section=versions');
    const broad = await screen.findByRole('region', { name: 'Anel broad' });
    expect(broad).toHaveTextContent(/downgrade de 12 h aguardando a aprovação de outro administrador \(rollback of 4.1.0\)/);
    expect(within(broad).getByRole('button', { name: 'Recusar downgrade' })).toBeInTheDocument();
    await user.click(within(broad).getByRole('button', { name: 'Aprovar downgrade' }));
    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByLabelText(/Código do autenticador/), '654321');
    await user.click(within(dialog).getByRole('button', { name: 'Aprovar' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/updates/rings/broad/x86_64/downgrade/approve')).toHaveLength(1));
    expect(mock.to('POST', '/api/updates/rings/broad/x86_64/downgrade/approve')[0].body).toEqual({ mfa_code: '654321' });
  });

  it('shows the device ring and where it comes from', async () => {
    const device = deviceFixture({
      update: {
        state: 'current',
        installed_version: '4.0.0',
        target_version: '4.0.0',
        pending_version: null,
        last_result: 'no_change',
        reported_at: '2026-10-26T16:00:05Z',
        ring: 'broad',
        ring_source: 'group',
        reported_ring: 'canary',
      },
    } as object);
    installFetch([...sessionRoutes('viewer'), ['GET', `/api/devices/${device.id}`, () => json(200, device)]]);
    renderApp(`/devices/${device.id}?tab=diagnostics`);
    const card = await screen.findByRole('region', { name: 'Atualização' });
    expect(kvValue(card, 'Anel de atualização')).toMatch(/^broad \(do grupo\) · o agente ainda lê o catálogo de canary/);
  });

  it('an agent before the rings, assigned to one, follows the default catalog (audit M3)', async () => {
    const device = deviceFixture({
      update: {
        state: 'current',
        installed_version: '4.0.0',
        target_version: '4.1.0',
        pending_version: null,
        last_result: 'no_change',
        reported_at: '2026-10-26T16:00:05Z',
        ring: 'canary',
        ring_source: 'device',
        reported_ring: null,
        effective_ring: 'broad',
      },
    } as object);
    installFetch([...sessionRoutes('viewer'), ['GET', `/api/devices/${device.id}`, () => json(200, device)]]);
    renderApp(`/devices/${device.id}?tab=diagnostics`);
    const card = await screen.findByRole('region', { name: 'Atualização' });
    expect(kvValue(card, 'Anel de atualização')).toMatch(/segue o catálogo padrão \(broad\)/);
    expect(within(card).queryByRole('button', { name: 'mudar anel' })).not.toBeInTheDocument(); // viewer
  });
});
