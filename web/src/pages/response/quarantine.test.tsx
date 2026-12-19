import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { FleetQuarantineItem } from '../../api/liveResponse';
import { alertFixture, deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const SHA = '658b8ac7ba4a0deb048eedc0c94830689862279970e97e9cc364e48218ef55c2';

function item(over: Partial<FleetQuarantineItem> = {}): FleetQuarantineItem {
  return {
    device_id: 'd1',
    hostname: 'web-01',
    quarantine_id: 'oa-1-2-3-4-5',
    state: 'in_vault',
    state_at: null,
    restored_by: '',
    threat_name: 'PHP.Webshell',
    threat_type: 'webshell',
    path: '/var/www/html/shell.php',
    sha256: SHA,
    trigger: 'on_access',
    quarantined_at: '2026-11-25T10:00:00Z',
    event_id: 'ev-9',
    alert_id: 'a9',
    pending_action: null,
    ...over,
  };
}

const fleet = (items: FleetQuarantineItem[]) =>
  json(200, {
    items,
    total: items.length,
    counts: { in_vault: 1, restored: 1, deleted: 0 },
    window_days: 90,
    truncated: false,
  });

const created = (kind: string, appId = 'AV') => ({
  id: 'act-1',
  device_id: 'd1',
  app_id: appId,
  kind,
  state: appId === 'AV' ? 'requested' : 'queued',
  payload: {},
  reason: 'x',
  created_at: '2026-11-26T10:00:00Z',
});

describe('Quarentena (frota)', () => {
  it('lists the files with their state, device and detection; filters live in the URL', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/quarantine',
        () =>
          fleet([
            item(),
            item({
              quarantine_id: 'oa-back',
              state: 'restored',
              state_at: '2026-11-25T14:00:00Z',
              restored_by: 'rescan_content',
              alert_id: null,
            }),
          ]),
      ],
    ]);
    renderApp('/quarantine');
    const table = await screen.findByRole('table', { name: 'Arquivos em quarentena' });
    const rows = within(table).getAllByRole('row');
    expect(within(rows[1]).getByText('No cofre')).toBeInTheDocument();
    expect(within(rows[1]).getByRole('link', { name: 'PHP.Webshell' })).toHaveAttribute('href', '/alerts/a9');
    expect(within(rows[1]).getByRole('link', { name: 'web-01' })).toHaveAttribute('href', '/devices/d1');
    expect(within(rows[2]).getByText('Restaurado')).toBeInTheDocument();
    // an analyst reads, a responder acts
    expect(screen.queryByRole('button', { name: 'Restaurar' })).toBeNull();
    expect(mock.to('GET', '/api/quarantine')[0].query.get('days')).toBe('90');

    await user.click(screen.getByRole('radio', { name: /Restaurado/ }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/quarantine').at(-1)!.query.get('state')).toBe('restored'));
    const search = screen.getByRole('search', { name: 'Buscar na quarentena' });
    await user.type(within(search).getByLabelText('Buscar'), 'shell.php');
    await user.click(within(search).getByRole('button', { name: 'Buscar' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/quarantine').at(-1)!.query.get('q')).toBe('shell.php'));
  });

  it('a responder restores (second operator) and collects the sample with an explicit export', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/quarantine', () => fleet([item()])],
      [
        'POST',
        '/api/devices/d1/actions',
        (call) => {
          const body = call.body as { kind: string; app_id: string };
          return json(201, created(body.kind, body.app_id));
        },
      ],
    ]);
    renderApp('/quarantine');
    await screen.findByRole('table', { name: 'Arquivos em quarentena' });

    await user.click(screen.getByRole('button', { name: 'Coletar amostra' }));
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByText(/A amostra é o arquivo malicioso em si/)).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText(/Justificativa da exportação/), 'falso positivo? analisar');
    await user.click(within(dialog).getByRole('button', { name: 'Coletar amostra' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(1));
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'CORE',
      kind: 'UploadSafestoreFile',
      payload: { guid: 'oa-1-2-3-4-5', authorizeExport: true, justification: 'falso positivo? analisar' },
      reason: 'falso positivo? analisar',
    });
    expect(await screen.findByRole('link', { name: 'Acompanhar' })).toHaveAttribute('href', '/response/actions/act-1');
  });
});

describe('Quarentena: Restaurar e permitir', () => {
  const allowed = (over: Record<string, unknown> = {}) => ({
    id: 'h1',
    sha256: SHA,
    list: 'allow',
    score: 100,
    state: 'active',
    scope: 'group',
    scope_target: 'web',
    policy_allow: true,
    approval_required: false,
    devices_changed: 2,
    ...over,
  });

  it('allows the hash in a scope instead of queueing a restore, and the row then says so', async () => {
    const user = userEvent.setup();
    let after = false;
    const mock = installFetch([
      ...sessionRoutes('responder'),
      [
        'GET',
        '/api/quarantine',
        () =>
          fleet([
            item(
              after
                ? { allow: { id: 'h1', state: 'active', scope: 'group', scope_target: 'web', expires_at: null } }
                : { allow: null },
            ),
          ]),
      ],
      [
        'POST',
        '/api/devices/d1/quarantine/oa-1-2-3-4-5/allow',
        () => {
          after = true;
          return json(201, allowed());
        },
      ],
    ]);
    renderApp('/quarantine');
    await screen.findByRole('table', { name: 'Arquivos em quarentena' });
    await user.click(screen.getByRole('button', { name: 'Restaurar' }));
    const dialog = screen.getByRole('dialog');
    // Only restoring by default: the options and the effect appear with the checkbox.
    expect(within(dialog).queryByText(SHA)).toBeNull();
    expect(within(dialog).getByText(/volta para a quarentena no próximo acesso/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('checkbox', { name: 'Restaurar e permitir este arquivo' }));
    expect(within(dialog).getByText(SHA)).toBeInTheDocument();
    expect(within(dialog).getByText(/O arquivo volta e deixa de ser detectado neste dispositivo/)).toBeInTheDocument();
    expect(within(dialog).getByRole('option', { name: 'Só este dispositivo (web-01)' })).toBeInTheDocument();
    await user.selectOptions(within(dialog).getByLabelText('Onde vale'), 'group');
    expect(within(dialog).getByText(/deixa de ser detectado no grupo do dispositivo/)).toBeInTheDocument();
    await user.selectOptions(within(dialog).getByLabelText('Validade'), '30');
    await user.type(within(dialog).getByLabelText(/vira o comentário da permissão/), 'ferramenta interna, INC-42');
    const before = Date.now();
    await user.click(within(dialog).getByRole('button', { name: 'Restaurar e permitir' }));

    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/quarantine/oa-1-2-3-4-5/allow')).toHaveLength(1));
    const body = mock.to('POST', '/api/devices/d1/quarantine/oa-1-2-3-4-5/allow')[0].body as {
      scope: string;
      reason: string;
      expires_at: string;
    };
    expect(body.scope).toBe('group');
    expect(body.reason).toBe('ferramenta interna, INC-42');
    const days = (Date.parse(body.expires_at) - before) / 86_400_000;
    expect(days).toBeGreaterThan(29.9);
    expect(days).toBeLessThan(30.1);
    expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(0); // the agent releases the file itself
    expect(await screen.findByText(/Permitido no grupo do dispositivo \(web\): o agente devolve o arquivo/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Ver na Reputação' })).toHaveAttribute(
      'href',
      `/reputation?list=allow&q=${SHA}`,
    );
    expect(screen.queryByRole('button', { name: 'Restaurar' })).toBeNull();
  });

  it('without a validity the allow does not expire; a file without SHA-256 can only be restored', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/quarantine', () => fleet([item(), item({ quarantine_id: 'oa-nohash', sha256: '' })])],
      ['POST', '/api/devices/d1/quarantine/oa-1-2-3-4-5/allow', () => json(201, allowed({ state: 'pending_approval', approval_required: true }))],
    ]);
    renderApp('/quarantine');
    const table = await screen.findByRole('table', { name: 'Arquivos em quarentena' });
    const rows = within(table).getAllByRole('row');

    await user.click(within(rows[2]).getByRole('button', { name: 'Restaurar' }));
    let dialog = screen.getByRole('dialog');
    expect(within(dialog).getByRole('checkbox', { name: 'Restaurar e permitir este arquivo' })).toBeDisabled();
    expect(within(dialog).getByText(/não informou o SHA-256 deste arquivo/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Voltar' }));

    await user.click(within(rows[1]).getByRole('button', { name: 'Restaurar' }));
    dialog = screen.getByRole('dialog');
    await user.click(within(dialog).getByRole('checkbox', { name: 'Restaurar e permitir este arquivo' }));
    await user.type(within(dialog).getByLabelText(/vira o comentário da permissão/), 'falso positivo');
    await user.click(within(dialog).getByRole('button', { name: 'Restaurar e permitir' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/quarantine/oa-1-2-3-4-5/allow')).toHaveLength(1));
    expect(mock.to('POST', '/api/devices/d1/quarantine/oa-1-2-3-4-5/allow')[0].body).toEqual({
      scope: 'device',
      expires_at: null,
      reason: 'falso positivo',
    });
    expect(await screen.findByText(/aguarda a aprovação de outro administrador/)).toBeInTheDocument();
  });

  it('says why when the agent cannot apply it (Windows)', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/quarantine', () => fleet([item()])],
      [
        'POST',
        '/api/devices/d1/quarantine/oa-1-2-3-4-5/allow',
        () => json(409, { error: { code: 'allow_unsupported', message: 'the Windows agent does not apply it' } }),
      ],
    ]);
    renderApp('/quarantine');
    await screen.findByRole('table', { name: 'Arquivos em quarentena' });
    await user.click(screen.getByRole('button', { name: 'Restaurar' }));
    const dialog = screen.getByRole('dialog');
    await user.click(within(dialog).getByRole('checkbox', { name: 'Restaurar e permitir este arquivo' }));
    await user.type(within(dialog).getByLabelText(/vira o comentário da permissão/), 'falso positivo');
    await user.click(within(dialog).getByRole('button', { name: 'Restaurar e permitir' }));
    expect(await within(dialog).findByText(/use só Restaurar e trate a detecção/)).toBeInTheDocument();
  });
});

function avDetail(summary: Record<string, string>) {
  return {
    ...alertFixture(9, { source: 'av', title: 'Malware: PHP.Webshell', policy_id: '', mitre: [], summary }),
    notes: [],
    history: [],
    raw: {},
    context: null,
    ransomware: null,
  };
}

describe('Detecção de antimalware: arquivo em quarentena', () => {
  it('says the file is in the vault (not deleted), what the platform knows and offers restore', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      [
        'GET',
        '/api/alerts/a9',
        () =>
          json(
            200,
            avDetail({
              kind: 'clean',
              succeeded: 'true',
              result: 'quarantined',
              quarantine_id: 'oa-1-2-3-4-5',
              path: '/var/www/html/shell.php',
              sha256: SHA,
              threat_name: 'PHP.Webshell',
            }),
          ),
      ],
      ['GET', '/api/devices/d1', () => json(200, deviceFixture())],
      ['GET', '/api/quarantine', () => fleet([item()])],
      ['POST', '/api/devices/d1/actions', () => json(201, created('QuarantineRestore'))],
    ]);
    renderApp('/alerts/a9');
    const card = (await screen.findByRole('heading', { name: 'Arquivo em quarentena' })).closest('section') as HTMLElement;
    expect(within(card).getByText(/não apaga o arquivo detectado/)).toBeInTheDocument();
    expect(await within(card).findByText('No cofre')).toBeInTheDocument();
    expect(within(card).getByText(/ainda não os envia à plataforma/)).toBeInTheDocument();
    const lookup = mock.to('GET', '/api/quarantine')[0].query;
    expect([lookup.get('device_id'), lookup.get('quarantine_id'), lookup.get('days')]).toEqual(['d1', 'oa-1-2-3-4-5', '365']);
    expect(within(card).getByRole('link', { name: 'Ver na quarentena' })).toHaveAttribute(
      'href',
      '/quarantine?device_id=d1&q=oa-1-2-3-4-5',
    );

    await user.click(within(card).getByRole('button', { name: 'Restaurar' }));
    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByLabelText('Motivo (fica na auditoria)'), 'falso positivo confirmado');
    await user.click(within(dialog).getByRole('button', { name: 'Solicitar restauração' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(1));
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'AV',
      kind: 'QuarantineRestore',
      payload: { quarantineId: 'oa-1-2-3-4-5' },
      reason: 'falso positivo confirmado',
    });
  });

  it('a file the agent could not quarantine is still on disk, and the card says why', async () => {
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/alerts/a9',
        () => json(200, avDetail({ kind: 'clean', succeeded: 'false', result: 'too_large', path: '/srv/big.iso' })),
      ],
      ['GET', '/api/devices/d1', () => json(200, deviceFixture())],
    ]);
    renderApp('/alerts/a9');
    expect(await screen.findByText(/não conseguiu pôr o arquivo em quarentena: ele continua no disco/)).toBeInTheDocument();
    expect(screen.getByText(/passa do tamanho máximo do cofre/)).toBeInTheDocument();
    expect(mock.to('GET', '/api/quarantine')).toHaveLength(0);
  });
});
