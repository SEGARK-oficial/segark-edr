import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { HashEntry } from '../../api/reputation';
import { hashEntryFixture, SHA_A, SHA_B, verdictFixture } from '../../test/fixtures';
import { apiError, installFetch, json, sessionRoutes, type MockCall } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { policyAllowText } from './ReputationPage';

const ME = '11111111-1111-4111-8111-111111111111';
const counts = { block: 4, allow: 2, pending: 1 };
// GET /api/reputation/intel-feed with no package applied, no server and no trusted key yet.
const FEED_IDLE = {
  enabled: true,
  mode: 'import',
  server: null,
  configured_ring: 'stable',
  trusted_keys: 0,
  interval_s: 300,
  applied: false,
  ring: null,
  seq: null,
  snapshot_seq: null,
  kind: null,
  key_id: null,
  suspended: false,
  issued_at: null,
  expires_at: null,
  expired: false,
  age_s: null,
  applied_at: null,
  source: null,
  entries: 0,
  prevention_available: false,
  last_checked_at: null,
  last_outcome: null,
  last_error: null,
  last_error_at: null,
  failures: 0,
};

function listRoute(items: HashEntry[] = [hashEntryFixture()]) {
  return (c: MockCall) => json(200, { items: c.query.get('cursor') ? [] : items, next_cursor: null, counts });
}

describe('Reputação de arquivos', () => {
  it('lists the entries with the default states and filters by list, state and text; analysts cannot add', async () => {
    const user = userEvent.setup();
    const mock = installFetch([...sessionRoutes('analyst'), ['GET', '/api/reputation/hashes', listRoute()]]);
    renderApp('/reputation');
    expect(await screen.findByRole('heading', { name: 'Reputação de arquivos', level: 1 })).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: 'Entradas das listas de reputação' });
    expect(within(table).getByRole('button', { name: `Consultar o hash ${SHA_A.slice(0, 16)}…` })).toBeInTheDocument();
    expect(within(table).getByText('0 · Malware')).toBeInTheDocument();
    expect(within(table).getByText('INC-1234')).toBeInTheDocument();
    expect(within(table).getByText('Blocked by Administrator')).toBeInTheDocument();
    const summary = screen.getByRole('group', { name: 'Resumo das listas' });
    expect(within(summary).getByText('4')).toBeInTheDocument();
    expect(within(summary).getByText('Aguardando aprovação')).toBeInTheDocument();

    const first = mock.to('GET', '/api/reputation/hashes')[0];
    expect(first.query.get('state')).toBe('active,pending_approval');
    expect(first.query.get('limit')).toBe('50');
    expect(first.query.has('list')).toBe(false);

    // nav entry, and no create forms or row actions for an analyst
    expect(screen.getByRole('link', { name: 'Reputação' })).toHaveAttribute('aria-current', 'page');
    expect(screen.queryByRole('form', { name: 'Bloquear hash' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Adicionar hash' })).toBeNull();
    expect(within(table).queryByRole('button', { name: 'Remover' })).toBeNull();

    await user.selectOptions(screen.getByLabelText('Lista'), 'block');
    await vi.waitFor(() => expect(mock.to('GET', '/api/reputation/hashes').at(-1)!.query.get('list')).toBe('block'));
    await user.click(screen.getByText('Estado', { selector: 'summary', exact: false }));
    await user.click(screen.getByRole('checkbox', { name: 'Removido' }));
    await vi.waitFor(() =>
      expect(mock.to('GET', '/api/reputation/hashes').at(-1)!.query.get('state')).toBe('active,pending_approval,removed'),
    );
    const search = screen.getByRole('search', { name: 'Buscar nas listas' });
    await user.type(within(search).getByLabelText('Texto'), 'mirai');
    await user.click(within(search).getByRole('button', { name: 'Buscar' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/reputation/hashes').at(-1)!.query.get('q')).toBe('mirai'));
    expect(mock.to('GET', '/api/reputation/hashes').at(-1)!.query.get('list')).toBe('block');
  });

  it('an admin blocks a hash after the in-page confirmation', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      [
        'POST',
        '/api/reputation/hashes',
        (c) => json(201, { ...hashEntryFixture({ sha256: SHA_B }), ...(c.body as object), devices_changed: 3, approval_required: false }),
      ],
    ]);
    renderApp('/reputation');
    await user.click(await screen.findByRole('button', { name: 'Adicionar hash' }));
    const form = await screen.findByRole('form', { name: 'Bloquear hash' });
    await user.type(within(form).getByLabelText('SHA-256'), 'xyz');
    await user.type(within(form).getByLabelText('Comentário (obrigatório)'), 'INC-77');
    await user.click(within(form).getByRole('button', { name: 'Revisar bloqueio' }));
    expect(within(form).getByRole('alert')).toHaveTextContent('64 caracteres');
    await user.clear(within(form).getByLabelText('SHA-256'));
    await user.type(within(form).getByLabelText('SHA-256'), SHA_B.toUpperCase());
    await user.click(within(form).getByRole('button', { name: 'Revisar bloqueio' }));

    const confirm = screen.getByRole('region', { name: 'Confirmar bloqueio' });
    expect(within(confirm).getByText(SHA_B)).toBeInTheDocument();
    expect(within(confirm).getByText('Blocked by Administrator')).toBeInTheDocument();
    expect(mock.to('POST', '/api/reputation/hashes')).toHaveLength(0); // nothing sent before confirming
    await user.click(within(confirm).getByRole('button', { name: 'Confirmar bloqueio' }));
    expect(await screen.findByText('Hash bloqueado. 3 dispositivos recebem a nova lista de bloqueio.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/reputation/hashes')[0].body).toEqual({
      sha256: SHA_B,
      list: 'block',
      score: 0,
      comment: 'INC-77',
      expires_at: null,
    });
    expect(mock.to('GET', '/api/reputation/hashes').length).toBeGreaterThan(1); // reloaded
  });

  it('a block of a hash allowed by an exclusions policy shows why it was refused', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      [
        'POST',
        '/api/reputation/hashes',
        () => apiError(409, 'allowed_by_policy', 'allowed by the exclusions policy Servidores (allowlists.sha256_allow)'),
      ],
    ]);
    renderApp('/reputation');
    await user.click(await screen.findByRole('button', { name: 'Adicionar hash' }));
    const form = await screen.findByRole('form', { name: 'Bloquear hash' });
    await user.type(within(form).getByLabelText('SHA-256'), SHA_B);
    await user.type(within(form).getByLabelText('Comentário (obrigatório)'), 'INC-78');
    await user.click(within(form).getByRole('button', { name: 'Revisar bloqueio' }));
    await user.click(screen.getByRole('button', { name: 'Confirmar bloqueio' }));
    const back = await screen.findByRole('form', { name: 'Bloquear hash' });
    expect(within(back).getByRole('alert')).toHaveTextContent(/permitido por uma política de exclusões/);
    expect(within(back).getByRole('alert')).toHaveTextContent(/Servidores/);
    expect(within(back).getByLabelText('SHA-256')).toHaveValue(SHA_B); // the operator keeps what was typed
  });

  it('without a second administrator (the default), an allow entry is in force at once', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      ['GET', '/api/policy-settings', () => json(200, { require_second_approval: false, updated_by: null, updated_at: null })],
      [
        'POST',
        '/api/reputation/hashes',
        () => json(201, { ...hashEntryFixture({ list: 'allow', score: 100, state: 'active' }), approval_required: false }),
      ],
    ]);
    renderApp('/reputation');
    await user.click(await screen.findByRole('button', { name: 'Adicionar hash' }));
    await user.click(screen.getByRole('tab', { name: 'Permitir hash' }));
    const form = screen.getByRole('form', { name: 'Permitir hash' });
    await user.type(within(form).getByLabelText('SHA-256'), SHA_A);
    await user.type(within(form).getByLabelText('Comentário (obrigatório)'), 'FP do motor (CHG-9)');
    await user.click(within(form).getByRole('button', { name: 'Revisar permissão' }));
    const confirm = screen.getByRole('region', { name: 'Confirmar permissão' });
    expect(within(confirm).getByText(/entra em vigor ao confirmar/)).toBeInTheDocument();
    await user.click(within(confirm).getByRole('button', { name: 'Confirmar permissão' }));
    expect(await screen.findByText(/Permissão em vigor/)).toBeInTheDocument();
  });

  it('an admin asks for an allow entry, which waits for a second administrator', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      ['GET', '/api/policy-settings', () => json(200, { require_second_approval: true, updated_by: null, updated_at: null })],
      [
        'POST',
        '/api/reputation/hashes',
        () => json(201, { ...hashEntryFixture({ list: 'allow', score: 100, state: 'pending_approval', effective: false }), approval_required: true }),
      ],
    ]);
    renderApp('/reputation');
    await user.click(await screen.findByRole('button', { name: 'Adicionar hash' }));
    await user.click(screen.getByRole('tab', { name: 'Permitir hash' }));
    const form = screen.getByRole('form', { name: 'Permitir hash' });
    expect(within(form).getByLabelText('Nota (70–100)')).toHaveValue(100);
    await user.type(within(form).getByLabelText('SHA-256'), SHA_A);
    await user.type(within(form).getByLabelText('Nome'), 'backup-agent');
    await user.type(within(form).getByLabelText('Comentário (obrigatório)'), 'FP do motor (CHG-9)');
    await user.click(within(form).getByRole('button', { name: 'Revisar permissão' }));
    const confirm = screen.getByRole('region', { name: 'Confirmar permissão' });
    expect(within(confirm).getByText(/outro administrador, independente de você/)).toBeInTheDocument();
    expect(within(confirm).getByText('100 · Permitido')).toBeInTheDocument();
    await user.click(within(confirm).getByRole('button', { name: 'Pedir aprovação' }));
    expect(await screen.findByText('Permissão registrada: aguardando a aprovação de outro administrador.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/reputation/hashes')[0].body).toEqual({
      sha256: SHA_A,
      list: 'allow',
      score: 100,
      name: 'backup-agent',
      comment: 'FP do motor (CHG-9)',
      expires_at: null,
    });
  });

  it('pending allow entries are approved or rejected by another administrator; removing asks first', async () => {
    const user = userEvent.setup();
    const theirs = hashEntryFixture({ id: 'h2', sha256: SHA_B, list: 'allow', score: 90, state: 'pending_approval', effective: false });
    const mine = hashEntryFixture({
      id: 'h3',
      sha256: 'c'.repeat(64),
      list: 'allow',
      score: 100,
      state: 'pending_approval',
      effective: false,
      created_by: { id: ME, username: 'ana' },
    });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/reputation/hashes', listRoute([theirs, mine, hashEntryFixture()])],
      ['POST', '/api/reputation/hashes/h2/approve', () => json(200, { ...theirs, state: 'active', effective: true })],
      ['POST', '/api/reputation/hashes/h3/reject', () => json(200, { ...mine, state: 'rejected' })],
      ['DELETE', '/api/reputation/hashes/h1', () => json(200, { ...hashEntryFixture(), state: 'removed', devices_changed: 2 })],
    ]);
    renderApp('/reputation');
    const table = await screen.findByRole('table', { name: 'Entradas das listas de reputação' });
    const rows = within(table).getAllByRole('row');
    const theirRow = rows.find((r) => within(r).queryByRole('button', { name: `Consultar o hash ${SHA_B.slice(0, 16)}…` }))!;
    const myRow = rows.find((r) => within(r).queryByRole('button', { name: `Consultar o hash ${'c'.repeat(16)}…` }))!;
    expect(within(myRow).getByRole('button', { name: 'Aprovar' })).toBeDisabled(); // four eyes (the server enforces it too)

    await user.click(within(theirRow).getByRole('button', { name: 'Aprovar' }));
    const dialog = screen.getByRole('dialog', { name: /Aprovar a permissão/ });
    expect(within(dialog).getByText(/a detecção é anulada/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Aprovar' }));
    expect(await screen.findByText('Permissão aprovada.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/reputation/hashes/h2/approve')).toHaveLength(1);

    await user.click(within(myRow).getByRole('button', { name: 'Rejeitar' }));
    const reject = screen.getByRole('dialog', { name: /Rejeitar a permissão/ });
    await user.type(within(reject).getByLabelText('Motivo (opcional)'), 'Sem justificativa');
    await user.click(within(reject).getByRole('button', { name: 'Rejeitar' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/reputation/hashes/h3/reject')).toHaveLength(1));
    expect(mock.to('POST', '/api/reputation/hashes/h3/reject')[0].body).toEqual({ reason: 'Sem justificativa' });

    const blockRow = rows.find((r) => within(r).queryByRole('button', { name: `Consultar o hash ${SHA_A.slice(0, 16)}…` }))!;
    await user.click(within(blockRow).getByRole('button', { name: 'Remover' }));
    await user.click(within(screen.getByRole('dialog', { name: /Remover/ })).getByRole('button', { name: 'Remover' }));
    expect(await screen.findByText('Entrada removida. 2 dispositivos recebem a nova política.')).toBeInTheDocument();
    expect(mock.to('DELETE', '/api/reputation/hashes/h1')).toHaveLength(1);
  });

  it('looks a hash up: verdict, band, source, alert history and the shortcut to block it', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      ['GET', '/api/reputation/verdict', () => json(200, verdictFixture())],
    ]);
    renderApp(`/reputation?sha256=${SHA_B}`);
    const region = await screen.findByRole('region', { name: 'Veredito da plataforma' });
    expect(mock.to('GET', '/api/reputation/verdict')[0].query.get('sha256')).toBe(SHA_B);
    expect(within(region).getByText('5 · Malware')).toBeInTheDocument();
    expect(within(region).getByText('Detecções da frota')).toBeInTheDocument();
    expect(within(region).getByText('Conhecido · Malware')).toBeInTheDocument();
    expect(within(region).getByText('300 s')).toBeInTheDocument();
    const alerts = within(region).getByRole('list', { name: 'Detecções com este hash' });
    expect(within(alerts).getByRole('link', { name: 'Malware: Linux/Mirai-R' })).toHaveAttribute('href', '/alerts/a9');
    expect(within(alerts).getByText(/Regra/)).toBeInTheDocument();

    await user.click(within(region).getByRole('button', { name: 'Bloquear este hash' }));
    const form = screen.getByRole('form', { name: 'Bloquear hash' });
    expect(within(form).getByLabelText('SHA-256')).toHaveValue(SHA_B);

    await user.keyboard('{Escape}');

    // a new lookup from the form
    const lookup = screen.getByRole('search', { name: 'Consultar a reputação de um hash' });
    await user.clear(within(lookup).getByLabelText('SHA-256 a consultar'));
    await user.type(within(lookup).getByLabelText('SHA-256 a consultar'), SHA_A.toUpperCase());
    await user.click(within(lookup).getByRole('button', { name: 'Consultar' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/reputation/verdict').at(-1)!.query.get('sha256')).toBe(SHA_A));
  });

  it('shows what the cloud blinded: per hash (silenciada / anulada pela nuvem, escore) and the page counter', async () => {
    const silenced = {
      available: true,
      silent: 2,
      voided: 1,
      items: [
        {
          observed_at: '2026-10-22T20:00:00Z',
          device_id: 'd1',
          hostname: 'web-01',
          result: 'voided',
          reputation_score: 95,
          threat_name: 'Linux/Mirai-R',
          threat_source: 'vdl',
          rule_id: 'vdl:Linux.Mirai.A',
          trigger: 'scan',
          scan_type: 'scheduled',
        },
        {
          observed_at: '2026-10-22T19:00:00Z',
          device_id: 'd2',
          hostname: null,
          result: 'silent',
          reputation_score: 75,
          threat_name: 'Linux/Mirai-R',
          threat_source: 'rules',
          rule_id: '',
          trigger: 'on_access',
          scan_type: 'on_access',
        },
      ],
    };
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      ['GET', '/api/reputation/verdict', () => json(200, verdictFixture({ silenced }))],
      [
        'GET',
        '/api/reputation/silenced',
        () => json(200, { available: true, days: 7, silent: 12, voided: 3, files: 4, devices: 2 }),
      ],
    ]);
    renderApp(`/reputation?sha256=${SHA_B}`);
    const region = await screen.findByRole('region', { name: 'Veredito da plataforma' });
    expect(within(region).getByText('(2 silenciadas · 1 anulada)')).toBeInTheDocument();
    const list = within(region).getByRole('list', { name: 'Detecções silenciadas ou anuladas' });
    const rows = within(list).getAllByRole('listitem');
    expect(rows[0]).toHaveTextContent('Anulada pela nuvem (escore 95)');
    expect(rows[0]).toHaveTextContent('web-01');
    expect(rows[0]).toHaveTextContent('Assinatura (VDL)');
    expect(rows[1]).toHaveTextContent('Silenciada (escore 75)');

    await userEvent.setup().click(screen.getByRole('tab', { name: 'Supressões' }));
    const effects = await screen.findByRole('region', { name: 'Efeito da reputação em nuvem' });
    expect(await within(effects).findByText('12')).toBeInTheDocument();
    expect(within(effects).getByText('3')).toBeInTheDocument();
  });

  it('the blinded detections are optional: a data lake outage only says so', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      [
        'GET',
        '/api/reputation/verdict',
        () => json(200, verdictFixture({ silenced: { available: false, silent: null, voided: null, items: [] } })),
      ],
      ['GET', '/api/reputation/silenced', () => json(200, { available: false, days: 7, silent: null, voided: null, files: null, devices: null })],
    ]);
    renderApp(`/reputation?sha256=${SHA_B}`);
    const region = await screen.findByRole('region', { name: 'Veredito da plataforma' });
    expect(within(region).getByText('Indisponível agora: o data lake não respondeu.')).toBeInTheDocument();
    await userEvent.setup().click(screen.getByRole('tab', { name: 'Supressões' }));
    expect(await screen.findByText('Estatísticas indisponíveis.')).toBeInTheDocument();
  });

  it('shows the live entry and the policies that allow a hash, without the add shortcuts', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      [
        'GET',
        '/api/reputation/verdict',
        () =>
          json(
            200,
            verdictFixture({
              verdict: { status: 'clean', score: 100, name: null, category: 'clean', suppression: 'none', ttl: 300, source: 'hash_list' },
              band: 'allowed',
              entry: hashEntryFixture({ sha256: SHA_B, list: 'allow', score: 100, comment: 'CHG-1' }),
              entries: [hashEntryFixture({ sha256: SHA_B, list: 'allow', score: 100, comment: 'CHG-1' })],
              policy_allow: [{ id: 'p9', name: 'Exclusões web' }],
              alerts: [],
              alert_total: 0,
            }),
          ),
      ],
    ]);
    renderApp(`/reputation?sha256=${SHA_B}`);
    const region = await screen.findByRole('region', { name: 'Veredito da plataforma' });
    expect(within(region).getByText('100 · Permitido')).toBeInTheDocument();
    expect(within(region).getByText('Lista do administrador')).toBeInTheDocument();
    expect(within(region).getByRole('link', { name: 'Exclusões web' })).toHaveAttribute('href', '/policies/p9');
    expect(within(region).getByText('Nenhuma detecção com este hash.')).toBeInTheDocument();
    expect(within(region).queryByRole('button', { name: 'Bloquear este hash' })).toBeNull();
    expect(within(region).getByText(/já tem uma entrada nas listas/)).toBeInTheDocument();
  });

  it('opens the block form pre-filled from the alert action link', async () => {
    const mock = installFetch([...sessionRoutes('admin'), ['GET', '/api/reputation/hashes', listRoute([])]]);
    const params = new URLSearchParams({ new: 'block', sha256: SHA_B, name: 'Linux/Mirai-R', comment: 'Alerta a1b2c3d4' });
    renderApp(`/reputation?${params.toString()}`);
    const form = await screen.findByRole('form', { name: 'Bloquear hash' });
    expect(within(form).getByLabelText('SHA-256')).toHaveValue(SHA_B);
    expect(within(form).getByLabelText('Nome')).toHaveValue('Linux/Mirai-R');
    expect(within(form).getByLabelText('Comentário (obrigatório)')).toHaveValue('Alerta a1b2c3d4');
    expect(screen.getByRole('tab', { name: 'Bloquear hash', selected: true })).toBeInTheDocument();
    expect(mock.to('GET', '/api/reputation/verdict')).toHaveLength(0); // the confirmation stays in the page
  });
  it('shows the SEGARK global feed: ring, sequence, age, entries, suspension and the last error', async () => {
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      [
        'GET',
        '/api/reputation/intel-feed',
        () =>
          json(200, {
            ...FEED_IDLE,
            mode: 'dist',
            server: 'https://dist.segark.com',
            trusted_keys: 1,
            applied: true,
            ring: 'stable',
            seq: 42,
            snapshot_seq: 40,
            kind: 'delta',
            key_id: 'intel-feed-1',
            suspended: true,
            issued_at: '2026-11-29T12:00:00Z',
            expires_at: '2026-12-01T12:00:00Z',
            age_s: 7200,
            applied_at: '2026-11-29T12:01:00Z',
            source: 'dist',
            entries: 1234,
            last_checked_at: '2026-11-29T14:00:00Z',
            last_outcome: 'rejected',
            last_error: 'bad_signature: the signature does not verify with any trusted feed key',
            last_error_at: '2026-11-29T14:00:00Z',
            failures: 3,
          }),
      ],
    ]);
    renderApp('/reputation');
    const card = await screen.findByRole('region', { name: 'Estado do pacote global' });
    expect(await within(card).findByText('Suspenso pela SEGARK: só alerta')).toBeInTheDocument();
    expect(within(card).getByText('Estável')).toBeInTheDocument();
    expect(within(card).getByText('42 (delta; último snapshot 40)')).toBeInTheDocument();
    expect(within(card).getByText(/^2 h/)).toBeInTheDocument();
    expect(within(card).getByText('1.234')).toBeInTheDocument();
    expect(within(card).getByText(/bad_signature/)).toBeInTheDocument();
    expect(within(card).getByText(/3 seguidas/)).toBeInTheDocument();
    expect(within(card).getByText(/https:\/\/dist.segark.com, a cada 5 min/)).toBeInTheDocument();
    expect(mock.to('GET', '/api/reputation/intel-feed')).toHaveLength(1);
  });

  it('the feed card degrades quietly when its status cannot be read', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/reputation/hashes', listRoute([])]]);
    renderApp('/reputation');
    const card = await screen.findByRole('region', { name: 'Estado do pacote global' });
    expect(await within(card).findByText('O estado do pacote global não está disponível agora.')).toBeInTheDocument();
  });

  it('a hash of the SEGARK feed: source, the alert-only score and where prevention applies', async () => {
    const feedVerdict = verdictFixture({
      verdict: {
        status: 'known',
        score: 40,
        name: 'Linux/Labs',
        category: 'unknown',
        suppression: 'none',
        ttl: 300,
        source: 'intel_feed',
        feed_prevention: false,
      },
      band: 'unclassified',
      alerts: [],
      alert_total: 0,
      intel_feed: {
        verdict: 'malware',
        name: 'Linux/Labs',
        labs_score: 97,
        score_version: 'score-v0',
        version: 1,
        published_at: '2026-11-28T00:00:00Z',
        expires_at: '2027-02-26T00:00:00Z',
        active: true,
        prevention_available: true,
        prevention_score: 10,
        alert_score: 40,
        prevention_policies: [{ id: 'p1', name: 'Servidores' }],
      },
    });
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/reputation/hashes', listRoute([])],
      ['GET', '/api/reputation/intel-feed', () => json(200, FEED_IDLE)],
      ['GET', '/api/reputation/verdict', () => json(200, feedVerdict)],
    ]);
    renderApp(`/reputation?sha256=${SHA_B}`);
    const region = await screen.findByRole('region', { name: 'Veredito da plataforma' });
    expect(within(region).getByText('Pacote global SEGARK', { selector: 'dd' })).toBeInTheDocument();
    expect(within(region).getByText('Malware (Linux/Labs), escore do Labs 97')).toBeInTheDocument();
    const note = within(region).getByRole('note', { name: 'Pacote global SEGARK' });
    expect(note).toHaveTextContent('nota 40');
    expect(note).toHaveTextContent('a nota é 10 (Malware)');
    expect(within(note).getByRole('link', { name: 'Servidores' })).toHaveAttribute('href', '/policies/p1');
    const card = screen.getByRole('region', { name: 'Estado do pacote global' });
    expect(await within(card).findByText('Nenhum pacote aplicado')).toBeInTheDocument();
    expect(within(card).getByText(/Nenhuma chave do pacote é confiável/)).toBeInTheDocument();
    expect(within(card).getByText(/Importação manual/)).toBeInTheDocument();
  });
});

describe('Reputação: permissões vindas da quarentena', () => {
  it('says where a "Restaurar e permitir" applies; the page\'s own entries stay as they were', () => {
    const base = hashEntryFixture({ list: 'allow', score: 100 });
    expect(policyAllowText(base)).toBeNull();
    expect(policyAllowText({ ...base, policy_allow: true, scope: 'group', scope_target: 'web' })).toBe(
      'Da quarentena · na política assinada · grupo web',
    );
    expect(
      policyAllowText({ ...base, policy_allow: true, scope: 'device', scope_target: 'd1', scope_hostname: 'web-01' }),
    ).toBe('Da quarentena · na política assinada · dispositivo web-01');
    expect(policyAllowText({ ...base, policy_allow: true, scope: 'tenant', scope_target: null })).toBe(
      'Da quarentena · na política assinada · toda a organização',
    );
  });
});
