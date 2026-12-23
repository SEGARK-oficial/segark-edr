import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { deviceFixture } from '../../test/fixtures';
import { renderApp } from '../../test/render';
import { FX_CHANGES, FX_DEVICE, FX_DIGEST, FX_HEALTH, FX_INSTANCE, FX_INSTANCES, FX_ORDER, fxAssets, fxOrder, fxPartial } from './aiFixtures';
import { FX_POLICY } from './governanceFixtures';
import { parseInstance, stepOf } from './aiLabels';
import { trailEntries, treeOrder } from './ContainmentPage';

// Dados fictícios (aiFixtures.ts).

function fleet(role: 'analyst' | 'responder' = 'analyst', extra: Route[] = []): Route[] {
  return [
    ...sessionRoutes(role),
    ['GET', '/api/ai/assets', (c) => json(200, fxAssets(fxAssets().items.filter((i) => !c.query.get('type') || i.asset_type === c.query.get('type'))))],
    ['GET', '/api/ai/changes', () => json(200, { available: true, days: 30, total: FX_CHANGES.length, limit: 50, offset: 0, items: FX_CHANGES })],
    ['GET', '/api/ai/governance/policy', () => json(200, FX_POLICY)],
    ['GET', '/api/ai/health', () => json(200, { available: true, items: FX_HEALTH })],
    ['GET', '/api/ai/instances', () => json(200, { available: true, days: 7, items: FX_INSTANCES })],
    ['GET', '/api/ai/containments', () => json(200, { items: [], total: 0, limit: 50, offset: 0 })],
    ['GET', '/api/ai/supply-chain/assessments', () => json(200, { available: true, sync: 'ok', total: 0, counts: { open: 0, accepted: 0, accepted_with_exception: 0, rejected: 0, superseded: 0 }, items: [] })],
    ...extra,
  ];
}

describe('Governança de IA: inventário', () => {
  it('is in the navigation and the tiles count what they open', async () => {
    const user = userEvent.setup();
    const mock = installFetch(fleet());
    renderApp('/ai/inventario');
    expect(await screen.findByRole('heading', { name: 'Inventário de IA', level: 1 })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Governança de IA' })).toHaveAttribute('href', '/ai');
    const table = await screen.findByRole('table', { name: 'Ativos de IA nos hosts' });
    expect(within(table).getAllByRole('row')).toHaveLength(3);
    const tiles = screen.getByRole('group', { name: 'Ativos por tipo' });
    const models = within(tiles).getByRole('button', { name: /Modelos locais/ });
    expect(models).toHaveTextContent('1');
    // an incomplete source is flagged in words, never shown as removed
    expect(within(table).getByText(/Fonte ilegível/)).toBeInTheDocument();
    expect(within(table).queryByText('Removido')).toBeNull();
    await user.click(models);
    expect(models).toHaveAttribute('aria-pressed', 'true');
    await vi.waitFor(() => expect(mock.to('GET', '/api/ai/assets').at(-1)!.query.get('type')).toBe('model'));
    expect(await screen.findByText(/filtros: Modelo local/)).toBeInTheDocument();
    expect(within(await screen.findByRole('table', { name: 'Ativos de IA nos hosts' })).getAllByRole('row')).toHaveLength(2);
  });

  it('orders and pages on the server, says the order in aria-sort and goes back to the first page when it changes', async () => {
    const user = userEvent.setup();
    const mock = installFetch(fleet('analyst', [['GET', '/api/ai/assets', () => json(200, { ...fxAssets(), total: 620, limit: 50 })]]).reverse());
    const { router } = renderApp('/ai/inventario');
    const last = () => mock.to('GET', '/api/ai/assets').at(-1)!.query;
    // the drawing itself tells the active column and its direction from the others
    const arrow = (name: RegExp) => screen.getByRole('columnheader', { name }).querySelector('.sort-icon path')!.getAttribute('d');
    expect(await screen.findByRole('columnheader', { name: /Risco/ })).toHaveAttribute('aria-sort', 'descending');
    expect([last().get('sort'), last().get('order'), last().get('limit'), last().get('offset')]).toEqual(['risk', 'desc', '50', '0']);
    await user.click(screen.getByRole('button', { name: /Próxima/ }));
    await vi.waitFor(() => expect(last().get('offset')).toBe('50'));
    await user.click(await screen.findByRole('button', { name: 'Host' }));
    await vi.waitFor(() => expect([last().get('sort'), last().get('order'), last().get('offset')]).toEqual(['host', 'asc', '0']));
    expect(router.state.location.search).toBe('?sort=host');
    expect(await screen.findByRole('columnheader', { name: 'Host' })).toHaveAttribute('aria-sort', 'ascending');
    expect(screen.getByRole('columnheader', { name: /Risco/ })).toHaveAttribute('aria-sort', 'none');
    const up = arrow(/^Host$/);
    const idle = arrow(/Risco/);
    expect(up).not.toBe(idle);
    await user.click(screen.getByRole('button', { name: 'Host' }));
    await vi.waitFor(() => expect(last().get('order')).toBe('desc'));
    await vi.waitFor(() => expect(new Set([up, idle, arrow(/^Host$/)]).size).toBe(3));
  });

  it('filters by the AI client the overview points to, says it, and lets go of it', async () => {
    const user = userEvent.setup();
    const mock = installFetch(fleet());
    renderApp('/ai/inventario?risk=high&client=claude_code');
    const last = () => mock.to('GET', '/api/ai/assets').at(-1)!.query;
    await screen.findByRole('table', { name: 'Ativos de IA nos hosts' });
    expect([last().get('client'), last().get('risk')]).toEqual(['claude_code', 'high']);
    await user.click(screen.getByRole('button', { name: 'Tirar o filtro do cliente Claude Code' }));
    await vi.waitFor(() => expect([last().get('client'), last().get('risk')]).toEqual([null, 'high']));
  });

  it('opens an asset in the side panel with both fingerprints and the link to its history', async () => {
    const user = userEvent.setup();
    installFetch(fleet());
    renderApp('/ai/inventario');
    await user.click(await screen.findByRole('button', { name: 'repositorio-ficticio' }));
    const panel = await screen.findByRole('complementary', { name: 'repositorio-ficticio' });
    expect(within(panel).getByText('e'.repeat(16))).toBeInTheDocument();
    expect(within(panel).getByText('f'.repeat(16))).toBeInTheDocument();
    expect(within(panel).getByRole('link', { name: 'Ver o histórico deste ativo' }).getAttribute('href')).toContain('tab=mudancas');
  });

  it('shows the changes as a timeline with the previous fingerprint, and explains each incomplete source', async () => {
    const user = userEvent.setup();
    installFetch(fleet());
    renderApp('/ai?tab=mudancas');
    const list = await screen.findByRole('list', { name: /Mudanças, da mais recente/ });
    const items = within(list).getAllByRole('listitem');
    expect(items[0]).toHaveTextContent('Mudou');
    expect(items[0]).toHaveTextContent(/ffffffffffff… → eeeeeeeeeeee…/);
    expect(items[2]).toHaveTextContent('Removido');
    await user.click(screen.getByRole('link', { name: 'Políticas e cobertura' }));
    await user.click(await screen.findByRole('tab', { name: 'Saúde da coleta' }));
    const health = await screen.findByRole('table', { name: 'Fontes da varredura incompletas agora' });
    expect(health).toHaveTextContent('Ilegível');
    expect(health).toHaveTextContent(/0700 lida sem root/);
    // a fonte `privileged` fala do responder, não de um arquivo
    expect(health).toHaveTextContent('Varredura sem root');
    expect(health).toHaveTextContent(/responder \(root\) não respondeu/);
    expect(health).toHaveTextContent('Truncada');
    expect(screen.getByText(/Fonte incompleta não é remoção/)).toBeInTheDocument();
  });

  it('lists the AI instances with detections and prepares a containment from one', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      fleet('responder', [
        ['POST', '/api/ai/containments', () => json(201, fxOrder({ state: 'planning' }))],
        ['GET', `/api/ai/containments/${FX_ORDER}`, () => json(200, fxOrder({ state: 'planning' }))],
      ]),
    );
    const { router } = renderApp('/ai?tab=contencoes');
    const table = await screen.findByRole('table', { name: 'Instâncias de agente de IA com detecção' });
    await user.click(within(table).getByRole('button', { name: 'Conter a instância…' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('PID 4242');
    expect(dialog).toHaveTextContent('só simula');
    await user.type(within(dialog).getByRole('textbox', { name: /Motivo/ }), 'IR-ficticio-001');
    await user.click(within(dialog).getByRole('button', { name: 'Simular no host' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/containments')).toHaveLength(1));
    expect(mock.to('POST', '/api/ai/containments')[0].body).toEqual({ device_id: FX_DEVICE, detection_id: 'bhv-a1b2c3d4e5f60718', reason: 'IR-ficticio-001' });
    await vi.waitFor(() => expect(router.state.location.pathname).toBe(`/ai/containments/${FX_ORDER}`));
  });

  it('says why a host cannot take the containment instead of offering the button', async () => {
    const text = 'O agente deste host não anuncia a contenção da instância de IA (aiInstanceContainment).';
    installFetch([
      ['GET', '/api/ai/instances', () => json(200, { available: true, days: 7, items: FX_INSTANCES.map((i) => ({ ...i, containment: { supported: false, code: 'agent_too_old', text } })) })],
      ...fleet('responder'),
    ]);
    renderApp('/ai?tab=contencoes');
    const table = await screen.findByRole('table', { name: 'Instâncias de agente de IA com detecção' });
    expect(within(table).queryByRole('button', { name: 'Conter a instância…' })).toBeNull();
    expect(table).toHaveTextContent(text);
  });
});

describe('Contenção da instância de IA', () => {
  it('asks a second operator to authorize the very target and plan', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', `/api/ai/containments/${FX_ORDER}`, () => json(200, fxOrder())],
      ['POST', `/api/ai/containments/${FX_ORDER}/approve`, () => json(200, fxOrder({ state: 'approved', permissions: { approve: false, approve_blocker: null, execute: true, cancel: true } }))],
    ]);
    renderApp(`/ai/containments/${FX_ORDER}`);
    expect(await screen.findByRole('heading', { level: 1 })).toHaveTextContent('PID 4242 em estacao-ficticia-01');
    const steps = screen.getByRole('navigation', { name: 'Etapas da contenção' });
    expect(within(steps).getByText(/Autorizar/).closest('li')).toHaveAttribute('aria-current', 'step');
    const plan = screen.getByRole('table', { name: /Processos que a contenção encerra/ });
    expect(within(plan).getAllByRole('row')).toHaveLength(4);
    expect(plan).toHaveTextContent('raiz');
    expect(screen.getByText(/O processo pai \(PID 4100\)/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Autorizar esta contenção…' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('estacao-ficticia-01');
    expect(dialog).toHaveTextContent('Processos no plano: 3');
    await user.click(within(dialog).getByRole('button', { name: 'Autorizar' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/containments/${FX_ORDER}/approve`)).toHaveLength(1));
    expect(mock.to('POST', `/api/ai/containments/${FX_ORDER}/approve`)[0].body).toEqual({ device_id: FX_DEVICE, instance: FX_INSTANCE, plan_digest: FX_DIGEST });
    expect(await screen.findByRole('button', { name: 'Executar a contenção…' })).toBeInTheDocument();
    // a mudança de estado é anunciada, e o foco fica no próximo passo (o botão "Executar" ocupa o lugar do "Autorizar")
    expect(screen.getByRole('status', { name: 'Mudanças da contenção' })).toHaveTextContent('Contenção: Autorizada, pronta para executar.');
    const next = screen.getByRole('region', { name: 'Próximo passo' });
    expect(next.contains(document.activeElement)).toBe(true);
    expect(within(next).getByRole('button', { name: 'Executar a contenção…' })).toHaveAccessibleName('Executar a contenção…');
  });

  it('tells the requester why they cannot approve', async () => {
    installFetch([
      ...sessionRoutes('responder'),
      ['GET', `/api/ai/containments/${FX_ORDER}`, () => json(200, fxOrder({ permissions: { approve: false, approve_blocker: 'requester', execute: false, cancel: true } }))],
    ]);
    renderApp(`/ai/containments/${FX_ORDER}`);
    expect(await screen.findByText(/Você pediu esta ordem: outra pessoa/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Autorizar esta contenção…' })).toBeNull();
  });

  it('shows the receipt per process and offers to repeat for the survivor', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', `/api/ai/containments/${FX_ORDER}`, () => json(200, fxPartial())],
      ['POST', `/api/ai/containments/${FX_ORDER}/execute`, () => json(200, { ...fxPartial(), state: 'executing' })],
    ]);
    renderApp(`/ai/containments/${FX_ORDER}`);
    const receipt = await screen.findByRole('table', { name: 'Resultado por processo' });
    expect(within(receipt).getAllByText(/Confirmado: deixou de existir/)).toHaveLength(2);
    expect(receipt).toHaveTextContent('Sinal aceito, mas sobreviveu');
    expect(receipt).toHaveTextContent('ainda vivo após 1 s');
    expect(screen.getByText(/Contenção parcial:/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Repetir para os sobreviventes…' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Repetir agora' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/containments/${FX_ORDER}/execute`)).toHaveLength(1));
  });

  it('counts the whole receipt, not only the listed processes, and does not offer to repeat for a protected one', async () => {
    const base = fxPartial();
    const receipt = { ...base.receipt!, processes_total: 300, confirmed: 299, survivors: 1, spared: 1, complete: false, processes: base.receipt!.processes.map((p, i) => (i === 2 ? { ...p, killed: false, error: undefined, protected: 'serviço crítico' } : p)) };
    installFetch([...sessionRoutes('responder'), ['GET', `/api/ai/containments/${FX_ORDER}`, () => json(200, { ...base, receipt })]]);
    renderApp(`/ai/containments/${FX_ORDER}`);
    expect((await screen.findAllByText(/299 de 300 processos confirmados/)).length).toBeGreaterThan(0);
    expect(screen.getByText(/O agente listou 3 de 300 processos/)).toBeInTheDocument();
    const next = screen.getByRole('region', { name: 'Próximo passo' });
    expect(next).toHaveTextContent('1 processo protegido foi poupado');
    expect(next).not.toHaveTextContent(/Repita a ordem/);
  });

  it('says the order is pending while the host is offline', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        `/api/ai/containments/${FX_ORDER}`,
        () =>
          json(
            200,
            fxOrder({
              state: 'executing',
              device: { id: FX_DEVICE, hostname: 'estacao-ficticia-01', os: 'linux', online: false },
              execution: { action: { id: 'x', state: 'queued', created_at: null, delivered_at: null, completed_at: null, expires_at: '2099-01-01T00:00:00Z' }, attempts: 1 },
              permissions: { approve: false, approve_blocker: 'role', execute: false, cancel: false },
            }),
          ),
      ],
    ]);
    renderApp(`/ai/containments/${FX_ORDER}`);
    expect(await screen.findByText(/Pendente: o host está offline/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Executar|Repetir|Autorizar/ })).toBeNull();
  });

  it('orders the plan as a tree and maps each state to its step', () => {
    const rows = treeOrder(
      [
        { pid: 30, ppid: 20, root: false },
        { pid: 10, ppid: 1, root: true },
        { pid: 20, ppid: 10, root: false },
        { pid: 21, ppid: 10, root: false },
      ],
      10,
    );
    expect(rows.map((r) => [r.p.pid, r.depth])).toEqual([[10, 0], [20, 1], [30, 2], [21, 1]]);
    expect([stepOf('planning'), stepOf('awaiting_approval'), stepOf('executing'), stepOf('confirmed'), stepOf('partial'), stepOf('cancelled')]).toEqual([0, 1, 2, 3, 4, -1]);
  });
});

describe('Trilha da ordem', () => {
  it('lists the events in the order they happened, the authorization before the execution', () => {
    const o = fxPartial();
    o.history = [
      { ...o.history[0], created_at: '2026-12-20T09:01:00Z', dry_run: true },
      { ...o.history[0], id: 'e1', created_at: '2026-12-20T09:04:00Z', dry_run: false },
      { ...o.history[0], id: 'e2', created_at: '2026-12-20T09:06:00Z', dry_run: false },
    ];
    expect(trailEntries(o).map((e) => e.key)).toEqual(['req', o.history[0].id, 'approval', 'e1', 'e2']);
  });
});

describe('Governança de IA: host Windows', () => {
  it('reads both instance formats, and nothing else', () => {
    expect(parseInstance('win:4321:133000000000000000')).toEqual({ boot: 'win', pid: 4321, ticks: '133000000000000000' });
    expect(parseInstance('1a2b3c4d:4242:90012')?.pid).toBe(4242);
    expect(parseInstance('win:4321')).toBeNull();
    expect(parseInstance('mac:1:2')).toBeNull();
  });

  it('offers a Windows host the live queries its agent has, and never says it has no assets', async () => {
    const windows = { ...deviceFixture({ id: FX_DEVICE, hostname: 'estacao-ficticia-02' }), os: 'windows' };
    installFetch([
      ['GET', '/api/ai/assets', () => json(200, fxAssets([]))],
      ...fleet(),
      ['GET', `/api/devices/${FX_DEVICE}`, () => json(200, windows)],
      ['GET', `/api/devices/${FX_DEVICE}/ai`, () => json(200, { os: 'windows', app_control_versions: '', inventory_supported: true, inventory_mode: 'on_demand', containment: { supported: true, code: null, text: '' } })],
    ]);
    renderApp(`/devices/${FX_DEVICE}?tab=ai`);
    expect(await screen.findByRole('heading', { name: 'Ativos de IA neste host' }, { timeout: 15_000 })).toBeInTheDocument();
    expect(await screen.findByText(/Contenção de instância de IA disponível/)).toBeInTheDocument();
    expect(screen.getByText(/O agente Windows ainda não envia o inventário contínuo/)).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/Nenhum ativo de IA reportado/);
    expect(screen.getByRole('button', { name: 'Servidores MCP' })).toBeInTheDocument();
    // as tabelas que só o agente Linux tem
    expect(screen.queryByRole('button', { name: 'Aplicativos executados' })).toBeNull();
    expect(document.body).not.toHaveTextContent(/como root quando o responder/);
  });
});
