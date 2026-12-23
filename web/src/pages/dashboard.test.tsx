import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { alertFixture } from '../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../test/mockFetch';
import { renderApp } from '../test/render';

function dashboard(overrides: Record<string, unknown> = {}) {
  return {
    devices: {
      total: 12,
      online: 9,
      isolated: 1,
      by_state: { active: 11, blocked: 1 },
      health: { good: 7, warning: 2, bad: 1, unknown: 1 },
    },
    alerts: {
      open_by_severity: { critical: 3, high: 5 },
      open_total: 8,
      trend: {
        bucket: 'day',
        from: '2026-10-15T00:00:00Z',
        to: '2026-10-22T00:00:00Z',
        items: [
          { ts: '2026-10-20T00:00:00Z', counts: { high: 2 } },
          { ts: '2026-10-21T00:00:00Z', counts: { critical: 3, high: 3 } },
        ],
      },
      top_mitre: [
        { technique: 'T1059', count: 6 },
        { technique: 'T1053', count: 2 },
      ],
      top_devices: [{ device_id: 'd1', hostname: 'web-01', count: 5, max_severity: 'critical' }],
      recent: [alertFixture(1), alertFixture(2)],
    },
    days: 7,
    ingest_24h: [
      { feed: 'process_events', rows: 125000 },
      { feed: 'dns_events', rows: 4000 },
    ],
    ingest_error: null,
    ...overrides,
  };
}

const routes = (body = dashboard()): Route[] => [['GET', '/api/dashboard', () => json(200, body)]];

describe('Painel', () => {
  it('widgets are links to the filtered lists', async () => {
    installFetch([...sessionRoutes('analyst'), ...routes()]);
    renderApp('/');
    expect(await screen.findByRole('heading', { name: 'Visão geral', level: 1 })).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: /^8\s*Detecções abertas/ })).toHaveAttribute(
      'href',
      '/alerts?status=new,in_progress',
    );
    expect(screen.getByRole('link', { name: /^8\s*Críticas e altas abertas/ })).toHaveAttribute(
      'href',
      '/alerts?status=new,in_progress&severity=critical,high',
    );
    expect(screen.getByRole('link', { name: /^3\s*Com problema de saúde/ })).toHaveAttribute(
      'href',
      '/devices?health=bad,warning&state=active',
    );
    expect(screen.getByRole('link', { name: /^1\s*Isolados/ })).toHaveAttribute('href', '/devices?isolation=isolated');

    const open = screen.getByRole('region', { name: 'Detecções abertas por severidade' });
    expect(within(open).getByRole('link', { name: /Crítica\s*3/ })).toHaveAttribute(
      'href',
      '/alerts?status=new,in_progress&severity=critical',
    );
    const health = screen.getByRole('region', { name: 'Saúde dos dispositivos' });
    expect(within(health).getByRole('link', { name: /Ruim\s*1/ })).toHaveAttribute('href', '/devices?health=bad&state=active');
    expect(within(health).getByRole('link', { name: 'Bloqueado' })).toHaveAttribute('href', '/devices?state=blocked');
    expect(screen.getByRole('link', { name: /T1059 · Command and Scripting Interpreter\s*6/ })).toHaveAttribute('href', '/alerts?status=&mitre=T1059&range=7d');
    expect(screen.getByRole('link', { name: /web-01\s*5/ })).toHaveAttribute(
      'href',
      '/alerts?status=new,in_progress&device_id=d1',
    );
    expect(screen.getByRole('link', { name: /Processos\s*125\.000/ })).toHaveAttribute(
      'href',
      '/investigation?feed=process_events',
    );
    const recent = screen.getByRole('table', { name: 'Detecções abertas recentes' });
    expect(within(recent).getByRole('link', { name: 'Alerta 1' })).toHaveAttribute('href', '/alerts?status=new,in_progress&det=a1');
  });

  it('the shift comes first: what waits for someone, worst first, and what is clear in one line', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ...routes(
        dashboard({
          alerts: { ...dashboard().alerts, critical_unassigned: 2, trend: { bucket: 'day', from: 'x', to: 'y', items: [{ ts: '2026-10-20T00:00:00Z', counts: {} }] } },
          operations: { pending_actions: 0, open_cases: 0 },
        }),
      ),
    ]);
    renderApp('/');
    const shift = await screen.findByRole('region', { name: 'Resumo do turno' });
    const items = within(shift).getAllByRole('link');
    // worst first, each opening its queue
    expect(items.map((a) => a.querySelector('.shift-title')!.textContent)).toEqual([
      'Críticas sem responsável',
      'Críticas e altas abertas',
      'Dispositivos em estado ruim',
    ]);
    expect(items[0]).toHaveAttribute('href', '/alerts?status=new,in_progress&severity=critical&unassigned=1');
    expect(items[2]).toHaveAttribute('href', '/devices?health=bad&state=active');
    // zeros are not tiles
    expect(within(shift).getByText('Em dia: ações de resposta pendentes · casos em investigação.')).toBeInTheDocument();
    // a period with no detection says so instead of drawing an empty chart
    expect(screen.getByText('Nenhuma detecção no período.')).toBeInTheDocument();
  });

  it('shows the AI work when it was measured, to whoever can open it, and stays the same without it', async () => {
    const ai = { approvals: 2, containments_to_authorize: 1, agents_high_risk: null };
    installFetch([...sessionRoutes('analyst'), ...routes(dashboard({ ai }))]);
    const first = renderApp('/');
    let shift = await screen.findByRole('region', { name: 'Resumo do turno' });
    expect(within(shift).getByRole('link', { name: /^2\s*Chamadas de IA retidas/ })).toHaveAttribute('href', '/ai/resposta');
    expect(within(shift).getByRole('link', { name: /^1\s*Contenções de IA a autorizar/ })).toHaveAttribute('href', '/ai/resposta?tab=contencoes&state=awaiting_approval');
    // não medido: nem número, nem "em dia"
    expect(shift).not.toHaveTextContent(/alto risco/i);
    first.unmount();

    installFetch([...sessionRoutes('viewer'), ...routes(dashboard({ ai }))]);
    const viewer = renderApp('/');
    shift = await screen.findByRole('region', { name: 'Resumo do turno' });
    expect(shift).not.toHaveTextContent('IA retidas');
    viewer.unmount();

    installFetch([...sessionRoutes('analyst'), ...routes(dashboard({ ai: null }))]);
    renderApp('/');
    shift = await screen.findByRole('region', { name: 'Resumo do turno' });
    expect(shift).not.toHaveTextContent(/de IA/);
  });

  it('a quiet shift says so', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ...routes(dashboard({ devices: { ...dashboard().devices, health: { good: 10 } }, alerts: { ...dashboard().alerts, open_by_severity: { low: 2 }, open_total: 2 } })),
    ]);
    renderApp('/');
    expect(await screen.findByText('Nada aguardando ação neste momento.')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /^2\s*Detecções abertas/ })).toBeInTheDocument();
  });

  it('changes the period and keeps it in the URL; a histogram column opens the queue on that day', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      ...routes(),
      ['GET', '/api/alerts', () => json(200, { items: [], next_cursor: null })],
      ['GET', '/api/alerts/facets', () => json(503, { error: { code: 'datalake_busy', message: 'x' } })],
    ]);
    renderApp('/');
    await screen.findByRole('link', { name: /^8\s*Detecções abertas/ });
    expect(mock.to('GET', '/api/dashboard')[0].query.get('days')).toBe('7');
    await user.selectOptions(screen.getByLabelText('Período das tendências'), '30');
    await vi.waitFor(() => expect(mock.to('GET', '/api/dashboard').at(-1)!.query.get('days')).toBe('30'));
    // Viewers cannot search the data lake: the ingest rows are not links.
    expect(screen.queryByRole('link', { name: /Processos/ })).not.toBeInTheDocument();

    await user.click(await screen.findByRole('button', { name: /6 detecções.*Filtrar este período/ }));
    expect(await screen.findByRole('heading', { name: 'Detecções', level: 1 })).toBeInTheDocument();
    // The heading can render before the list request goes out (a loaded runner): wait for the request itself.
    const list = await vi.waitFor(() => {
      const last = mock.to('GET', '/api/alerts').at(-1);
      expect(last).toBeDefined();
      return last!;
    });
    expect(list.query.get('from')).toBe('2026-10-21T00:00:00.000Z');
    expect(list.query.get('to')).toBe('2026-10-22T00:00:00.000Z');
    expect(list.query.has('status')).toBe(false);
  });

  it('the ingest card shows the busiest feeds and the rest on request, in a bounded list', async () => {
    const user = userEvent.setup();
    const feeds = Array.from({ length: 18 }, (_, i) => ({ feed: `feed_${String(i).padStart(2, '0')}`, rows: 1000 - i }));
    installFetch([...sessionRoutes('viewer'), ...routes(dashboard({ ingest_24h: feeds }))]);
    renderApp('/');
    const list = await screen.findByRole('list', { name: 'Linhas recebidas por fonte' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(6);
    expect(within(list).getByText('feed_00')).toBeInTheDocument();
    expect(within(list).queryByText('feed_17')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Ver todas (18)' }));
    const all = screen.getByRole('list', { name: 'Linhas recebidas por fonte' });
    expect(within(all).getAllByRole('listitem')).toHaveLength(18);
    expect(all).toHaveClass('bar-list-scroll');
    await user.click(screen.getByRole('button', { name: 'Mostrar menos' }));
    expect(within(screen.getByRole('list', { name: 'Linhas recebidas por fonte' })).getAllByRole('listitem')).toHaveLength(6);
  });

  it('degrades when the data lake is down: only the ingest widget is missing', async () => {
    installFetch([...sessionRoutes('viewer'), ...routes(dashboard({ ingest_24h: [], ingest_error: 'datalake_unavailable' }))]);
    renderApp('/');
    expect(await screen.findByText(/Não foi possível consultar o data lake agora/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /^8\s*Detecções abertas/ })).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows an older dashboard payload without the new widgets', async () => {
    installFetch([
      ...sessionRoutes('viewer'),
      [
        'GET',
        '/api/dashboard',
        () =>
          json(200, {
            devices: { total: 3, online: 2, isolated: 0, by_state: { active: 3 } },
            alerts: { open_by_severity: { high: 2 } },
            ingest_24h: [],
          }),
      ],
    ]);
    renderApp('/');
    expect(await screen.findByRole('link', { name: /^2\s*Detecções abertas/ })).toBeInTheDocument();
    expect(screen.getByText('Sem dados de tendência.')).toBeInTheDocument();
    expect(screen.getByText('Nenhuma detecção aberta.')).toBeInTheDocument();
  });
});

describe('Painel: estados e atualização', () => {
  it('shows a skeleton while loading, then the widgets', async () => {
    let release: (r: Response) => void = () => undefined;
    installFetch([...sessionRoutes('viewer'), ['GET', '/api/dashboard', () => new Promise<Response>((r) => (release = r))]]);
    renderApp('/');
    expect(await screen.findByText('Carregando o painel…')).toBeInTheDocument();
    release(json(200, dashboard()));
    expect(await screen.findByRole('link', { name: /^8\s*Detecções abertas/ })).toBeInTheDocument();
  });

  it('a server error offers to try again', async () => {
    const user = userEvent.setup();
    let fail = true;
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/dashboard', () => (fail ? json(503, { error: { code: 'unavailable', message: 'x' } }) : json(200, dashboard()))],
    ]);
    renderApp('/');
    const retry = await screen.findByRole('button', { name: 'Tentar de novo' });
    fail = false;
    await user.click(retry);
    expect(await screen.findByRole('link', { name: /^8\s*Detecções abertas/ })).toBeInTheDocument();
  });

  it('refreshes itself every minute while the tab is visible', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const mock = installFetch([...sessionRoutes('viewer'), ['GET', '/api/dashboard', () => json(200, dashboard())]]);
      renderApp('/');
      await screen.findByRole('link', { name: /^8\s*Detecções abertas/ });
      expect(screen.getByText(/Atualizado às/)).toBeInTheDocument();
      const before = mock.to('GET', '/api/dashboard').length;
      await vi.advanceTimersByTimeAsync(30_000);
      expect(mock.to('GET', '/api/dashboard').length).toBe(before);
      await vi.advanceTimersByTimeAsync(30_000);
      await vi.waitFor(() => expect(mock.to('GET', '/api/dashboard').length).toBe(before + 1));
    } finally {
      vi.useRealTimers();
    }
  });
});
