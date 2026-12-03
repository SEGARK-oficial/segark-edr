import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { alertFixture, deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type MockCall, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

function listRoute(pages: Record<string, ReturnType<typeof alertFixture>[]>, next: Record<string, string | null>) {
  return (c: MockCall) => {
    const cursor = c.query.get('cursor') ?? '';
    return json(200, { items: pages[cursor] ?? [], next_cursor: next[cursor] ?? null });
  };
}

function facets(overrides: Record<string, { value: string; count: number; label?: string }[]> = {}) {
  return () =>
    json(200, {
      total: 3,
      facets: {
        severity: [
          { value: 'critical', count: 2 },
          { value: 'high', count: 1 },
          { value: 'medium', count: 0 },
          { value: 'low', count: 0 },
          { value: 'informational', count: 0 },
          { value: 'unknown', count: 0 },
        ],
        status: [
          { value: 'new', count: 3 },
          { value: 'in_progress', count: 0 },
          { value: 'resolved', count: 4 },
          { value: 'false_positive', count: 1 },
        ],
        source: [
          { value: 'detection', count: 3 },
          { value: 'av', count: 0 },
        ],
        mitre: [{ value: 'T1059', count: 3 }],
        device: [{ value: 'd1', label: 'web-01', count: 3 }],
        policy: [{ value: 'rule-1', count: 3 }],
        ...overrides,
      },
      histogram: {
        bucket: 'day',
        from: '2026-10-15T00:00:00Z',
        to: '2026-10-22T00:00:00Z',
        items: [
          { ts: '2026-10-20T00:00:00Z', counts: {} },
          { ts: '2026-10-21T00:00:00Z', counts: { critical: 2, high: 1 } },
        ],
      },
    });
}

describe('Detecções', () => {
  it('lists open detections by default and filters from the facet panel and the search', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1), alertFixture(2)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts');
    expect(await screen.findByRole('heading', { name: 'Detecções', level: 1 })).toBeInTheDocument();
    expect(await screen.findByRole('link', { name: 'Alerta 1' })).toBeInTheDocument();
    const first = mock.to('GET', '/api/alerts')[0];
    expect(first.query.get('status')).toBe('new,in_progress');
    expect(first.query.get('limit')).toBe('50');
    expect(mock.to('GET', '/api/alerts/facets')[0].query.get('status')).toBe('new,in_progress');

    const show = screen.queryByRole('button', { name: /^Filtros/ });
    if (show) await user.click(show);
    const panel = screen.getByRole('complementary', { name: 'Filtros de detecções' });
    // Counts come from the facets endpoint; the checkbox is named by the value only.
    const critical = await within(panel).findByRole('checkbox', { name: 'Crítica' });
    expect(critical).toHaveAccessibleDescription('2');
    expect(within(panel).getByRole('checkbox', { name: 'Resolvido' })).toHaveAccessibleDescription('4');
    await user.click(critical);
    await user.click(within(panel).getByRole('checkbox', { name: 'Alta' }));
    await user.click(within(panel).getByRole('checkbox', { name: 'T1059' }));
    await user.click(within(panel).getByRole('checkbox', { name: 'rule-1' }));

    const search = screen.getByRole('search', { name: 'Buscar nas detecções' });
    await user.type(within(search).getByLabelText('Texto'), 'curl');
    await user.click(within(search).getByRole('button', { name: 'Buscar' }));

    await vi.waitFor(() => expect(mock.to('GET', '/api/alerts').at(-1)!.query.get('q')).toBe('curl'));
    const last = mock.to('GET', '/api/alerts').at(-1)!;
    expect(last.query.get('status')).toBe('new,in_progress');
    expect(last.query.get('severity')).toBe('critical,high');
    expect(last.query.get('mitre')).toBe('T1059');
    expect(last.query.get('policy_id')).toBe('rule-1');
    expect(last.query.has('cursor')).toBe(false);
    const lastFacets = mock.to('GET', '/api/alerts/facets').at(-1)!;
    expect(Object.fromEntries(lastFacets.query)).toEqual(Object.fromEntries(Array.from(last.query.entries()).filter(([k]) => !['limit', 'sort'].includes(k))));

    // Every filter in force is a removable chip.
    const chips = screen.getByRole('list', { name: 'Filtros aplicados' });
    await user.click(within(chips).getByRole('button', { name: 'Remover filtro MITRE: T1059' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/alerts').at(-1)!.query.has('mitre')).toBe(false));
  });

  it('hides the informational detections by default, says how many, and lists them on request', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)] }, {})],
      ['GET', '/api/alerts/facets', facets({ severity: [{ value: 'high', count: 1 }, { value: 'informational', count: 12 }] })],
    ]);
    renderApp('/alerts');
    expect(await screen.findByRole('link', { name: 'Alerta 1' })).toBeInTheDocument();
    // No severity chosen: every severity but the informational one is asked for.
    expect(mock.to('GET', '/api/alerts')[0].query.get('severity')).toBe('critical,high,medium,low,unknown');
    const chips = await screen.findByRole('list', { name: 'Filtros aplicados' });
    const hidden = await within(chips).findByRole('button', { name: 'Remover filtro Informativas ocultas (12)' });

    // Removing the chip lists them too (no severity filter at all), and the URL keeps it (info=1).
    await user.click(hidden);
    await vi.waitFor(() => expect(mock.to('GET', '/api/alerts').at(-1)!.query.has('severity')).toBe(false));
    expect(within(screen.getByRole('list', { name: 'Filtros aplicados' })).getByText('Com informativas')).toBeInTheDocument();
    cleanup();

    // A link that names severities is honoured as given, informational included.
    const again = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts?severity=informational');
    expect(await screen.findByRole('link', { name: 'Alerta 1' })).toBeInTheDocument();
    expect(again.to('GET', '/api/alerts')[0].query.get('severity')).toBe('informational');
  });

  it('the queue shows the rule confidence only where a rule gives one (rows stay one severity tall)', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/alerts',
        listRoute(
          {
            '': [
              alertFixture(1),
              alertFixture(2, { summary: { pid: 7, behavior: { mode: 'alert', rule_version: '2', rule_title: 'x', confidence: 'medium', chain: null } } }),
            ],
          },
          {},
        ),
      ],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts');
    const plain = (await screen.findByRole('link', { name: 'Alerta 1' })).closest('tr') as HTMLElement;
    expect(within(plain).queryByText(/confiança/)).not.toBeInTheDocument();
    const ruled = screen.getByRole('link', { name: 'Alerta 2' }).closest('tr') as HTMLElement;
    expect(within(ruled).getByText('confiança Média')).toBeInTheDocument();
  });

  it('rows stay one line: the host truncates with its full name kept, extra MITRE codes open on request', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1, { hostname: 'srv-aplicacao-financeira-producao-03.corp', mitre: ['T1059.004', 'T1105', 'T1071'] })] }, {})],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts');
    const row = (await screen.findByRole('link', { name: 'Alerta 1' })).closest('tr') as HTMLElement;
    expect(within(row).getByRole('link', { name: 'srv-aplicacao-financeira-producao-03.corp' })).toHaveAttribute(
      'title',
      'srv-aplicacao-financeira-producao-03.corp',
    );
    expect(within(row).getByText('T1059.004')).toBeInTheDocument();
    expect(within(row).queryByText(/T1105/)).not.toBeInTheDocument();
    await user.click(within(row).getByRole('button', { name: 'Mostrar mais 2 técnicas: T1105, T1071' }));
    expect(within(row).getByText('T1059.004, T1105, T1071')).toBeInTheDocument();
    expect(row).not.toHaveClass('row-current'); // the click did not open the preview
  });

  it('back from a detection, the queue keeps its filters and puts the focus on the row that was opened', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1), alertFixture(2), alertFixture(3)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
      ['GET', '/api/alerts/a2', () => json(200, { ...alertFixture(2), notes: [], history: [], raw: {}, context: null, case_id: null })],
    ]);
    renderApp('/alerts?status=new&severity=critical');
    await user.click(await screen.findByRole('link', { name: 'Alerta 2' }));
    expect(await screen.findByRole('heading', { name: 'Alerta 2' })).toBeInTheDocument();
    await user.click(screen.getByRole('link', { name: 'Voltar' }));
    const link = await screen.findByRole('link', { name: 'Alerta 2' });
    await vi.waitFor(() => expect(link).toHaveFocus());
    const last = mock.to('GET', '/api/alerts').at(-1)!;
    expect([last.query.get('status'), last.query.get('severity')]).toEqual(['new', 'critical']);
  });

  it('the histogram narrows the period and statuses can all be shown', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts?status=');
    await screen.findByRole('link', { name: 'Alerta 1' });
    expect(mock.to('GET', '/api/alerts')[0].query.has('status')).toBe(false);
    await user.click(screen.getByText(/Tendência de detecções/));
    const bar = await screen.findByRole('button', { name: /3 detecções \(2 crítica, 1 alta\)\. Filtrar este período/ });
    await user.click(bar);
    await vi.waitFor(() => expect(mock.to('GET', '/api/alerts').at(-1)!.query.get('from')).toBe('2026-10-21T00:00:00.000Z'));
    expect(mock.to('GET', '/api/alerts').at(-1)!.query.get('to')).toBe('2026-10-22T00:00:00.000Z');
    // An empty bucket is not a button.
    expect(screen.queryAllByRole('button', { name: /0 detecções/ })).toHaveLength(0);
  });

  it('pages with the opaque cursor', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)], c2: [alertFixture(2)] }, { '': 'c2' })],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    await user.click(screen.getByRole('button', { name: 'Próxima' }));
    expect(await screen.findByRole('link', { name: 'Alerta 2' })).toBeInTheDocument();
    expect(mock.to('GET', '/api/alerts').at(-1)!.query.get('cursor')).toBe('c2');
    expect(screen.getByRole('button', { name: 'Próxima' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Anterior' }));
    expect(await screen.findByRole('link', { name: 'Alerta 1' })).toBeInTheDocument();
  });

  it('bulk status change: closing requires a resolution', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1), alertFixture(2), alertFixture(3)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
      ['POST', '/api/alerts/bulk', () => json(200, { updated: 2 })],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    await user.click(screen.getByRole('checkbox', { name: 'Selecionar detecção Alerta 1' }));
    await user.click(screen.getByRole('checkbox', { name: 'Selecionar detecção Alerta 3' }));

    const group = screen.getByRole('group', { name: 'Ações para as detecções selecionadas' });
    expect(within(group).getByText('2 selecionadas')).toBeInTheDocument();
    const bar = within(group).getByRole('form', { name: 'Alterar status das detecções selecionadas' });
    await user.selectOptions(within(bar).getByLabelText('Novo status'), 'false_positive');
    const apply = within(bar).getByRole('button', { name: 'Aplicar aos selecionados' });
    expect(apply).toBeDisabled();
    await user.type(within(bar).getByLabelText('Resolução (obrigatória para encerrar)'), 'Teste autorizado do time vermelho');
    await user.click(apply);
    // Closing several at once is confirmed first, with the status and the resolution in view.
    const confirm = await screen.findByRole('dialog', { name: 'Encerrar 2 detecções?' });
    expect(mock.to('POST', '/api/alerts/bulk')).toHaveLength(0);
    expect(within(confirm).getByText('Teste autorizado do time vermelho')).toBeInTheDocument();
    await user.click(within(confirm).getByRole('button', { name: 'Encerrar 2 detecções' }));
    expect(await screen.findByText('2 detecções atualizadas.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/alerts/bulk')[0].body).toEqual({
      ids: ['a1', 'a3'],
      status: 'false_positive',
      resolution: 'Teste autorizado do time vermelho',
    });
    // The list and the counts are reloaded and the selection cleared.
    expect(mock.to('GET', '/api/alerts').length).toBeGreaterThanOrEqual(2);
    expect(mock.to('GET', '/api/alerts/facets').length).toBeGreaterThanOrEqual(2);
    expect(screen.queryByRole('form', { name: 'Alterar status das detecções selecionadas' })).not.toBeInTheDocument();
  });

  it('bulk: assigns the selected detections with one click on the person and links them to a case', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1), alertFixture(2), alertFixture(3)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
      ['POST', '/api/alerts/bulk', () => json(200, { updated: 2 })],
      ['GET', '/api/triage/assignees', () => json(200, { items: [{ id: 'u-marina', name: 'Marina Ribeiro' }], next_offset: null })],
      ['GET', '/api/cases', () => json(200, { items: [{ id: 'c1', title: 'Campanha financeira' }], next_cursor: null })],
      ['POST', '/api/cases/c1/alerts', () => json(200, { id: 'c1', title: 'Campanha financeira' })],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    const pick = async () => {
      await user.click(screen.getByRole('checkbox', { name: 'Selecionar detecção Alerta 1' }));
      await user.click(screen.getByRole('checkbox', { name: 'Selecionar detecção Alerta 3' }));
      return screen.getByRole('group', { name: 'Ações para as detecções selecionadas' });
    };

    // Assign: selection, "Atribuir…", the person.
    await user.click(within(await pick()).getByRole('button', { name: 'Atribuir…' }));
    const assign = await screen.findByRole('dialog', { name: 'Atribuir 2 detecções' });
    await user.click(await within(assign).findByRole('button', { name: 'Marina Ribeiro' }));
    expect(await screen.findByText('2 detecções atribuídas a Marina Ribeiro.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/alerts/bulk')[0].body).toEqual({ ids: ['a1', 'a3'], assignee_id: 'u-marina' });
    // Done: the selection is cleared and the list reloaded.
    await vi.waitFor(() =>
      expect(screen.queryByRole('group', { name: 'Ações para as detecções selecionadas' })).not.toBeInTheDocument(),
    );

    // Remove the assignee of the selection.
    await user.click(within(await pick()).getByRole('button', { name: 'Atribuir…' }));
    await user.click(within(await screen.findByRole('dialog', { name: 'Atribuir 2 detecções' })).getByRole('button', { name: 'Remover atribuição' }));
    expect(await screen.findByText('Atribuição removida de 2 detecções.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/alerts/bulk')[1].body).toEqual({ ids: ['a1', 'a3'], unassign: true });
    await vi.waitFor(() =>
      expect(screen.queryByRole('group', { name: 'Ações para as detecções selecionadas' })).not.toBeInTheDocument(),
    );

    // Link to a case: the search inside the dialog must not submit the status form behind it.
    await user.click(within(await pick()).getByRole('button', { name: 'Vincular a caso' }));
    const link = await screen.findByRole('dialog', { name: 'Vincular 2 detecções a um caso' });
    await user.type(within(link).getByRole('searchbox'), 'Campanha{Enter}');
    await user.click(await within(link).findByRole('button', { name: 'Vincular' }));
    expect(await screen.findByText('2 detecções vinculadas ao caso “Campanha financeira”.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/cases/c1/alerts')[0].body).toEqual({ alert_ids: ['a1', 'a3'] });
    expect(mock.to('POST', '/api/alerts/bulk')).toHaveLength(2);
  });

  it('the view tab says the status: no chip repeats it, and the critical tile filters and says when it is the filter', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)] }, {})],
      ['GET', '/api/alerts/facets', () => json(200, { total: 1, critical_unassigned: 1, facets: { severity: [], status: [], source: [], mitre: [], device: [], policy: [] }, histogram: { bucket: 'day', from: '', to: '', items: [] } })],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    expect(screen.getByRole('button', { name: 'Abertas' })).toHaveAttribute('aria-pressed', 'true');
    expect(screen.queryByText(/^Status: /)).not.toBeInTheDocument();
    expect(screen.queryByText('Nenhum filtro aplicado.')).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Minhas' }));
    expect(screen.queryByText('Atribuídas a mim')).not.toBeInTheDocument();
    // The summary's tile offers the filter (in red while there are any); once that filter is on, it says so.
    const tile = await screen.findByRole('button', { name: /Críticas sem responsável/ });
    expect(tile).toHaveTextContent('1');
    expect(tile).toHaveAttribute('aria-pressed', 'false');
    await user.click(tile);
    await screen.findByText('Severidade: Crítica');
    expect(screen.getByRole('button', { name: /Críticas sem responsável/ })).toHaveAttribute('aria-pressed', 'true');
  });

  it('viewers get no selection or bulk controls', async () => {
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    expect(screen.queryByRole('checkbox', { name: /Selecionar/ })).not.toBeInTheDocument();
  });

  it('shows the error state with a retry, and the queue still works without the counts', async () => {
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/alerts', () => json(503, { error: { code: 'unavailable', message: 'clickhouse down' } })],
      ['GET', '/api/alerts/facets', () => json(503, { error: { code: 'unavailable', message: 'down' } })],
    ]);
    renderApp('/alerts');
    const alerts = await screen.findAllByRole('alert');
    const box = alerts.find((a) => within(a).queryByRole('button', { name: 'Tentar de novo' }));
    expect(box).toHaveTextContent(/indisponível/);
  });

  it('previews a detection in the side panel with pivots and quick triage', async () => {
    const user = userEvent.setup();
    let detail = { ...alertFixture(1), summary: { ...alertFixture(1).summary, sha256: 'ab'.repeat(32) }, notes: [], history: [], raw: {} };
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1), alertFixture(2)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
      ['GET', '/api/alerts/a1', () => json(200, detail)],
      ['GET', '/api/alerts/a2', () => json(200, { ...alertFixture(2), notes: [], history: [], raw: {} })],
      [
        'PATCH',
        '/api/alerts/a1',
        (c) => {
          detail = { ...detail, ...(c.body as object) };
          return json(200, detail);
        },
      ],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    await user.click(screen.getByRole('button', { name: 'Pré-visualizar Alerta 1' }));
    const panel = await screen.findByRole('complementary', { name: 'Alerta 1' });
    expect(within(panel).getByRole('heading', { name: 'Alerta 1' })).toHaveFocus();
    expect(await within(panel).findByText('/usr/bin/curl')).toBeInTheDocument();
    expect(within(panel).getByRole('link', { name: 'Abrir página inteira' })).toHaveAttribute('href', '/alerts/a1');
    expect(within(panel).getByRole('link', { name: 'Live Response' })).toHaveAttribute('href', '/devices/d1/live-response');
    expect(within(panel).getByRole('link', { name: 'Árvore de processos' })).toHaveAttribute(
      'href',
      `/devices/d1?tab=processes&pid=4242&at=${encodeURIComponent('2026-10-21T19:00:00Z')}`,
    );
    expect(within(panel).getByRole('link', { name: 'Caçar este hash em toda a frota' })).toHaveAttribute(
      'href',
      `/investigation?tab=ioc&type=sha256&value=${'ab'.repeat(32)}`,
    );

    await user.click(within(panel).getByRole('button', { name: 'Iniciar investigação' }));
    expect(await screen.findByText('Detecção em andamento.')).toBeInTheDocument();
    expect(mock.to('PATCH', '/api/alerts/a1')[0].body).toEqual({ status: 'in_progress' });

    await user.click(within(panel).getByRole('button', { name: 'Falso positivo' }));
    const close = within(panel).getByRole('form', { name: 'Encerrar a detecção' });
    const submit = within(close).getByRole('button', { name: 'Marcar como falso positivo' });
    expect(submit).toBeDisabled();
    await user.type(within(close).getByLabelText('Resolução (outro texto)'), 'Script de backup');
    await user.click(submit);
    await vi.waitFor(() =>
      expect(mock.to('PATCH', '/api/alerts/a1')[1].body).toEqual({ status: 'false_positive', resolution: 'Script de backup' }),
    );
    // Closed: the queue moves on to the next detection instead of staying on the closed one.
    expect(await screen.findByRole('complementary', { name: 'Alerta 2' })).toBeInTheDocument();

    await user.keyboard('{Escape}');
    expect(screen.queryByRole('complementary', { name: 'Alerta 2' })).not.toBeInTheDocument();
  });

  it('queue triage in three actions: a classification closes and advances; the bulk bar survives a refresh', async () => {
    const user = userEvent.setup();
    const details: Record<string, object> = {
      a1: { ...alertFixture(1), notes: [], history: [], raw: {} },
      a2: { ...alertFixture(2), notes: [], history: [], raw: {} },
    };
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1), alertFixture(2)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
      ['GET', '/api/alerts/a1', () => json(200, details.a1)],
      ['GET', '/api/alerts/a2', () => json(200, details.a2)],
      ['PATCH', '/api/alerts/a1', (c) => json(200, { ...details.a1, ...(c.body as object) })],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });

    // 1: the row's preview; 2: the closing status; 3: the classification.
    await user.click(screen.getByRole('button', { name: 'Pré-visualizar Alerta 1' }));
    const panel = await screen.findByRole('complementary', { name: 'Alerta 1' });
    await user.click(await within(panel).findByRole('button', { name: 'Falso positivo' }));
    await user.click(within(panel).getByRole('button', { name: 'Falso positivo: a regra precisa de ajuste' }));
    await vi.waitFor(() =>
      expect(mock.to('PATCH', '/api/alerts/a1')[0].body).toEqual({
        status: 'false_positive',
        resolution: 'Falso positivo: a regra precisa de ajuste',
      }),
    );
    expect(await screen.findByText('Detecção encerrada.')).toBeInTheDocument();
    expect(await screen.findByRole('complementary', { name: 'Alerta 2' })).toBeInTheDocument();
    await user.keyboard('{Escape}');

    // What was chosen in the bulk bar is still there after the list reloads in the background.
    await user.click(screen.getByRole('checkbox', { name: 'Selecionar detecção Alerta 2' }));
    const bar = screen.getByRole('form', { name: 'Alterar status das detecções selecionadas' });
    await user.selectOptions(within(bar).getByLabelText('Novo status'), 'resolved');
    await user.type(within(bar).getByLabelText('Resolução (obrigatória para encerrar)'), 'Host remediado');
    const before = mock.to('GET', '/api/alerts').length;
    await user.click(screen.getByRole('button', { name: 'Atualizar' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/alerts').length).toBeGreaterThan(before));
    const after = screen.getByRole('form', { name: 'Alterar status das detecções selecionadas' });
    expect(within(after).getByLabelText('Novo status')).toHaveValue('resolved');
    expect(within(after).getByLabelText('Resolução (obrigatória para encerrar)')).toHaveValue('Host remediado');
  });

  it('preview: assigns with a click on the person, isolates with the reason filled in, and a new case keeps the queue', async () => {
    const user = userEvent.setup();
    let detail: Record<string, unknown> = { ...alertFixture(1), notes: [], history: [], raw: {} };
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
      ['GET', '/api/alerts/a1', () => json(200, detail)],
      [
        'PATCH',
        '/api/alerts/a1',
        (c) => {
          detail = { ...detail, ...(c.body as object) };
          return json(200, detail);
        },
      ],
      ['GET', '/api/devices/d1', () => json(200, deviceFixture())],
      ['POST', '/api/devices/d1/actions', () => json(201, { id: 'act1' })],
      [
        'GET',
        '/api/triage/assignees',
        () => json(200, { items: [{ id: 'u-marina', name: 'Marina Ribeiro' }, { id: 'u-rafael', name: 'Rafael Costa' }], next_offset: null }),
      ],
      [
        'POST',
        '/api/cases',
        () => {
          detail = { ...detail, case_id: 'c1' };
          return json(201, { id: 'c1', title: 'Alerta 1' });
        },
      ],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    await user.click(screen.getByRole('button', { name: 'Pré-visualizar Alerta 1' }));
    const panel = await screen.findByRole('complementary', { name: 'Alerta 1' });

    // Assign: "Atribuir…" and the person; no select, no second confirmation.
    await user.click(await within(panel).findByRole('button', { name: 'Atribuir…' }));
    const assign = await screen.findByRole('dialog', { name: 'Atribuir detecção' });
    await user.click(await within(assign).findByRole('button', { name: 'Marina Ribeiro' }));
    await vi.waitFor(() => expect(mock.to('PATCH', '/api/alerts/a1')[0].body).toEqual({ assignee_id: 'u-marina' }));
    expect(await screen.findByText('Detecção atribuída a Marina Ribeiro.')).toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: 'Atribuir detecção' })).not.toBeInTheDocument();

    // Isolate from the queue: the reason already names the detection.
    const host = await within(panel).findByRole('region', { name: 'Resposta no host' });
    await user.click(await within(host).findByRole('button', { name: 'Isolar host' }));
    const isolate = await screen.findByRole('dialog', { name: 'Isolar web-01 da rede?' });
    expect(within(isolate).getByLabelText('Motivo (fica na auditoria)')).toHaveValue('Detecção: Alerta 1');
    await user.click(within(isolate).getByRole('button', { name: 'Isolar' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(1));
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toMatchObject({ kind: 'Isolation', payload: { enabled: true } });

    // A new case: the analyst stays on the queue and the toast offers the case.
    await user.click(within(panel).getByRole('button', { name: 'Criar caso' }));
    const create = await screen.findByRole('dialog', { name: 'Criar caso' });
    await user.click(within(create).getByRole('button', { name: 'Criar caso' }));
    expect(await screen.findByText('Caso criado.')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Abrir caso' })).toBeInTheDocument();
    expect(screen.getByRole('complementary', { name: 'Alerta 1' })).toBeInTheDocument();
    expect(await within(panel).findByRole('link', { name: 'Abrir caso' })).toHaveAttribute('href', expect.stringContaining('c1'));
  });

  it('detail: closing needs a resolution and notes are posted', async () => {
    const user = userEvent.setup();
    let detail = {
      ...alertFixture(7, { status: 'in_progress' }),
      notes: [{ id: 'n1', author: 'bruno@acme', body: 'Primeira nota', created_at: '2026-10-21T19:30:00Z' }],
      history: [{ actor: 'user:u-9', change: { status: ['new', 'in_progress'] }, at: '2026-10-21T19:10:00Z' }],
      raw: { alert_id: 'ext-7', rule: 'curl-to-ip' },
    };
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a7', () => json(200, detail)],
      [
        'PATCH',
        '/api/alerts/a7',
        (c) => {
          const body = c.body as { assignee_id?: string | null; unassign?: boolean };
          if ('assignee_id' in body) detail = { ...detail, assignee_id: body.unassign ? null : (body.assignee_id ?? null) };
          return json(200, detail);
        },
      ],
      ['POST', '/api/alerts/a7/notes', () => json(201, { id: 'n2', body: 'ok' })],
    ]);
    renderApp('/alerts/a7');
    expect(await screen.findByRole('heading', { name: 'Alerta 7' })).toBeInTheDocument();
    expect(screen.getByText('/usr/bin/curl')).toBeInTheDocument();
    expect(screen.getByText('Primeira nota')).toBeInTheDocument();
    expect(screen.getByText('bruno@acme')).toBeInTheDocument();
    expect(screen.getByText(/status: Novo → Em andamento/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Eventos relacionados' })).toHaveAttribute(
      'href',
      '/investigation/events/ev-7/related',
    );
    expect(screen.getByRole('link', { name: 'Árvore de processos' })).toHaveAttribute(
      'href',
      `/devices/d1?tab=processes&pid=4242&at=${encodeURIComponent('2026-10-21T19:00:00Z')}`,
    );
    // investigating is the one primary action, and it opens the tab
    expect(screen.getByRole('button', { name: /Retomar investigação|Investigar/ })).toHaveClass('btn-primary');
    // the pivots are behind "Mais"; the case is one "Caso" button with both choices
    const more = screen.getByText('Mais').closest('details')!;
    expect(within(more).getByRole('link', { name: 'Árvore de processos' })).toBeInTheDocument();
    const caseMenu = screen.getByText('Caso').closest('details')!;
    expect(within(caseMenu).getByRole('button', { name: 'Criar caso com esta detecção…' })).toBeInTheDocument();
    expect(within(caseMenu).getByRole('button', { name: 'Vincular a um caso existente…' })).toBeInTheDocument();
    // triage of the detection before what can be done on the host
    const regions = screen.getAllByRole('region').map((r) => r.getAttribute('aria-label') ?? r.querySelector('h2, h3')?.textContent);
    expect(regions.indexOf('Triagem')).toBeLessThan(regions.indexOf('Resposta no dispositivo'));

    const status = screen.getByRole('form', { name: 'Status da detecção' });
    await user.selectOptions(within(status).getByLabelText('Status'), 'resolved');
    expect(within(status).getByRole('button', { name: 'Salvar status' })).toBeDisabled();
    await user.type(within(status).getByLabelText('Resolução (obrigatória ao encerrar)'), 'Bloqueado no firewall');
    await user.click(within(status).getByRole('button', { name: 'Salvar status' }));
    expect(await screen.findByText('Status da detecção atualizado.')).toBeInTheDocument();
    expect(mock.to('PATCH', '/api/alerts/a7')[0].body).toEqual({ status: 'resolved', resolution: 'Bloqueado no firewall' });

    await user.click(screen.getByRole('button', { name: 'Atribuir a mim' }));
    expect(mock.to('PATCH', '/api/alerts/a7')[1].body).toEqual({ assignee_id: '11111111-1111-4111-8111-111111111111' });
    const unassign = screen.getByRole('button', { name: 'Remover atribuição' });
    await vi.waitFor(() => expect(unassign).toBeEnabled());
    await user.click(unassign);
    expect(mock.to('PATCH', '/api/alerts/a7')[2].body).toEqual({ assignee_id: null, unassign: true });

    const notes = screen.getByRole('form', { name: 'Adicionar nota' });
    await user.type(within(notes).getByLabelText('Nova nota'), 'Host isolado preventivamente');
    await user.click(within(notes).getByRole('button', { name: 'Adicionar nota' }));
    expect(mock.to('POST', '/api/alerts/a7/notes')[0].body).toEqual({ body: 'Host isolado preventivamente' });
  });

  it('detail: "Origem da detecção" with the platform verdict; only admins get "Bloquear este hash"', async () => {
    const sha = 'f'.repeat(64);
    const origin = {
      threat_source: 'blocklist',
      threat_type: 'malware',
      rule_id: `sha256:${sha}`,
      reputation_score: '0',
      reputation_origin: 'policy',
      engine_generation: '1792300000',
      scan_type: 'on_access',
    };
    const detail = {
      ...alertFixture(8, {
        id: 'a1b2c3d4-0000-4000-8000-000000000008',
        title: 'Malware: Blocked by Administrator',
        summary: { exe: '/tmp/x', sha256: sha, threat_name: 'Blocked by Administrator', ...origin },
      }),
      notes: [],
      history: [],
      raw: {},
      reputation: {
        origin,
        silent: false,
        sha256: sha,
        current: { status: 'unknown', score: -1, name: null, category: 'unknown', suppression: 'none', ttl: 300, source: 'none', band: 'unknown' },
        entry: null,
      },
    };
    const routes = (role: 'admin' | 'analyst'): Route[] => [
      ...sessionRoutes(role),
      ['GET', '/api/alerts/a1b2c3d4-0000-4000-8000-000000000008', () => json(200, detail)],
      ['GET', '/api/users', () => json(200, { items: [], total: 0, limit: 200, offset: 0 })],
    ];
    installFetch(routes('admin'));
    const { unmount } = renderApp('/alerts/a1b2c3d4-0000-4000-8000-000000000008');
    const card = await screen.findByRole('region', { name: 'Origem da detecção' });
    expect(within(card).getByText('Bloqueado pelo administrador')).toBeInTheDocument();
    expect(within(card).getByText('Malware')).toBeInTheDocument();
    expect(within(card).getByText('0 · Malware')).toBeInTheDocument();
    expect(within(card).getByText('Política local')).toBeInTheDocument();
    expect(within(card).getByText('No acesso')).toBeInTheDocument();
    expect(within(card).getByText(`sha256:${sha}`)).toBeInTheDocument();
    expect(within(card).getByText(/Sem opinião: nota -1/)).toBeInTheDocument();
    expect(within(card).getByRole('link', { name: 'Ver a reputação deste hash' })).toHaveAttribute('href', `/reputation?sha256=${sha}`);
    const block = screen.getByRole('link', { name: /^Bloquear este hash/ });
    const href = new URL(block.getAttribute('href') ?? '', 'https://console.test');
    expect(href.pathname).toBe('/reputation');
    expect(Object.fromEntries(href.searchParams)).toEqual({
      new: 'block',
      sha256: sha,
      name: 'Blocked by Administrator',
      comment: 'Detecção a1b2c3d4',
    });
    unmount();

    installFetch(routes('analyst'));
    renderApp('/alerts/a1b2c3d4-0000-4000-8000-000000000008');
    expect(await screen.findByRole('region', { name: 'Origem da detecção' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /^Bloquear este hash/ })).toBeNull();
  });

  it('detail: no block shortcut when the hash already has a live entry; no origin card without origin or hash', async () => {
    const sha = 'e'.repeat(64);
    const withEntry = {
      ...alertFixture(9, { summary: { sha256: sha } }),
      notes: [],
      history: [],
      raw: {},
      reputation: {
        origin: {},
        sha256: sha,
        current: { status: 'known', score: 0, name: 'Blocked by Administrator', category: 'malware', suppression: 'none', ttl: 300, source: 'hash_list' },
        entry: {
          id: 'h1', sha256: sha, list: 'block', score: 0, name: null, comment: 'INC-1', state: 'active', effective: true, expired: false,
          expires_at: null, created_by: { id: 'u2', username: 'bruno' }, created_at: '2026-10-21T18:00:00Z', updated_at: null,
          approved_by: null, approved_at: null, rejected_by: null, rejected_at: null, reject_reason: null, removed_by: null, removed_at: null,
        },
      },
    };
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/alerts/a9', () => json(200, withEntry)],
      ['GET', '/api/alerts/a10', () => json(200, { ...alertFixture(10), notes: [], history: [], raw: {} })],
      ['GET', '/api/users', () => json(200, { items: [], total: 0, limit: 200, offset: 0 })],
    ]);
    const { unmount } = renderApp('/alerts/a9');
    const card = await screen.findByRole('region', { name: 'Origem da detecção' });
    expect(within(card).getByText('Origem não informada pelo agente.')).toBeInTheDocument();
    expect(within(card).getByText(/Bloqueio · Ativo por bruno/)).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: /^Bloquear este hash/ })).toBeNull();
    unmount();
    renderApp('/alerts/a10');
    expect(await screen.findByRole('heading', { name: 'Alerta 10' })).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Origem da detecção' })).toBeNull();
  });

  it('detail: a detect-only detection says so and claims no remediation; the breaker alert explains itself', async () => {
    const sha = 'd'.repeat(64);
    const origin = { threat_source: 'reputation', reputation_score: '5', reputation_origin: 'cloud', scan_type: 'on_access' };
    const base = (id: number, title: string, summary: Record<string, unknown>, rep: Record<string, unknown>) => ({
      ...alertFixture(id, { title, summary: { sha256: sha, ...origin, ...summary } }),
      notes: [],
      history: [],
      raw: {},
      reputation: { origin, sha256: sha, current: null, entry: null, silent: false, ...rep },
    });
    installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/alerts/a11',
        () =>
          json(
            200,
            base(11, 'Malware: Linux/Cloud-FP (somente detecção)', { exe: '/usr/bin/curl', detect_only: 'true', detect_only_reason: 'system_path', blocked: 'false' }, {
              detect_only: 'system_path',
              circuit_open: false,
            }),
          ),
      ],
      [
        'GET',
        '/api/alerts/a12',
        () => json(200, base(12, 'Disjuntor de reputação aberto', { kind: 'reputation_circuit_open', result: 'circuit_open' }, { detect_only: null, circuit_open: true })),
      ],
    ]);
    const { unmount } = renderApp('/alerts/a11');
    const card = await screen.findByRole('region', { name: 'Origem da detecção' });
    const note = within(card).getByRole('note');
    expect(note).toHaveTextContent('Somente detecção (caminho de sistema, veredito só da nuvem).');
    expect(note).toHaveTextContent('não matou o processo, não bloqueou o acesso nem pôs o arquivo em quarentena');
    expect(screen.getByRole('heading', { name: 'Malware: Linux/Cloud-FP (somente detecção)' })).toBeInTheDocument();
    unmount();
    renderApp('/alerts/a12');
    const card2 = await screen.findByRole('region', { name: 'Origem da detecção' });
    expect(within(card2).getByRole('note')).toHaveTextContent(/Disjuntor de reputação aberto\..*surto real ou um agentd comprometido/);
  });

  it('detail: the sensor health alert SENSOR-ALERTS-DROPPED shows the counts and the rules', async () => {
    const detail = {
      ...alertFixture(8, {
        title: 'Sensor descartou alertas',
        severity: 'high',
        policy_id: 'SENSOR-ALERTS-DROPPED',
        mitre: [],
        summary: { dropped: '59350', dropped_high: '0', dropped_rules: '59350 PROD-Noisy Container Rule; 7 RULE-X' },
      }),
      notes: [],
      history: [],
      raw: {},
    };
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/alerts/a8', () => json(200, detail)]]);
    renderApp('/alerts/a8');
    expect(await screen.findByRole('heading', { name: 'Sensor descartou alertas', level: 1 })).toBeInTheDocument();
    expect(screen.getByText('Alertas descartados').parentElement).toHaveTextContent('59350');
    expect(screen.getByText('Descartados HIGH/CRITICAL').parentElement).toHaveTextContent('0');
    expect(screen.getByText('59350 PROD-Noisy Container Rule; 7 RULE-X')).toBeInTheDocument();
  });

  it('detail: the self-protection alerts show who stopped the sensor, why it went down and what changed', async () => {
    const stop = {
      ...alertFixture(9, {
        title: 'Sensor parando (systemctl stop ou desligamento)',
        severity: 'high',
        policy_id: 'SENSOR-STOPPING',
        mitre: ['T1562.001'],
        summary: { sender_comm: 'systemd', sender_pid: '1', sender_uid: '0', via_systemd: 'true' },
      }),
      notes: [],
      history: [],
      raw: {},
    };
    const tamper = {
      ...alertFixture(10, {
        title: 'Integridade do agente violada (1 arquivo(s))',
        severity: 'high',
        policy_id: 'SENSOR-TAMPER-INTEGRITY',
        mitre: ['T1562.001'],
        summary: {
          manifest_version: '3.1.0-dev.7',
          deviations: '1',
          deviated_paths: '/opt/sensor-spl/bin/sensor_daemon (modified)',
        },
      }),
      notes: [],
      history: [],
      raw: {},
    };
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a9', () => json(200, stop)],
      ['GET', '/api/alerts/a10', () => json(200, tamper)],
    ]);
    renderApp('/alerts/a9');
    expect(await screen.findByRole('heading', { name: 'Sensor parando (systemctl stop ou desligamento)', level: 1 })).toBeInTheDocument();
    expect(screen.getByText('Quem mandou parar (processo)').parentElement).toHaveTextContent('systemd');
    expect(screen.getByText('Parada pelo systemd').parentElement).toHaveTextContent('true');
    cleanup();
    renderApp('/alerts/a10');
    expect(await screen.findByRole('heading', { name: 'Integridade do agente violada (1 arquivo(s))', level: 1 })).toBeInTheDocument();
    expect(screen.getByText('Versão do manifesto assinado').parentElement).toHaveTextContent('3.1.0-dev.7');
    expect(screen.getByText('/opt/sensor-spl/bin/sensor_daemon (modified)')).toBeInTheDocument();
  });

  it('filters by detection origin (threat_source) from its facet', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)] }, {})],
      ['GET', '/api/alerts/facets', facets({ threat_source: [{ value: 'blocklist', count: 2 }, { value: 'rules', count: 1 }] })],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    const show = screen.queryByRole('button', { name: /^Filtros/ });
    if (show) await user.click(show);
    const panel = screen.getByRole('complementary', { name: 'Filtros de detecções' });
    await user.click(within(panel).getByRole('button', { name: 'Fonte da detecção' }));
    await user.click(await within(panel).findByRole('checkbox', { name: 'Bloqueado pelo administrador' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/alerts').at(-1)!.query.get('threat_source')).toBe('blocklist'));
    expect(mock.to('GET', '/api/alerts/facets').at(-1)!.query.get('threat_source')).toBe('blocklist');
    const chips = screen.getByRole('list', { name: 'Filtros aplicados' });
    expect(within(chips).getByText('Fonte: Bloqueado pelo administrador')).toBeInTheDocument();
  });
});

describe('Detecções: estados e atualização', () => {
  it('shows a skeleton while loading, then the table', async () => {
    let release: (r: Response) => void = () => undefined;
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/alerts', () => new Promise<Response>((resolve) => (release = resolve))],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts');
    expect(await screen.findByText('Carregando as detecções…')).toBeInTheDocument();
    release(json(200, { items: [alertFixture(1)], next_cursor: null }));
    expect(await screen.findByRole('table', { name: 'Lista de detecções' })).toBeInTheDocument();
    expect(screen.queryByText('Carregando as detecções…')).not.toBeInTheDocument();
  });

  it('a role the server refuses gets an explanation, not a broken page', async () => {
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/alerts', () => json(403, { error: { code: 'forbidden', message: 'role' } })],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts');
    expect(await screen.findByText('Sem permissão para ver isto')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Tentar de novo' })).not.toBeInTheDocument();
  });

  it('refreshes by itself every 30 s while visible; the analyst can pause it (remembered)', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const mock = installFetch([
        ...sessionRoutes('viewer'),
        ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)] }, {})],
        ['GET', '/api/alerts/facets', facets()],
      ]);
      renderApp('/alerts');
      await screen.findByRole('table', { name: 'Lista de detecções' });
      expect(screen.getByText(/Atualizado às/)).toBeInTheDocument();
      const before = mock.to('GET', '/api/alerts').length;
      await vi.advanceTimersByTimeAsync(30_000);
      await vi.waitFor(() => expect(mock.to('GET', '/api/alerts').length).toBe(before + 1));
      const toggle = screen.getByRole('button', { name: 'Atualização automática' });
      expect(toggle).toHaveAttribute('aria-pressed', 'true');
      await user.click(toggle);
      expect(toggle).toHaveAttribute('aria-pressed', 'false');
      expect(window.localStorage.getItem('openedr.alerts.autorefresh')).toBe('off');
      const paused = mock.to('GET', '/api/alerts').length;
      await vi.advanceTimersByTimeAsync(90_000);
      expect(mock.to('GET', '/api/alerts').length).toBe(paused);
    } finally {
      vi.useRealTimers();
      window.localStorage.clear();
    }
  });

  it('the filter column can be hidden to give the list room, and comes back', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
    ]);
    renderApp('/alerts?status=new&severity=critical');
    await screen.findByRole('table', { name: 'Lista de detecções' });
    await user.click(screen.getByRole('button', { name: 'Filtros (1)' }));
    await user.click(screen.getByRole('button', { name: 'Ocultar os filtros' }));
    expect(screen.queryByRole('complementary', { name: 'Filtros de detecções' })).not.toBeInTheDocument();
    // The filters in force stay visible as chips.
    expect(within(screen.getByRole('list', { name: 'Filtros aplicados' })).getByText('Severidade: Crítica')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Filtros (1)' }));
    expect(screen.getByRole('complementary', { name: 'Filtros de detecções' })).toBeInTheDocument();
    window.localStorage.clear();
  });
});

describe('Detecções: padrões de triagem', () => {
  const detail = (n: number) => ({ ...alertFixture(n), notes: [], history: [], raw: {} });

  it('closes with a one-click classification, still editable, and offers the response steps in context', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/alerts/a1', () => json(200, detail(1))],
      ['PATCH', '/api/alerts/a1', () => json(200, detail(1))],
      ['GET', '/api/devices/d1', () => json(200, deviceFixture())],
      ['POST', '/api/devices/d1/actions', () => json(201, { id: 'x', state: 'queued', result: {} })],
    ]);
    renderApp('/alerts/a1');
    expect(await screen.findByRole('heading', { name: 'O que aconteceu' })).toBeInTheDocument();
    const steps = screen.getByRole('region', { name: 'Resposta no dispositivo' });
    await user.click(await within(steps).findByRole('button', { name: 'Varredura agora' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Iniciar varredura' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(1));
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toMatchObject({ kind: 'ScanNow' });
    expect(within(steps).getByRole('button', { name: 'Isolar host' })).toBeInTheDocument();

    const status = screen.getByRole('form', { name: 'Status da detecção' });
    await user.selectOptions(within(status).getByLabelText('Status'), 'false_positive');
    await user.click(within(status).getByRole('button', { name: 'Falso positivo: comportamento legítimo' }));
    expect(within(status).getByLabelText('Resolução (obrigatória ao encerrar)')).toHaveValue('Falso positivo: comportamento legítimo');
    await user.click(within(status).getByRole('button', { name: 'Salvar status' }));
    await vi.waitFor(() => expect(mock.to('PATCH', '/api/alerts/a1')).toHaveLength(1));
    expect(mock.to('PATCH', '/api/alerts/a1')[0].body).toEqual({
      status: 'false_positive',
      resolution: 'Falso positivo: comportamento legítimo',
    });
  });

  it('steps through the queue from the preview with the arrows and j/k', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('viewer'),
      ['GET', '/api/alerts', listRoute({ '': [alertFixture(1), alertFixture(2)] }, {})],
      ['GET', '/api/alerts/facets', facets()],
      ['GET', '/api/alerts/a1', () => json(200, detail(1))],
      ['GET', '/api/alerts/a2', () => json(200, detail(2))],
    ]);
    renderApp('/alerts?det=a1');
    const panel = await screen.findByRole('complementary', { name: 'Alerta 1' });
    expect(within(panel).getByRole('button', { name: 'Detecção anterior (k)' })).toBeDisabled();
    await user.click(within(panel).getByRole('button', { name: 'Próxima detecção (j)' }));
    expect(await screen.findByRole('complementary', { name: 'Alerta 2' })).toBeInTheDocument();
    await user.keyboard('k');
    expect(await screen.findByRole('complementary', { name: 'Alerta 1' })).toBeInTheDocument();
  });
});
