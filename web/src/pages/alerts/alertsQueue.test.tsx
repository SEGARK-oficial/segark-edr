import { cleanup, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { axisLabels, niceScale } from '../../components/charts';
import { alertFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type MockCall } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { queueTimeText } from './AlertsPage';

function listRoute(items: ReturnType<typeof alertFixture>[]) {
  return () => json(200, { items, next_cursor: null });
}

const FACETS = {
  total: 42,
  devices_total: 5,
  critical_unassigned: 0,
  facets: {
    severity: [
      { value: 'critical', count: 2 },
      { value: 'high', count: 40 },
    ],
    status: [
      { value: 'new', count: 30 },
      { value: 'in_progress', count: 2 },
    ],
    source: [],
    mitre: [],
    device: [],
    policy: [],
  },
  histogram: {
    bucket: 'hour',
    from: '2026-11-28T00:00:00Z',
    to: '2026-11-28T02:00:00Z',
    items: [
      { ts: '2026-11-28T00:00:00Z', counts: { high: 4 } },
      { ts: '2026-11-28T01:00:00Z', counts: { high: 6, critical: 1 } },
    ],
  },
};
const facets = () => json(200, FACETS);
const detail = (n: number) => ({ ...alertFixture(n), notes: [], history: [], raw: {}, context: null, case_id: null });
const deletionSettings = () => json(200, { retention_days: 90 });

describe('Detecções: ordem, resumo e exclusão', () => {
  it('lists the newest first by default and keeps another order in the URL', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute([alertFixture(1)])],
      ['GET', '/api/alerts/facets', facets],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    expect(mock.to('GET', '/api/alerts')[0].query.get('sort')).toBe('recent');
    const order = screen.getByRole('combobox', { name: 'Ordenar' });
    expect(order).toHaveValue('recent');
    await user.selectOptions(order, 'priority');
    await vi.waitFor(() => expect(mock.to('GET', '/api/alerts').at(-1)?.query.get('sort')).toBe('priority'));
  });

  it('opens with the summary and the trend first, and the summary can be hidden', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute([alertFixture(1)])],
      ['GET', '/api/alerts/facets', facets],
    ]);
    renderApp('/alerts');
    const summary = await screen.findByRole('region', { name: 'Resumo das detecções' });
    await within(summary).findByText('42');
    expect(within(summary).getByText('Dispositivos afetados').previousSibling).toHaveTextContent('5');
    expect(within(summary).getByRole('button', { name: /Novas/ })).toHaveTextContent('30');
    expect(within(summary).getByRole('group', { name: /Detecções por período e severidade: 11 no total/ })).toBeInTheDocument();
    expect(within(summary).getByRole('link', { name: /Alta\s+40/ })).toHaveAttribute('href', expect.stringContaining('severity=high'));
    await user.click(screen.getByRole('button', { name: 'Ocultar resumo' }));
    expect(screen.queryByRole('region', { name: 'Resumo das detecções' })).not.toBeInTheDocument();
  });

  it('an administrator deletes from the preview, which moves on to the next detection', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/alerts', listRoute([alertFixture(1), alertFixture(2)])],
      ['GET', '/api/alerts/facets', facets],
      ['GET', '/api/alerts/a1', () => json(200, detail(1))],
      ['GET', '/api/alerts/a2', () => json(200, detail(2))],
      ['GET', '/api/deletion-settings', deletionSettings],
      [
        'POST',
        '/api/alerts/a1/delete',
        () => json(200, { state: 'deleted', kind: 'alert', id: 'a1', revoked: false, purge_at: '2027-02-26T00:00:00Z', case_deleted: false }),
      ],
    ]);
    renderApp('/alerts?det=a1');
    const panel = await screen.findByRole('complementary', { name: 'Alerta 1' });
    await user.click(await within(panel).findByRole('button', { name: 'Excluir' }));
    const dialog = await screen.findByRole('dialog', { name: 'Excluir esta detecção?' });
    await user.type(within(dialog).getByRole('textbox'), 'duplicada do teste');
    await user.click(within(dialog).getByRole('button', { name: 'Excluir' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/alerts/a1/delete')).toHaveLength(1));
    expect((mock.to('POST', '/api/alerts/a1/delete')[0] as MockCall).body).toEqual({ reason: 'duplicada do teste' });
    expect(await screen.findByRole('complementary', { name: 'Alerta 2' })).toBeInTheDocument();
    expect(await screen.findByText(/Detecção excluída\. Dá para restaurar em Excluídos por 90 dias/)).toBeInTheDocument();
  });

  it('deletes a selection in one request, and only an administrator sees it', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/alerts', listRoute([alertFixture(1), alertFixture(2), alertFixture(3)])],
      ['GET', '/api/alerts/facets', facets],
      ['GET', '/api/deletion-settings', deletionSettings],
      [
        'POST',
        '/api/alerts/bulk-delete',
        () => json(200, { deleted: 2, ids: ['a1', 'a2'], not_found: [], revoked: 0, cases_deleted: 1, purge_at: '2027-02-26T00:00:00Z' }),
      ],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    await user.click(screen.getByRole('checkbox', { name: 'Selecionar detecção Alerta 1' }));
    await user.click(screen.getByRole('checkbox', { name: 'Selecionar detecção Alerta 2' }));
    const bar = screen.getByRole('group', { name: 'Ações para as detecções selecionadas' });
    await user.click(await within(bar).findByRole('button', { name: 'Excluir 2' }));
    const dialog = await screen.findByRole('dialog', { name: 'Excluir 2 detecções?' });
    expect(within(dialog).getByText('Alerta 1')).toBeInTheDocument();
    await user.type(within(dialog).getByRole('textbox'), 'limpeza do laboratório');
    await user.click(within(dialog).getByRole('button', { name: 'Excluir 2 detecções' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/alerts/bulk-delete')).toHaveLength(1));
    expect(mock.to('POST', '/api/alerts/bulk-delete')[0].body).toEqual({ ids: ['a1', 'a2'], reason: 'limpeza do laboratório' });
    expect(await screen.findByText(/2 detecções excluídas\. 1 caso ficou vazio e foi excluído junto\./)).toBeInTheDocument();
    cleanup();

    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts', listRoute([alertFixture(1)])],
      ['GET', '/api/alerts/facets', facets],
    ]);
    renderApp('/alerts');
    await screen.findByRole('link', { name: 'Alerta 1' });
    await user.click(screen.getByRole('checkbox', { name: 'Selecionar detecção Alerta 1' }));
    const analystBar = screen.getByRole('group', { name: 'Ações para as detecções selecionadas' });
    expect(within(analystBar).queryByRole('button', { name: /Excluir/ })).not.toBeInTheDocument();
  });
});

describe('Tendência e hora da fila', () => {
  it('the value axis ends on a round number above the peak, in four equal steps', () => {
    expect(niceScale(0)).toEqual([0, 1, 2, 3, 4]);
    expect(niceScale(7)).toEqual([0, 2, 4, 6, 8]);
    expect(niceScale(173)).toEqual([0, 50, 100, 150, 200]);
    expect(niceScale(7700)).toEqual([0, 2000, 4000, 6000, 8000]);
    for (const peak of [1, 9, 33, 101, 999, 12_345]) {
      const ticks = niceScale(peak);
      expect(ticks[ticks.length - 1]).toBeGreaterThanOrEqual(peak);
    }
  });

  it('labels about eight columns, with the date only where the day changes', () => {
    const items = Array.from({ length: 24 }, (_, i) => ({ ts: new Date(Date.UTC(2026, 10, 27, 12 + i)).toISOString() }));
    const labels = axisLabels(items, 'hour');
    expect(labels.filter(Boolean)).toHaveLength(8);
    expect(labels[0]).toMatch(/^\d{2}\/\d{2} \d{2}:\d{2}$/);
    expect(labels.filter((t) => /\//.test(t)).length).toBeLessThanOrEqual(2);
    expect(axisLabels(items.slice(0, 7), 'day').every((t) => /^\d{2}\/\d{2}$/.test(t))).toBe(true);
  });

  it('the queue says the hour for today and the day and hour before', () => {
    const now = new Date(2026, 10, 28, 15, 0);
    expect(queueTimeText(new Date(2026, 10, 28, 9, 5), now)).toBe('09:05');
    expect(queueTimeText(new Date(2026, 10, 27, 23, 59), now)).toMatch(/^27\/11,? 23:59$/);
  });
});
