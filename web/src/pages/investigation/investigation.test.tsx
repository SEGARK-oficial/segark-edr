import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { EventRow } from '../../api/types';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sequence, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { detectionsAround } from './EventTable';
import { buildSearchRequest, draftToParams } from './SearchBuilder';

const schema = {
  feeds: {
    process_events: {
      typed: true,
      fields: [
        { name: 'exe', type: 'String' },
        { name: 'pid', type: 'UInt32' },
        { name: 'cmdline', type: 'String' },
      ],
    },
    custom_feed: { typed: false, fields: [] },
  },
};

function event(n: number, overrides: Partial<EventRow> = {}): EventRow {
  return {
    event_id: `e${n}`,
    feed: 'process_events',
    device_id: 'd1',
    hostname: 'web-01',
    observed_at: '2026-10-21T20:00:00Z',
    received_at: '2026-10-21T20:00:02Z',
    time_flag: null,
    columns: { exe: `/usr/bin/tool${n}`, pid: String(100 + n), cmdline: `tool${n} --x` },
    ...overrides,
  };
}

describe('Investigação: busca de eventos', () => {
  it('the two tools are tabs (arrow keys switch) and the device is picked by a click on its name', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/search/schema', () => json(200, schema)],
      ['GET', '/api/devices', () => json(200, { items: [deviceFixture({ id: 'd7', hostname: 'db-07' })], next_cursor: null })],
    ]);
    renderApp('/investigation?tab=events');
    const form = await screen.findByRole('form', { name: 'Construtor de busca de eventos' });
    await user.type(within(form).getByLabelText('Buscar dispositivo pelo nome'), 'db');
    const found = await within(form).findByRole('list', { name: 'Dispositivos encontrados' });
    await user.click(within(found).getByRole('button', { name: 'db-07' }));
    expect(within(form).getByText('Selecionado: db-07')).toBeInTheDocument();
    await user.click(within(form).getByText('Opções da busca'));
    expect(within(form).getByLabelText('ID do dispositivo (opcional)')).toHaveValue('d7');
    await user.click(within(form).getByRole('button', { name: 'Remover o filtro de dispositivo' }));
    expect(within(form).getByLabelText('ID do dispositivo (opcional)')).toHaveValue('');

    const tabs = screen.getByRole('tablist', { name: 'Ferramenta' });
    const events = within(tabs).getByRole('tab', { name: 'Busca livre' });
    expect(events).toHaveAttribute('aria-selected', 'true');
    events.focus();
    await user.keyboard('{ArrowRight}');
    expect(within(tabs).getByRole('tab', { name: 'Indicadores (IOC)' })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByRole('form', { name: 'Busca de IOC' })).toBeInTheDocument();
  });

  it('builds the request body from the schema-driven form and pages with the cursor', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/search/schema', () => json(200, schema)],
      [
        'POST',
        '/api/search/events',
        sequence(
          () => json(200, { items: [event(1), event(2)], next_cursor: 'k2', took_ms: 12 }),
          () => json(200, { items: [event(3)], next_cursor: null, took_ms: 8 }),
        ),
      ],
    ]);
    renderApp('/investigation?tab=events');
    const form = await screen.findByRole('form', { name: 'Construtor de busca de eventos' });
    await screen.findByRole('option', { name: 'process_events' });

    await user.selectOptions(within(form).getByLabelText('Fonte (feed)'), 'process_events');
    await user.click(within(form).getByText('Opções da busca'));
    await user.type(within(form).getByLabelText('ID do dispositivo (opcional)'), 'd1');
    await user.selectOptions(within(form).getByLabelText('Período'), '7d');
    await user.click(within(form).getByRole('button', { name: 'Adicionar filtro' }));
    await user.selectOptions(within(form).getByLabelText('Campo do filtro 1'), 'exe');
    await user.selectOptions(within(form).getByLabelText('Operador do filtro 1'), 'prefix');
    await user.type(within(form).getByLabelText('Valor do filtro 1'), '/tmp/');
    await user.click(within(form).getByRole('button', { name: 'Adicionar filtro' }));
    await user.selectOptions(within(form).getByLabelText('Campo do filtro 2'), 'pid');
    await user.selectOptions(within(form).getByLabelText('Operador do filtro 2'), 'in');
    await user.type(within(form).getByLabelText('Valor do filtro 2'), '1, 2 ,3');
    await user.click(within(form).getByRole('button', { name: 'Adicionar filtro' }));
    await user.selectOptions(within(form).getByLabelText('Campo do filtro 3'), 'cmdline');
    await user.selectOptions(within(form).getByLabelText('Operador do filtro 3'), 'exists');
    expect(within(form).queryByLabelText('Valor do filtro 3')).not.toBeInTheDocument();
    await user.type(within(form).getByLabelText('Texto livre'), 'curl');
    await user.selectOptions(within(form).getByLabelText('Resultados por página'), '200');
    await user.click(within(form).getByRole('button', { name: 'Buscar' }));

    expect(await screen.findByText('2 eventos · 12 ms', { exact: false })).toBeInTheDocument();
    const body = mock.to('POST', '/api/search/events')[0].body as Record<string, unknown>;
    expect(body).toEqual({
      feed: 'process_events',
      device_id: 'd1',
      from: expect.any(String),
      filters: [
        { field: 'exe', op: 'prefix', value: '/tmp/' },
        { field: 'pid', op: 'in', value: ['1', '2', '3'] },
        { field: 'cmdline', op: 'exists' },
      ],
      text: 'curl',
      limit: 200,
    });
    const span = Date.now() - new Date(body.from as string).getTime();
    expect(Math.round(span / 86_400_000)).toBe(7);

    // Expandable row with pivots.
    await user.click(screen.getAllByRole('button', { name: 'Inspecionar evento' })[0]);
    expect(screen.getByRole('link', { name: 'Eventos relacionados' })).toHaveAttribute('href', '/investigation/events/e1/related');
    expect(screen.getByRole('link', { name: 'Árvore de processos' })).toHaveAttribute(
      'href',
      `/devices/d1?tab=processes&pid=101&at=${encodeURIComponent('2026-10-21T20:00:00Z')}`,
    );

    await user.click(screen.getByRole('button', { name: 'Próxima' }));
    expect(await screen.findByText('1 evento · 8 ms', { exact: false })).toBeInTheDocument();
    const second = mock.to('POST', '/api/search/events')[1].body as Record<string, unknown>;
    expect(second).toMatchObject({ feed: 'process_events', cursor: 'k2', text: 'curl', limit: 200 });
  });

  it('the search lives in the URL: a link or a reload brings it back and runs it', async () => {
    const draft = {
      feed: 'process_events',
      deviceId: 'd1',
      range: { preset: '7d' as const },
      text: 'curl',
      limit: 200,
      filters: [
        { id: 1, field: 'exe', op: 'contains' as const, value: '/usr/bin' },
        { id: 2, field: 'pid', op: 'exists' as const, value: '' },
      ],
      columns: [] as string[],
    };
    const params = draftToParams(draft);
    expect(params.toString()).toBe(
      'tab=events&feed=process_events&device_id=d1&range=7d&text=curl&f=exe%7Econtains%7E%2Fusr%2Fbin&f=pid%7Eexists%7E&limit=200&run=1',
    );

    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/search/schema', () => json(200, schema)],
      ['POST', '/api/search/events', () => json(200, { items: [], next_cursor: null })],
    ]);
    renderApp(`/investigation?${params.toString()}`);
    await vi.waitFor(() => expect(mock.to('POST', '/api/search/events')).toHaveLength(1));
    expect(mock.to('POST', '/api/search/events')[0].body).toMatchObject({
      feed: 'process_events',
      device_id: 'd1',
      text: 'curl',
      limit: 200,
      filters: [
        { field: 'exe', op: 'contains', value: '/usr/bin' },
        { field: 'pid', op: 'exists' },
      ],
    });
  });

  it('an event pivots to the detections of the same host around that moment', () => {
    const row = { ...event(1), device_id: 'd1', observed_at: '2026-10-21T20:00:00Z' };
    const href = new URL(detectionsAround(row) ?? '', 'https://console.test');
    expect(href.pathname).toBe('/alerts');
    expect(Object.fromEntries(href.searchParams)).toEqual({
      status: '',
      device_id: 'd1',
      range: 'custom',
      from: '2026-10-21T19:55:00.000Z',
      to: '2026-10-21T20:05:00.000Z',
    });
    expect(detectionsAround({ ...row, observed_at: null })).toBeNull();
  });

  it('validates the builder before sending', () => {
    const base = { feed: 'process_events', deviceId: '', text: '', limit: 100, filters: [] as never[], columns: [] as string[] };
    expect(buildSearchRequest({ ...base, range: { preset: 'custom', from: '2026-08-01T00:00:00Z', to: '2026-10-01T00:00:00Z' } }, schema)).toEqual({
      error: 'O período máximo de busca é de 31 dias.',
    });
    expect(
      buildSearchRequest({ ...base, range: { preset: '24h' }, filters: [{ id: 1, field: 'nope', op: 'eq', value: 'x' }] }, schema),
    ).toEqual({ error: 'O campo "nope" não existe na fonte process_events.' });
    // Untyped feeds accept any column key with the documented pattern.
    const ok = buildSearchRequest(
      { ...base, feed: 'custom_feed', range: { preset: '1h' }, filters: [{ id: 1, field: 'my.key-1', op: 'contains', value: 'v' }] },
      schema,
    );
    expect('body' in ok && ok.body.filters).toEqual([{ field: 'my.key-1', op: 'contains', value: 'v' }]);
    expect(
      buildSearchRequest({ ...base, feed: 'custom_feed', range: { preset: '1h' }, filters: [{ id: 1, field: 'bad key', op: 'eq', value: 'v' }] }, schema),
    ).toHaveProperty('error');
  });

  it('IOC search lists the devices where the indicator appears', async () => {
    const user = userEvent.setup();
    const sha = 'A'.repeat(64);
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/search/ioc',
        () =>
          json(200, {
            hits: [{ device_id: 'd1', hostname: 'web-01', feed: 'file_events', count: 3, first_seen: '2026-10-20T10:00:00Z', last_seen: '2026-10-21T10:00:00Z' }],
          }),
      ],
    ]);
    renderApp('/investigation?tab=ioc');
    const form = await screen.findByRole('form', { name: 'Busca de IOC' });
    await user.selectOptions(within(form).getByLabelText('Tipo de indicador'), 'sha256');
    await user.type(within(form).getByLabelText('Valor'), 'abc');
    await user.click(within(form).getByRole('button', { name: 'Buscar' }));
    expect(within(form).getByRole('alert')).toHaveTextContent('64 caracteres');
    await user.clear(within(form).getByLabelText('Valor'));
    await user.type(within(form).getByLabelText('Valor'), sha);
    await user.click(within(form).getByRole('button', { name: 'Buscar' }));
    expect(await screen.findByRole('link', { name: 'web-01' })).toBeInTheDocument();
    const call = mock.to('GET', '/api/search/ioc')[0];
    expect(call.query.get('type')).toBe('sha256');
    expect(call.query.get('value')).toBe(sha.toLowerCase());
    expect(call.query.get('from')).toBeTruthy();
  });

  it('related events and process tree pages', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/events/e1/related', () => json(200, { event: event(1), related: [event(2), event(3)] })],
    ]);
    renderApp('/investigation/events/e1/related');
    expect(await screen.findByRole('heading', { name: 'Relacionados (2)' })).toBeInTheDocument();
    expect(screen.getByText('/usr/bin/tool1')).toBeInTheDocument();
  });

  it('process tree (device tab) shows ancestors from the root down and the children', async () => {
    // Nodes are process_events rows: the process fields are in `columns`.
    const proc = (pid: number, ppid: number, path: string) =>
      event(pid, { feed: 'process_events', columns: { pid: String(pid), ppid: String(ppid), uid: '0', path, cmdline: path } });
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, deviceFixture())],
      [
        'GET',
        '/api/devices/d1/process-tree',
        () =>
          json(200, {
            process: proc(300, 200, '/usr/bin/curl'),
            ancestors: [proc(200, 2, '/bin/bash'), proc(2, 1, '/sbin/init')],
            children: [proc(301, 300, '/bin/sh')],
          }),
      ],
    ]);
    renderApp('/devices/d1?tab=processes&pid=300&at=2026-10-21T19:00:00Z');
    const tree = await screen.findByRole('list', { name: 'Ancestrais, processo e filhos' });
    const items = within(tree).getAllByRole('listitem');
    expect(items.map((li) => li.textContent?.split(' ')[0])).toEqual(['/sbin/init', '/bin/bash', '/usr/bin/curl', '/bin/sh']);
    expect(mock.to('GET', '/api/devices/d1/process-tree')[0].query.get('at')).toBe('2026-10-21T19:00:00Z');
  });

  it('viewers are told that investigation needs the analyst role', async () => {
    const mock = installFetch([...sessionRoutes('viewer')]);
    renderApp('/investigation');
    expect(await screen.findByRole('heading', { name: 'Acesso negado' })).toBeInTheDocument();
    expect(mock.to('GET', '/api/search/schema')).toHaveLength(0);
  });
});
