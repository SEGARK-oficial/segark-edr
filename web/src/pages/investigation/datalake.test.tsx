import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { CatalogEntry, DatalakeLibrary, SavedSearch } from '../../api/datalake';
import type { EventRow } from '../../api/types';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
// The catalog the API serves (backend/openedr/data/datalake_library.json): the console's own checks must accept it.
import catalogFile from '../../../../backend/openedr/data/datalake_library.json';
import {
  catalogHref,
  checkParam,
  checkValues,
  compileWildcard,
  definitionToDraft,
  draftFromParams,
  draftToDefinition,
  draftToParams,
  liveDiscoverHref,
  resolveCatalog,
  sameDefinition,
} from './datalakeDefinition';

const LIBRARY = {
  ...(catalogFile as unknown as DatalakeLibrary),
  searches: (catalogFile as unknown as DatalakeLibrary).searches.map((s) => ({ ...s, engine: 'datalake' as const, params: s.params ?? [] })),
};
const entry = (id: string) => LIBRARY.searches.find((s) => s.id === id) as CatalogEntry;
// Whole-console renders (lazy page chunks): generous waits keep the suite stable on a loaded CI host.
const SLOW = { timeout: 15_000 };
vi.setConfig({ testTimeout: 90_000 });
const nav = () => within(screen.getByRole('navigation', { name: 'Navegação principal' }));

it('compiles bounded wildcards without changing the saved-search API', () => {
  expect(compileWildcard('/usr/bin/*')).toEqual({ op: 'prefix', value: '/usr/bin/' });
  expect(compileWildcard('*login_failed*')).toEqual({ op: 'contains', value: 'login_failed' });
  for (const invalid of ['*', '**', '*suffix', 'a*b', 'x?*']) expect(compileWildcard(invalid)).toBeNull();
  const params = new URLSearchParams();
  params.set('f', 'message~wildcard~*login_failed*');
  const draft = draftFromParams(params);
  expect(draftToParams(draft).get('f')).toBe('message~wildcard~*login_failed*');
  expect(draftToDefinition(draft).filters).toEqual([{ field: 'message', op: 'contains', value: 'login_failed' }]);
});

const schema = {
  feeds: {
    network_connections: {
      typed: true,
      fields: ['exe', 'direction', 'remote_address', 'remote_port', 'sni', 'container_id'].map((name) => ({ name, type: 'String' })),
    },
    process_events: { typed: true, fields: ['path', 'cmdline', 'pid'].map((name) => ({ name, type: 'String' })) },
  },
};

const row: EventRow = {
  event_id: 'e1',
  feed: 'network_connections',
  device_id: 'd1',
  hostname: 'web-01',
  observed_at: '2026-11-20T10:00:00Z',
  received_at: '2026-11-20T10:00:01Z',
  time_flag: null,
  columns: { exe: '/usr/bin/curl', remote_address: '203.0.113.7', remote_port: '443', direction: 'outbound', sni: '' },
};

function saved(overrides: Partial<SavedSearch> = {}): SavedSearch {
  return {
    id: 's1',
    name: 'Conexões com o C2',
    description: 'IP do incidente 42',
    visibility: 'tenant',
    kind: 'events',
    definition: {
      v: 1,
      kind: 'events',
      feed: 'network_connections',
      filters: [{ field: 'remote_address', op: 'eq', value: '203.0.113.7' }],
      range: { preset: '7d' },
      limit: 100,
      columns: ['exe', 'remote_address'],
    },
    tags: ['c2'],
    owner_id: '11111111-1111-4111-8111-111111111111',
    owner_name: 'Ana Analista',
    created_at: '2026-11-20T10:00:00Z',
    updated_at: '2026-11-20T10:00:00Z',
    last_run_at: null,
    run_count: 0,
    can_edit: true,
    ...overrides,
  };
}

describe('Menu e cabeçalho: ao vivo × data lake', () => {
  it('names the two worlds, explains each one and links one to the other', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/datalake/library', () => json(200, LIBRARY)]]);
    renderApp('/investigation');
    expect(await screen.findByRole('heading', { name: 'Data Lake', level: 1 }, SLOW)).toBeInTheDocument();
    const lake = nav().getByRole('link', { name: 'Busca de eventos' });
    expect(lake).toHaveAttribute('aria-current', 'page');
    expect(lake).toHaveAttribute('title', expect.stringContaining('telemetria guardada'));
    const live = nav().getByRole('link', { name: 'Consultas' });
    expect(live).toHaveAttribute('href', '/investigation/queries');
    expect(live).toHaveAttribute('title', expect.stringContaining('no endpoint (agora'));
    const main = within(screen.getByRole('main'));
    expect(main.getByText(/inclusive de dispositivos offline/)).toBeInTheDocument();
    expect(main.getByRole('link', { name: 'Consultas ao vivo' })).toHaveAttribute('href', '/investigation/live-discover');
    // Without anything in the URL, the catalog is the first thing shown.
    expect(screen.getByRole('tab', { name: 'Catálogo' })).toHaveAttribute('aria-selected', 'true');
  });

  it('the stable link /investigation/data-lake marks the same menu entry', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/datalake/library', () => json(200, LIBRARY)]]);
    renderApp('/investigation/data-lake?catalog=net_connections_to_ip&v.ip=203.0.113.7');
    expect(await screen.findByRole('dialog', { name: 'Conexões com um endereço IP' }, SLOW)).toBeInTheDocument();
    expect(screen.getByLabelText('Endereço IP')).toHaveValue('203.0.113.7');
    expect(nav().getByRole('link', { name: 'Busca de eventos' })).toHaveAttribute('aria-current', 'page');
  });
});

describe('Catálogo do data lake', () => {
  it('filters by category and text in the URL, asks the parameters and runs the search in the builder', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/datalake/library', () => json(200, LIBRARY)],
      ['GET', '/api/search/schema', () => json(200, schema)],
      ['POST', '/api/search/events', () => json(200, { items: [row], next_cursor: null, took_ms: 9 })],
    ]);
    renderApp('/investigation');
    const catalog = await screen.findByRole('region', { name: 'Consultas do catálogo' }, SLOW);
    expect(await within(catalog).findByRole('region', { name: 'Contêineres' }, SLOW)).toBeInTheDocument();
    await user.click(within(catalog).getByRole('radio', { name: 'Rede' }));
    expect(within(catalog).queryByRole('region', { name: 'Contêineres' })).not.toBeInTheDocument();
    await user.type(within(catalog).getByLabelText('Buscar no catálogo'), 'endereço ip');
    const names = within(catalog).getAllByRole('article').map((c) => c.getAttribute('aria-label'));
    expect(names).toContain('Conexões com um endereço IP');
    expect(names).not.toContain('Consultas DNS a um domínio');
    expect(names).not.toContain('Onde um endereço IP apareceu'); // IOC, not Rede
    const card = within(catalog).getByRole('article', { name: 'Conexões com um endereço IP' });
    expect(within(card).queryByText('Data lake (histórico)')).not.toBeInTheDocument();
    expect(within(card).getByText('Também ao vivo')).toBeInTheDocument();

    await user.click(within(card).getByRole('button', { name: 'Abrir Conexões com um endereço IP' }));
    const dialog = await screen.findByRole('dialog', { name: 'Conexões com um endereço IP' }, SLOW);
    expect(within(dialog).queryByRole('link', { name: 'Conferir agora nos endpoints' })).not.toBeInTheDocument();
    await user.type(within(dialog).getByLabelText('Endereço IP'), '999.1.1.1');
    await user.click(within(dialog).getByRole('button', { name: 'Buscar no data lake' }));
    expect(within(dialog).getByText(/Informe um endereço IPv4 ou IPv6/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/search/events')).toHaveLength(0);
    await user.clear(within(dialog).getByLabelText('Endereço IP'));
    await user.type(within(dialog).getByLabelText('Endereço IP'), '203.0.113.7');
    expect(within(dialog).getByRole('link', { name: 'Conferir agora nos endpoints' })).toHaveAttribute(
      'href',
      '/investigation/live-discover/query/hunt%3Aioc_connections_to_ip?v.ip=203.0.113.7&os=linux',
    );
    expect(within(dialog).getByLabelText('Período')).toHaveValue('7d');
    await user.click(within(dialog).getByRole('button', { name: 'Buscar no data lake' }));

    await vi.waitFor(() => expect(mock.to('POST', '/api/search/events')).toHaveLength(1), SLOW);
    const body = mock.to('POST', '/api/search/events')[0].body as Record<string, unknown>;
    expect(body).toMatchObject({
      feed: 'network_connections',
      filters: [{ field: 'remote_address', op: 'eq', value: '203.0.113.7' }],
      limit: 100,
    });
    expect(Math.round((Date.now() - Date.parse(body.from as string)) / 86_400_000)).toBe(7);
    // The builder holds the search (to refine it) and says where it came from, with the live shortcut.
    const form = await screen.findByRole('form', { name: 'Construtor de busca de eventos' }, SLOW);
    expect(within(form).getByLabelText('Fonte (feed)')).toHaveValue('network_connections');
    expect(within(form).getByLabelText('Valor do filtro 1')).toHaveValue('203.0.113.7');
    const origin = screen.getByRole('note');
    expect(origin).toHaveTextContent('Do catálogo: Conexões com um endereço IP');
    expect(within(origin).getByRole('link', { name: 'Conferir agora nos endpoints' })).toHaveAttribute(
      'href',
      '/investigation/live-discover/query/hunt%3Aioc_connections_to_ip?v.ip=203.0.113.7&os=linux',
    );
    // The catalog's columns are the result's columns.
    const table = await screen.findByRole('table', { name: 'Eventos encontrados' }, SLOW);
    expect(within(table).getByRole('columnheader', { name: 'remote_address' })).toBeInTheDocument();
    expect(within(table).getByRole('cell', { name: '203.0.113.7' })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Busca livre' })).toHaveAttribute('aria-selected', 'true');
  });

  it('a link with run=1 and valid values goes straight to the results; an indicator entry opens the IOC lookup', async () => {
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/datalake/library', () => json(200, LIBRARY)],
      ['GET', '/api/search/ioc', () => json(200, { hits: [] })],
    ]);
    const sha = 'AB'.repeat(32);
    renderApp(`/investigation/data-lake?catalog=ioc_sha256_sightings&v.sha256=${sha}&run=1`);
    await vi.waitFor(() => expect(mock.to('GET', '/api/search/ioc')).toHaveLength(1), SLOW);
    const call = mock.to('GET', '/api/search/ioc')[0];
    expect(call.query.get('type')).toBe('sha256');
    expect(call.query.get('value')).toBe(sha.toLowerCase());
    expect(await screen.findByRole('form', { name: 'Busca de IOC' }, SLOW)).toBeInTheDocument();
    expect(screen.getByRole('note')).toHaveTextContent('Do catálogo: Onde um hash apareceu');
  });

  it('"Quem gravou este arquivo" from a detection runs on that device with the path and the hash', async () => {
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/datalake/library', () => json(200, LIBRARY)],
      ['GET', '/api/search/schema', () => json(200, schema)],
      ['POST', '/api/search/events', () => json(200, { items: [], next_cursor: null, took_ms: 2 })],
    ]);
    const sha = 'ab'.repeat(32);
    renderApp(
      `/investigation/data-lake?catalog=file_writer_from_detections&v.path=%2Ftmp%2Fkuak&v.sha256=${sha}&run=1&device_id=dev-9`,
    );
    await vi.waitFor(() => expect(mock.to('POST', '/api/search/events')).toHaveLength(1), SLOW);
    expect(mock.to('POST', '/api/search/events')[0].body).toMatchObject({
      feed: 'detections',
      device_id: 'dev-9',
      filters: [
        { field: 'target_path', op: 'eq', value: '/tmp/kuak' },
        { field: 'sha256', op: 'eq', value: sha },
      ],
    });
    expect(await screen.findByRole('note', {}, SLOW)).toHaveTextContent('Do catálogo: Quem gravou este arquivo (detecções)');
  });
});

describe('Buscas salvas', () => {
  it('saves the search on screen with name, visibility and tags', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/search/schema', () => json(200, schema)],
      ['POST', '/api/search/events', () => json(200, { items: [row], next_cursor: null, took_ms: 3 })],
      ['POST', '/api/saved-searches', () => json(201, saved())],
      ['GET', '/api/saved-searches/s1', () => json(200, saved())],
    ]);
    renderApp('/investigation?tab=events&feed=network_connections&range=7d&f=remote_address~eq~203.0.113.7&cols=exe,remote_address&run=1');
    await vi.waitFor(() => expect(mock.to('POST', '/api/search/events')).toHaveLength(1), SLOW);
    await user.click(screen.getByRole('button', { name: 'Salvar busca' }));
    const dialog = await screen.findByRole('dialog', { name: 'Salvar busca' }, SLOW);
    await user.click(within(dialog).getByRole('button', { name: 'Salvar' }));
    expect(within(dialog).getByRole('alert')).toHaveTextContent('3 a 120 caracteres');
    await user.type(within(dialog).getByLabelText('Nome'), 'Conexões com o C2');
    await user.type(within(dialog).getByLabelText('Descrição (opcional)'), 'IP do incidente 42');
    await user.click(within(dialog).getByRole('radio', { name: 'Toda a organização' }));
    await user.type(within(dialog).getByLabelText('Etiquetas (opcional)'), 'c2, incidente-42, C2');
    await user.click(within(dialog).getByRole('button', { name: 'Salvar' }));

    await vi.waitFor(() => expect(mock.to('POST', '/api/saved-searches')).toHaveLength(1), SLOW);
    expect(mock.to('POST', '/api/saved-searches')[0].body).toEqual({
      name: 'Conexões com o C2',
      description: 'IP do incidente 42',
      visibility: 'tenant',
      tags: ['c2', 'incidente-42'],
      definition: {
        kind: 'events',
        feed: 'network_connections',
        filters: [{ field: 'remote_address', op: 'eq', value: '203.0.113.7' }],
        range: { preset: '7d' },
        limit: 100,
        columns: ['exe', 'remote_address'],
      },
    });
    expect(await screen.findByRole('note', undefined, SLOW)).toHaveTextContent('Busca salva: Conexões com o C2');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    // Saving does not run the search again.
    expect(mock.to('POST', '/api/search/events')).toHaveLength(1);
  });

  it('a copied link opens the saved search, fills the builder and runs it as itself; a change runs a free search', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/search/schema', () => json(200, schema)],
      ['GET', '/api/saved-searches/s1', () => json(200, saved())],
      ['POST', '/api/saved-searches/s1/run', () => json(200, { kind: 'events', items: [row], next_cursor: null, took_ms: 4 })],
      ['POST', '/api/search/events', () => json(200, { items: [], next_cursor: null, took_ms: 2 })],
    ]);
    renderApp('/investigation?saved=s1');
    await vi.waitFor(() => expect(mock.to('POST', '/api/saved-searches/s1/run')).toHaveLength(1), SLOW);
    expect(mock.to('POST', '/api/search/events')).toHaveLength(0);
    const form = await screen.findByRole('form', { name: 'Construtor de busca de eventos' }, SLOW);
    expect(within(form).getByLabelText('Valor do filtro 1')).toHaveValue('203.0.113.7');
    await user.click(within(form).getByText('Opções da busca'));
    expect(within(form).getByLabelText('Colunas em destaque (opcional)')).toHaveValue('exe, remote_address');
    expect(screen.getByRole('note')).toHaveTextContent('Busca salva: Conexões com o C2');
    expect(await screen.findByText('1 evento · 4 ms', { exact: false }, SLOW)).toBeInTheDocument();

    await user.clear(within(form).getByLabelText('Valor do filtro 1'));
    await user.type(within(form).getByLabelText('Valor do filtro 1'), '198.51.100.1');
    await user.click(within(form).getByRole('button', { name: 'Buscar' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/search/events')).toHaveLength(1), SLOW);
    expect(mock.to('POST', '/api/saved-searches/s1/run')).toHaveLength(1);

    // "Salvar busca" now offers to update the open search.
    await user.click(screen.getByRole('button', { name: 'Salvar busca' }));
    const dialog = await screen.findByRole('dialog', { name: 'Salvar busca' }, SLOW);
    expect(within(dialog).getByRole('radio', { name: 'Atualizar “Conexões com o C2”' })).toBeChecked();
    expect(within(dialog).getByLabelText('Nome')).toHaveValue('Conexões com o C2');
  });

  const listItems = () => [saved(), saved({ id: 's2', name: 'Hash do ransomware', visibility: 'private', kind: 'ioc', can_edit: true,
      definition: { kind: 'ioc', ioc: { type: 'sha256', value: 'ab'.repeat(32) }, range: { preset: '7d' } } }),
      saved({ id: 's3', name: 'Do colega', owner_name: 'Bruno', can_edit: false })];

  it('lists mine and the organisation’s with links that open and run each one', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/saved-searches', () => json(200, { items: listItems(), total: 3 })],
    ]);
    renderApp('/investigation?tab=saved');
    const table = await screen.findByRole('table', { name: 'Buscas salvas' }, SLOW);
    expect(within(table).getAllByRole('row')).toHaveLength(4);
    expect(within(table).getByRole('link', { name: 'Executar Hash do ransomware' })).toHaveAttribute(
      'href',
      `/investigation?tab=ioc&type=sha256&value=${'ab'.repeat(32)}&range=7d&saved=s2`,
    );
    const first = within(table).getByRole('link', { name: 'Executar Conexões com o C2' }).getAttribute('href') ?? '';
    expect(new URLSearchParams(first.split('?')[1]).getAll('f')).toEqual(['remote_address~eq~203.0.113.7']);
    expect(within(table).getAllByRole('button', { name: 'Copiar link' })).toHaveLength(3);
    // Only the owner (or an administrator) changes a search.
    expect(within(table).queryByRole('button', { name: 'Editar metadados de Do colega' })).not.toBeInTheDocument();
    await user.click(screen.getByRole('radio', { name: 'Minhas' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/saved-searches').at(-1)?.query.get('scope')).toBe('mine'), SLOW);
  });

  it('edits the details of a saved search and deletes one after a confirmation', async () => {
    const user = userEvent.setup();
    let items = listItems();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/saved-searches', () => json(200, { items, total: items.length })],
      ['PATCH', '/api/saved-searches/s1', (c) => json(200, saved({ ...(c.body as object) }))],
      ['DELETE', '/api/saved-searches/s2', () => { items = items.filter((i) => i.id !== 's2'); return json(204, undefined); }],
    ]);
    renderApp('/investigation?tab=saved');
    const mine = await screen.findByRole('table', { name: 'Buscas salvas' }, SLOW);
    await user.click(await within(mine).findByRole('button', { name: 'Editar metadados de Conexões com o C2' }, SLOW));
    const dialog = await screen.findByRole('dialog', { name: 'Editar busca salva' }, SLOW);
    await user.clear(within(dialog).getByLabelText('Nome'));
    await user.type(within(dialog).getByLabelText('Nome'), 'C2 — conexões');
    await user.click(within(dialog).getByRole('radio', { name: 'Só eu' }));
    await user.click(within(dialog).getByRole('button', { name: 'Salvar alterações' }));
    await vi.waitFor(() => expect(mock.to('PATCH', '/api/saved-searches/s1')).toHaveLength(1), SLOW);
    expect(mock.to('PATCH', '/api/saved-searches/s1')[0].body).toEqual({
      name: 'C2 — conexões',
      description: 'IP do incidente 42',
      visibility: 'private',
      tags: ['c2'],
    });

    const row2 = within(await screen.findByRole('table', { name: 'Buscas salvas' }, SLOW)).getByText('Hash do ransomware').closest('tr') as HTMLElement;
    await user.click(within(row2).getByRole('button', { name: 'Apagar' }));
    const confirm = await screen.findByRole('dialog', { name: 'Apagar a busca “Hash do ransomware”?' }, SLOW);
    await user.click(within(confirm).getByRole('button', { name: 'Apagar' }));
    await vi.waitFor(() => expect(mock.to('DELETE', '/api/saved-searches/s2')).toHaveLength(1), SLOW);
    await vi.waitFor(() => expect(screen.queryByText('Hash do ransomware')).not.toBeInTheDocument(), SLOW);
  });

  it('keeps the list filter in the URL across a reload', async () => {
    const mock = installFetch([...sessionRoutes('analyst'), ['GET', '/api/saved-searches', () => json(200, { items: [], total: 0 })]]);
    renderApp('/investigation?tab=saved&owner=tenant&q=c2');
    expect(await screen.findByText('Nenhuma busca salva com esses filtros.', undefined, SLOW)).toBeInTheDocument();
    const call = mock.to('GET', '/api/saved-searches')[0];
    expect(call.query.get('scope')).toBe('tenant');
    expect(call.query.get('q')).toBe('c2');
    expect(screen.getByRole('radio', { name: 'Da organização' })).toBeChecked();
  });
});

describe('Definições e parâmetros (puro)', () => {
  it('every catalog entry resolves with its examples, without templates left', () => {
    for (const item of LIBRARY.searches) {
      const raw = Object.fromEntries(item.params.map((p) => [p.name, p.example ?? '']));
      const checked = checkValues(item, raw);
      expect('values' in checked, item.id).toBe(true);
      if (!('values' in checked)) continue;
      const def = resolveCatalog(item, checked.values);
      expect(JSON.stringify(def), item.id).not.toMatch(/\{\{/);
      expect(def.range, item.id).toEqual({ preset: '7d' });
    }
  });

  it('optional values drop their filters; the live link needs every value it maps', () => {
    const failed = entry('auth_failed_logins');
    const without = resolveCatalog(failed, {});
    expect(without.kind === 'events' && without.filters?.map((f) => f.field)).toEqual(['message']);
    const withIp = resolveCatalog(failed, { ip: '203.0.113.7' }, '24h');
    expect(withIp.kind === 'events' && withIp.filters?.[1]).toEqual({ field: 'address', op: 'eq', value: '203.0.113.7' });
    expect(withIp.range).toEqual({ preset: '24h' });
    expect(liveDiscoverHref(entry('net_connections_to_ip'), {})).toBeNull();
    expect(liveDiscoverHref(entry('cont_network_of_container'), { container: 'ab' })).toBeNull();
    expect(liveDiscoverHref(entry('persist_windows_run_keys'), {})).toBe(
      '/investigation/live-discover/query/windows%3Aregistry_key?v.key=HKEY_LOCAL_MACHINE%5CSOFTWARE%5CMicrosoft%5CWindows%5CCurrentVersion%5CRun&os=windows',
    );
    expect(catalogHref('net_connections_to_ip', { ip: '203.0.113.7' }, { run: true })).toBe(
      '/investigation/data-lake?catalog=net_connections_to_ip&v.ip=203.0.113.7&run=1',
    );
  });

  it('checks typed parameters like the API', () => {
    expect(checkParam('cidr', '10.0.0.0/8')).toEqual({ value: '10.0.0.0/8' });
    expect(checkParam('cidr', '10.0.0.0/4')).toHaveProperty('error');
    expect(checkParam('cidr', '203.0.113.7')).toEqual({ value: '203.0.113.7/32' });
    expect(checkParam('sha256', 'AB'.repeat(32))).toEqual({ value: 'ab'.repeat(32) });
    expect(checkParam('domain', 'Exemplo.COM.')).toEqual({ value: 'exemplo.com' });
    expect(checkParam('port', '70000')).toHaveProperty('error');
    expect(checkParam('path', 'tmp/x')).toHaveProperty('error');
    expect(checkParam('path', 'C:\\Windows')).toEqual({ value: 'C:\\Windows' });
    expect(checkParam('ip', '300.1.1.1')).toHaveProperty('error');
  });

  it('the builder, the URL and the stored definition carry the same search', () => {
    const params = new URLSearchParams('tab=events&feed=network_connections&range=7d&f=remote_address~cidr~10.0.0.0/8&f=exe~in~a, b&cols=exe&limit=200');
    const draft = draftFromParams(params);
    const def = draftToDefinition(draft);
    expect(def).toEqual({
      kind: 'events',
      feed: 'network_connections',
      range: { preset: '7d' },
      limit: 200,
      filters: [
        { field: 'remote_address', op: 'cidr', value: '10.0.0.0/8' },
        { field: 'exe', op: 'in', value: ['a', 'b'] },
      ],
      columns: ['exe'],
    });
    expect(draftToParams(definitionToDraft(def)).get('cols')).toBe('exe');
    expect(sameDefinition(def, { ...def, v: 1 })).toBe(true);
    expect(sameDefinition(def, { ...def, limit: 100 })).toBe(false);
    expect(sameDefinition({ kind: 'events' }, { kind: 'events', range: { preset: '24h' }, limit: 100 })).toBe(true);
  });
});
