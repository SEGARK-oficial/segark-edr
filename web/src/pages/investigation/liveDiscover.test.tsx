import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router';
import { describe, expect, it } from 'vitest';
import type {
  Library,
  LibraryQuery,
  LiveQuerySchema,
  RunDetail,
  RunSummary,
  SavedQuery,
  TargetPreview,
  VariableType,
} from '../../api/liveDiscover';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sequence, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { LiveDiscoverResults } from './LiveDiscoverResults';
import cases from './liveDiscoverVariableCases.json';
import {
  NO_FILTERS,
  compareCells,
  effectiveVariables,
  filterCatalog,
  filtersFromParams,
  filtersToParams,
  needsCidrFunction,
  outcomeGroup,
  prefillFromParams,
  queryPath,
  recentQueries,
  reopenLocation,
  scanPlaceholders,
  sourceFromRun,
  toCatalog,
  validateVariable,
} from './liveDiscoverModel';

const SHA = 'a'.repeat(64);

function query(overrides: Partial<LibraryQuery>): LibraryQuery {
  return {
    id: 'agent:linux/x',
    source: 'agent_pack',
    engine: 'endpoint',
    os: ['linux'],
    title: 'Consulta',
    description: 'Descrição',
    category: 'execution',
    mitre: [],
    cost: 'low',
    privilege: 'none',
    needs: [],
    tables: ['processes'],
    sql: 'SELECT pid FROM processes',
    variables: [],
    validation: { status: 'ok', rows: 3, message: null, checked_at: '2026-10-22T10:00:00Z', environment: 'e2e' },
    ...overrides,
  };
}

const IP_SQL =
  'SELECT s.pid FROM process_open_sockets AS s WHERE ($$ip$$ IS NULL OR ip_matches(s.remote_address, $$ip$$)) AND ($$process$$ IS NULL OR s.pid IN (SELECT pid FROM processes WHERE name LIKE $$process$$ ESCAPE \'\\\'))';

/** The merged library of `GET /library?os=all` (each query with its platforms). */
const library: Library = {
  format: 'openedr-live-discover-library/1',
  agent_commit: '6d152ee',
  validated_at: '2026-10-22T10:00:00Z',
  categories: [
    { id: 'execution', label: 'Execução', description: 'Processos e linhas de comando suspeitos.' },
    { id: 'persistence', label: 'Persistência', description: '' },
    { id: 'triage', label: 'Triagem e IOC', description: '' },
  ],
  queries: [
    query({
      id: 'agent:linux/exec_cryptominer_indicators',
      title: 'Mineradores de criptomoeda',
      mitre: ['T1496'],
      description: 'Processos de mineração por nome ou argumentos.',
    }),
    query({
      id: 'hunt:process_by_sha256',
      source: 'curated',
      title: 'Processos por SHA-256',
      description: 'Processos em execução cujo binário tem o hash informado.',
      cost: 'high',
      privilege: 'root_optional',
      tables: ['processes', 'hash'],
      sql: 'SELECT p.pid, p.path FROM processes p JOIN hash h ON h.path = p.path WHERE h.sha256 = $$sha256$$',
      variables: [{ name: 'sha256', label: 'SHA-256', type: 'sha256', required: true, default: '' }],
    }),
    query({
      id: 'agent:linux/persist_sudoers_d_dropins',
      category: 'persistence',
      title: 'Regras em sudoers.d',
      privilege: 'root_required',
      needs: ['root'],
      tables: ['sudoers'],
      validation: {
        status: 'unavailable',
        rows: null,
        message: 'sudoers ilegível (requer root)',
        checked_at: null,
        environment: 'e2e',
      },
    }),
    query({
      id: 'agent:schedule/process_events',
      category: 'execution',
      title: 'Eventos de processo',
      needs: ['sensor'],
      tables: ['process_events'],
    }),
    query({
      id: 'hunt:ioc_connections_to_ip',
      source: 'curated',
      category: 'triage',
      title: 'Conexões ativas com um IP ou faixa',
      description: 'Sockets abertos agora com um endereço ou uma faixa remota.',
      tables: ['process_open_sockets', 'processes'],
      sql: IP_SQL,
      variables: [
        {
          name: 'ip',
          label: 'IP ou faixa remota',
          type: 'ip_or_cidr',
          required: false,
          description: 'Um IP ou uma faixa CIDR. Vazio = todos.',
        },
        {
          name: 'process',
          label: 'Processo',
          type: 'process_name',
          required: false,
          match: 'exact',
          match_modes: ['exact', 'contains', 'prefix'],
        },
      ],
    }),
    query({
      id: 'windows:services',
      source: 'curated',
      os: ['windows'],
      category: 'persistence',
      title: 'Serviços Windows',
      description: 'Serviços instalados e o estado de cada um.',
      sql: 'SELECT name FROM services',
      tables: ['services'],
      validation: null,
    }),
  ],
};

const schema: LiveQuerySchema = {
  format: 'openedr-livequery-tables/1',
  agent_commit: '6d152ee',
  functions: ['regex_match'],
  limits: { max_rows: 10000 },
  groups: [{ id: 'processes', label: 'Processos' }],
  tables: [
    {
      name: 'processes',
      group: 'processes',
      description: 'Processos em execução',
      columns: [
        { name: 'pid', type: 'BIGINT' },
        { name: 'cmdline', type: 'TEXT' },
      ],
      required_any: [],
      pushdown: [],
      hidden_columns: [],
      needs: [],
      privilege: 'root_optional',
      notes: null,
    },
    {
      name: 'file',
      group: 'processes',
      description: 'Metadados de arquivos',
      columns: [{ name: 'path', type: 'TEXT' }],
      required_any: ['path', 'directory'],
      pushdown: [],
      hidden_columns: [],
      needs: [],
      privilege: 'none',
      notes: null,
    },
  ],
};

const savedQuery: SavedQuery = {
  id: 's1',
  name: 'Minha consulta',
  description: 'Uma consulta do time',
  category: 'execution',
  mitre: [],
  sql: 'SELECT 1',
  variables: [],
  created_by: 'ana',
  created_at: '2026-10-22T10:00:00Z',
  updated_at: '2026-10-22T10:00:00Z',
  can_edit: true,
};

function preview(overrides: Partial<TargetPreview> = {}): TargetPreview {
  return {
    matched: 4,
    eligible: 3,
    offline: 1,
    inactive: 0,
    cidr_unsupported: 0,
    too_many: false,
    max: 500,
    devices: [
      { id: 'd1', hostname: 'web-01', online: true, group: 'web', tags: {}, cidr: true },
      { id: 'd2', hostname: 'web-02', online: true, group: 'web', tags: {}, cidr: true },
    ],
    ...overrides,
  };
}

function summary(overrides: Partial<RunSummary> = {}): RunSummary {
  return {
    id: 'r1',
    name: 'Mineradores de criptomoeda',
    query_ref: 'agent:linux/exec_cryptominer_indicators',
    sql: 'SELECT 1',
    reason: 'IR-77',
    target: { group: 'web' },
    online_only: true,
    device_count: 2,
    created_by: 'ana',
    created_at: '2026-10-22T10:00:00Z',
    state: 'done',
    counts: { pending: 0, running: 0, succeeded: 1, failed: 1, rejected: 0, expired: 0, cancelled: 0 },
    ...overrides,
  };
}

function detail(overrides: Partial<RunDetail> = {}): RunDetail {
  return {
    run: summary(),
    devices: [
      {
        device_id: 'd1',
        hostname: 'web-01',
        action_id: 'a1',
        state: 'succeeded',
        outcome: 'ok',
        message: null,
        rows: 250,
        finished_at: '2026-10-22T10:00:05Z',
      },
      {
        device_id: 'd2',
        hostname: 'web-02',
        action_id: 'a2',
        state: 'failed',
        outcome: 'unavailable',
        message: 'sudoers ilegível (requer root)',
        rows: null,
        finished_at: '2026-10-22T10:00:06Z',
      },
    ],
    columns: ['pid', 'name'],
    rows: [
      { device_id: 'd1', hostname: 'web-01', values: ['4242', 'xmrig'] },
      { device_id: 'd1', hostname: 'web-01', values: ['4243', 'kinsing'] },
    ],
    total_rows: 250,
    offset: 0,
    limit: 200,
    complete: true,
    ...overrides,
  };
}

function routes(extra: Route[] = []): Route[] {
  return [
    ...extra,
    ...sessionRoutes('analyst'),
    ['GET', '/api/live-discover/library', () => json(200, library)],
    [
      'GET',
      '/api/live-discover/schema',
      (call) =>
        json(
          200,
          call.query.get('os') === 'windows'
            ? { ...schema, tables: [{ ...schema.tables[0], name: 'services', columns: [{ name: 'display_name', type: 'TEXT' }] }] }
            : schema,
        ),
    ],
    ['GET', '/api/live-discover/queries', () => json(200, { items: [savedQuery] })],
    [
      'GET',
      '/api/live-discover/device-facets',
      () => json(200, { groups: [{ name: 'web', count: 4 }], tags: [{ tag: 'env:prod', count: 2 }] }),
    ],
    [
      'GET',
      '/api/devices',
      () =>
        json(200, {
          items: [deviceFixture({ id: 'd1', hostname: 'web-01' }), deviceFixture({ id: 'd9', hostname: 'db-09', online: false })],
          total: 2,
        }),
    ],
    ['POST', '/api/live-discover/targets/preview', () => json(200, preview())],
    ['GET', '/api/live-discover/runs/r1', () => json(200, detail())],
    [
      'GET',
      '/api/live-discover/runs',
      // The history lists the tenant's runs; "Usadas recentemente" (mine=true) starts empty unless a test says so.
      (call) =>
        json(200, { items: call.query.get('mine') && call.query.get('limit') === '50' ? [] : [summary()], total: 1, limit: 20, offset: 0 }),
    ],
  ];
}



// ------------------------------------------------------------------ model

describe('Live Discover: model', () => {
  it('finds placeholders outside literals and comments and flags quoted ones', () => {
    const scan = scanPlaceholders(
      "SELECT * FROM processes WHERE name = $$proc$$ AND cmdline LIKE '%$$bad$$%' -- $$comment$$\n AND pid = $$pid$$ /* $$x$$ */",
    );
    expect(scan.names).toEqual(['proc', 'pid']);
    expect(scan.quoted).toEqual(['bad']);
    const { used, undeclared } = effectiveVariables('SELECT $$a$$, $$b$$', [
      { name: 'a', label: 'A', type: 'integer', required: true },
    ]);
    expect(undeclared).toEqual(['b']);
    expect(used.map((v) => `${v.name}:${v.type}`)).toEqual(['a:integer', 'b:string']);
  });

  it('validates typed values with the server’s rules (the shared table of both test suites)', () => {
    for (const c of cases.values) {
      const v = { name: 'x', label: 'x', type: c.type as VariableType, required: true };
      expect({ ...c, error: validateVariable(v, c.value) === null }).toEqual({ ...c, error: c.valid });
    }
    expect(validateVariable({ name: 'x', label: 'x', type: 'string', required: true }, '')).toBe('Obrigatório.');
    // Optional: empty is "all", not an error.
    expect(validateVariable({ name: 'x', label: 'x', type: 'ip_or_cidr', required: false }, '')).toBeNull();
    // A piece of a path ("contém") need not be absolute.
    expect(validateVariable({ name: 'x', label: 'x', type: 'path', required: true }, 'lib', 'contains')).toBeNull();
    // A % explains the CIDR form instead of a generic error.
    expect(validateVariable({ name: 'x', label: 'x', type: 'ip_or_cidr', required: true }, '10.1.%')).toMatch(/CIDR/);
  });

  it('knows which ranges need the agent’s ip_in_cidr, like the server', () => {
    for (const c of cases.cidr) expect({ value: c.value, needs: needsCidrFunction(c.value) }).toEqual({ value: c.value, needs: c.ip_in_cidr });
  });

  it('builds the catalogue from the merged library; older answers without os are Linux', () => {
    const catalog = toCatalog({ ...library, queries: [{ ...library.queries[0], os: undefined }, library.queries[5]] });
    expect(catalog.queries.map((q) => q.os)).toEqual([['linux'], ['windows']]);
    expect(toCatalog(undefined).queries).toEqual([]);
  });

  it('keeps the catalogue filters in the URL and filters by them', () => {
    const params = new URLSearchParams('search=sha&os=linux&cost=high&origin=catalog&category=execution&x=1');
    const f = filtersFromParams(params);
    expect(f).toEqual({ ...NO_FILTERS, search: 'sha', os: 'linux', cost: 'high', origin: 'catalog', category: 'execution' });
    expect(filtersToParams(f, params).toString()).toBe(
      'x=1&search=sha&origin=catalog&os=linux&cost=high&category=execution',
    );
    expect(filtersToParams(NO_FILTERS).toString()).toBe('');
    const catalog = toCatalog(library).queries;
    expect(filterCatalog(catalog, f).map((q) => q.id)).toEqual(['hunt:process_by_sha256']);
    expect(filterCatalog(catalog, { ...NO_FILTERS, os: 'windows' }).map((q) => q.id)).toEqual(['windows:services']);
    expect(filterCatalog(catalog, { ...NO_FILTERS, origin: 'saved' })).toEqual([]);
  });

  it('links to the execution page and reads its ?v. pre-filled values', () => {
    expect(queryPath('hunt:ioc_connections_to_ip', { values: { ip: '10.0.0.0/8' }, match: { process: 'prefix' }, os: 'linux' })).toBe(
      '/investigation/live-discover/query/hunt%3Aioc_connections_to_ip?v.ip=10.0.0.0%2F8&m.process=prefix&os=linux',
    );
    const vars = library.queries[4].variables;
    const prefill = prefillFromParams(new URLSearchParams('v.ip=10.0.0.0/8&v.nope=x&m.process=contains&m.ip=prefix'), vars);
    expect(prefill).toEqual({ values: { ip: '10.0.0.0/8' }, match: { process: 'contains' } });
  });

  it('derives the recent queries from the user’s runs (newest first, once each, still existing)', () => {
    const catalog = toCatalog(library).queries;
    const runs = [
      summary({ id: 'a', query_ref: 'hunt:process_by_sha256', created_at: '2026-10-23T10:00:00Z' }),
      summary({ id: 'b', query_ref: 'saved:s1' }),
      summary({ id: 'c', query_ref: 'hunt:process_by_sha256' }),
      summary({ id: 'd', query_ref: 'hunt:gone' }),
      summary({ id: 'e', query_ref: null }),
    ];
    expect(recentQueries(runs, catalog, [savedQuery]).map((r) => [r.ref, r.title])).toEqual([
      ['hunt:process_by_sha256', 'Processos por SHA-256'],
      ['saved:s1', 'Minha consulta'],
    ]);
  });

  it('groups device outcomes and sorts cells numerically when they are numbers', () => {
    expect(['ok', 'empty', 'pending', 'running', 'expired', 'cancelled', 'unavailable', 'truncated', 'x'].map(outcomeGroup)).toEqual([
      'done',
      'done',
      'waiting',
      'waiting',
      'noresponse',
      'noresponse',
      'error',
      'error',
      'error',
    ]);
    expect(['10', '9', '100'].sort(compareCells)).toEqual(['9', '10', '100']);
    expect(['b', 'A', 'c'].sort(compareCells)).toEqual(['A', 'b', 'c']);
  });

  it('rebuilds the query of a past run, and where "Abrir no editor" goes', () => {
    const catalog = toCatalog(library).queries;
    const run = summary({
      query_ref: 'hunt:process_by_sha256',
      sql: `SELECT p.pid FROM processes p WHERE h.sha256 = '${SHA}'`,
      template_sql: library.queries[1].sql,
      variables: { sha256: SHA },
    });
    const fromLib = sourceFromRun(run, catalog, [savedQuery]);
    expect(fromLib.source.ref).toBe('hunt:process_by_sha256');
    expect(fromLib.sql).toBe(library.queries[1].sql);
    expect(fromLib.values).toEqual({ sha256: SHA });
    expect(reopenLocation(run, catalog, [])).toEqual({
      path: `/investigation/live-discover/query/hunt%3Aprocess_by_sha256?v.sha256=${SHA}&run=r1`,
      state: undefined,
    });
    const fromSavedRun = sourceFromRun(summary({ query_ref: 'saved:s1', sql: 'SELECT 1' }), catalog, [savedQuery]);
    expect(fromSavedRun.source.saved?.id).toBe('s1');
    const adHoc = summary({ query_ref: 'saved:gone', name: 'Velha', sql: 'SELECT 2' });
    expect(sourceFromRun(adHoc, catalog, []).source.ref).toBeNull();
    expect(reopenLocation(adHoc, catalog, [])).toEqual({
      path: '/investigation/live-discover/new?run=r1',
      state: { sql: 'SELECT 2', title: 'Velha' },
    });
  });
});

// ------------------------------------------------------------------ catalogue

describe('Live Discover: results and history', () => {
  it('summarises the run per device, shows sortable rows and filters on the server', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes());
    renderApp('/investigation/live-discover?tab=history&run=r1');
    const card = (await screen.findByRole('heading', { name: 'Resultados: Mineradores de criptomoeda' })).closest(
      'section',
    )!;
    const summaryGroup = within(card).getByRole('group', { name: 'Resumo por situação' });
    expect(within(summaryGroup).getByRole('button', { name: /^1\s*Concluídos/ })).toBeInTheDocument();
    expect(within(summaryGroup).getByRole('button', { name: /^1\s*Com erro/ })).toBeInTheDocument();
    expect(within(summaryGroup).getByRole('button', { name: /^0\s*Aguardando/ })).toBeInTheDocument();
    expect(within(card).getByRole('progressbar', { name: 'Dispositivos que já responderam' })).toHaveAttribute(
      'aria-valuenow',
      '2',
    );

    const rows = within(card).getByRole('table', { name: 'Linhas devolvidas pelos dispositivos' });
    expect(within(rows).getByText('xmrig')).toBeInTheDocument();
    // Sort of the page on screen (numbers numerically).
    await user.click(within(rows).getByRole('button', { name: 'pid' }));
    await user.click(within(rows).getByRole('button', { name: 'pid' }));
    const body = within(rows).getAllByRole('row').slice(1);
    expect(body[0]).toHaveTextContent('4243');

    const first = mock.to('GET', '/api/live-discover/runs/r1')[0];
    expect(Object.fromEntries(first.query)).toEqual({ offset: '0', limit: '200' });
    await user.click(within(card).getByRole('button', { name: 'Próxima' }));
    await waitFor(() =>
      expect(mock.to('GET', '/api/live-discover/runs/r1').at(-1)!.query.get('offset')).toBe('200'),
    );

    // The error tile lists those devices with the agent's message.
    await user.click(within(summaryGroup).getByRole('button', { name: /Com erro/ }));
    const hosts = within(card).getByRole('table', { name: 'Dispositivos da execução' });
    expect(within(hosts).getByText('Indisponível no host')).toBeInTheDocument();
    expect(within(hosts).getByText('sudoers ilegível (requer root)')).toBeInTheDocument();
    expect(within(hosts).queryByText('web-01')).not.toBeInTheDocument();
    await user.click(within(card).getByRole('button', { name: /Remover o filtro de situação/ }));
    // A host opens its rows only.
    await user.click(within(card).getByRole('button', { name: 'web-01' }));
    await waitFor(() => {
      const last = mock.to('GET', '/api/live-discover/runs/r1').at(-1)!;
      expect(last.query.get('device_id')).toBe('d1');
      expect(last.query.get('offset')).toBe('0');
    });
    expect(within(card).getByRole('tab', { name: /^Linhas/ })).toHaveAttribute('aria-selected', 'true');
    await user.selectOptions(within(card).getByLabelText('Coluna do filtro'), 'name');
    await user.type(within(card).getByLabelText('Filtrar linhas'), 'xmr');
    await waitFor(
      () => {
        const last = mock.to('GET', '/api/live-discover/runs/r1').at(-1)!;
        expect(last.query.get('q')).toBe('xmr');
        expect(last.query.get('column')).toBe('name');
      },
      { timeout: 10_000 },
    );
    expect(within(card).getByRole('button', { name: 'Exportar CSV (filtrado)' })).toBeInTheDocument();
  });

  it('lists the run history in its own tab, opens a run and reopens its query on the query page', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes([
        [
          'GET',
          '/api/live-discover/runs/r1',
          () =>
            json(
              200,
              detail({
                run: summary({
                  query_ref: 'hunt:process_by_sha256',
                  name: 'Processos por SHA-256',
                  template_sql: library.queries[1].sql,
                  variables: { sha256: SHA },
                }),
              }),
            ),
        ],
      ]),
    );
    const { router } = renderApp('/investigation/live-discover?tab=history');
    const history = (await screen.findByRole('heading', { name: 'Histórico de execuções' })).closest('section')!;
    await user.click(await within(history).findByRole('button', { name: 'Mineradores de criptomoeda' }));
    const results = await screen.findByRole('heading', { name: 'Resultados: Processos por SHA-256' });
    await user.click(within(history).getByRole('checkbox', { name: 'Somente minhas' }));
    await waitFor(() => expect(mock.to('GET', '/api/live-discover/runs').at(-1)!.query.get('mine')).toBe('true'));

    // "Abrir no editor" goes to the query's page in "Consultas", with its values and the run.
    await user.click(within(results.closest('section')!).getByRole('button', { name: 'Abrir no editor' }));
    await waitFor(() => expect(decodeURIComponent(router.state.location.pathname)).toBe('/investigation/queries/query/hunt:process_by_sha256'));
    expect(router.state.location.search).toContain(`v.sha256=${SHA}`);
    expect(router.state.location.search).toContain('run=r1');
  });
});

describe('Live Discover: results polling', () => {
  it('polls while the run is incomplete and stops when it completes', async () => {
    const running = detail({
      complete: false,
      run: summary({ state: 'running', counts: { ...summary().counts, pending: 1, succeeded: 0, failed: 0 } }),
      devices: [{ ...detail().devices[0], state: 'queued', outcome: 'pending', rows: null, finished_at: null }],
      columns: [],
      rows: [],
      total_rows: 0,
    });
    // The completed answer is held until the test has seen the running state: with a 20 ms poll the
    // second response could otherwise land before the first assertion on a loaded CI runner.
    let release: () => void = () => {};
    const runningSeen = new Promise<void>((resolve) => {
      release = resolve;
    });
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/live-discover/runs/r1',
        sequence(
          () => json(200, running),
          async () => {
            await runningSeen;
            return json(200, detail());
          },
        ),
      ],
    ]);
    render(
      <MemoryRouter>
        <LiveDiscoverResults runId="r1" pollMs={20} />
      </MemoryRouter>,
    );
    expect(await screen.findByText('Aguardando os dispositivos responderem…')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /^1\s*Aguardando/ })).toBeInTheDocument();
    release();
    expect(await screen.findByText('xmrig')).toBeInTheDocument();
    expect(screen.getByText('Concluída')).toBeInTheDocument();
    const calls = mock.to('GET', '/api/live-discover/runs/r1').length;
    await new Promise((r) => setTimeout(r, 100));
    expect(mock.to('GET', '/api/live-discover/runs/r1')).toHaveLength(calls);
    expect(calls).toBe(2);
  });
});
