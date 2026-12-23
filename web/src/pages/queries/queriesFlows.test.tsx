import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { EditorView } from '@codemirror/view';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import type { HuntLibrary, HuntQuery, HuntRun } from '../../api/hunt';
import { deviceFixture } from '../../test/fixtures';
import { apiError, installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { builtinQuery, toRunVariables } from './model';
import { huntConfig } from './useHuntRun';

const SLOW = { timeout: 15_000 };
// The query's own name field; the variable table, mounted later, has "Nome descritivo de <var>" fields too.
const QUERY_NAME = /^Nome(?! descritivo)/;
vi.setConfig({ testTimeout: 30_000 });

beforeAll(() => {
  const rect = { x: 0, y: 0, top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0, toJSON: () => ({}) };
  Range.prototype.getBoundingClientRect = () => rect as DOMRect;
  Range.prototype.getClientRects = () => ({ length: 0, item: () => null, [Symbol.iterator]: function* () {} }) as unknown as DOMRectList;
});

beforeEach(() => {
  huntConfig.pollMs = 10;
  huntConfig.retries = 2;
  window.sessionStorage.clear();
});

const SQL = "SELECT time, device_name FROM process WHERE device_name LIKE '%$$Device$$%' AND dst_port = $$Port$$";
const lake: HuntQuery = {
  ref: 'system:dl_x',
  source: 'datalake',
  os: ['linux'],
  category: 'process',
  title: 'Processos X',
  description: 'd',
  mitre: [],
  sql: SQL,
  variables: [
    { name: 'Device', label: 'Dispositivo', type: 'string', default: '%', required: false },
    { name: 'Port', label: 'Porta', type: 'int', default: '', required: false },
  ],
  default_range: '24h',
  owner: null,
  visibility: 'system',
  editable: false,
};
const live: HuntQuery = {
  ref: 'hunt:procs',
  source: 'live',
  os: ['linux'],
  category: 'process',
  title: 'Processos ao vivo',
  description: 'd',
  mitre: [],
  sql: 'SELECT name FROM processes WHERE name = $$name$$',
  variables: [{ name: 'name', label: 'Nome', type: 'string', default: '', required: false, match: 'exact', match_modes: ['exact', 'contains'] }],
  default_range: null,
  owner: null,
  visibility: 'system',
  editable: false,
};
const LIBRARY: HuntLibrary = {
  categories: [{ id: 'process', title: 'Processos', description: 'x', icon: 'process', count: { datalake: 1, live: 1 } }],
  queries: [lake, live],
};
const COLUMNS = [
  { name: 'time', type: 'DateTime64(3)' },
  { name: 'device_name', type: 'String' },
];
const ROWS: unknown[][] = [
  ['2026-11-30 10:00:00.000', 'web-01'],
  ['2026-11-30 10:01:00.000', 'web-02'],
];
const run = (over: Partial<HuntRun> = {}): HuntRun => ({
  id: 'r1',
  status: 'done',
  progress: { read_rows: 10, read_bytes: 100, elapsed_ms: 1000, total_rows_approx: 500000 },
  columns: COLUMNS,
  rows: ROWS,
  row_count: 2,
  truncated: false,
  error: null,
  from: '2026-11-30T09:00:00.000Z',
  to: '2026-11-30T12:00:00.000Z',
  time_column: 'time',
  ...over,
});

function base(extra: Route[] = [], role: 'analyst' | 'admin' = 'analyst'): Route[] {
  return [
    ...sessionRoutes(role),
    ...extra,
    ['GET', '/api/hunt/library', () => json(200, LIBRARY)],
    ['GET', '/api/hunt/schema', () => json(200, { dialect: 'clickhouse', views: [], functions_hint: [], limits: { max_rows: 10000, max_window_days: 31, timeout_s: 30, max_sql_bytes: 32768 } })],
    ['POST', '/api/hunt/validate', () => json(200, { ok: true, variables_found: ['Device', 'Port'], views: ['process'] })],
    ['GET', '/api/live-discover/schema', () => json(200, { format: '1', agent_commit: 'x', functions: [], limits: {}, groups: [], tables: [] })],
    ['GET', '/api/live-discover/device-facets', () => json(200, { groups: [], tags: [] })],
  ];
}

const URL_LAKE = `/investigation/queries/query/${encodeURIComponent(lake.ref)}`;
const URL_LIVE = `/investigation/queries/query/${encodeURIComponent(live.ref)}`;

describe('Consultas: salvar, rascunho e saída', () => {
  it('creates, edits and deletes a saved query, reading it again after each save', async () => {
    const user = userEvent.setup();
    let stored: HuntQuery | null = null;
    const mock = installFetch(
      base([
        [
          'POST',
          '/api/hunt/queries',
          (call) => {
            const b = call.body as Record<string, unknown>;
            stored = { ...lake, ref: 'saved:abc', title: String(b.title), visibility: 'private', editable: true, sql: String(b.sql), variables: b.variables as HuntQuery['variables'] };
            return json(201, stored);
          },
        ],
        [
          'PATCH',
          '/api/hunt/queries/abc',
          (call) => {
            const b = call.body as Record<string, unknown>;
            stored = { ...(stored as HuntQuery), title: String(b.title), sql: String(b.sql) };
            return json(200, stored);
          },
        ],
        ['GET', '/api/hunt/queries/abc', () => json(200, stored)],
        ['DELETE', '/api/hunt/queries/abc', () => new Response(null, { status: 204 })],
      ]),
    );
    const { router } = renderApp('/investigation/queries/new');
    await screen.findByLabelText('SQL da consulta', undefined, SLOW);
    const view = EditorView.findFromDOM(document.querySelector('.cm-editor') as HTMLElement) as EditorView;
    view.dispatch({ changes: { from: 0, insert: 'SELECT 1 FROM process' } });
    // no name: the field is flagged and focused
    await user.click(screen.getByRole('button', { name: 'Salvar consulta' }));
    expect(await screen.findByText('Dê um nome à consulta.')).toBeInTheDocument();
    expect(screen.getByRole('textbox', { name: QUERY_NAME })).toHaveFocus();
    await user.type(screen.getByRole('textbox', { name: QUERY_NAME }), 'Minha');
    await user.click(screen.getByRole('button', { name: 'Salvar consulta' }));
    await waitFor(() => expect(router.state.location.pathname).toContain('saved'), SLOW);
    expect((mock.to('POST', '/api/hunt/queries')[0].body as Record<string, unknown>).visibility).toBe('private');
    await waitFor(() => expect(mock.to('GET', '/api/hunt/queries/abc').length).toBeGreaterThan(0));
    expect(await screen.findByRole('heading', { name: 'Minha', level: 1 })).toBeInTheDocument();
    // the saved one is editable: "Editar", not "Duplicar e editar"
    await user.click(await screen.findByRole('button', { name: 'Editar' }));
    await user.clear(await screen.findByRole('textbox', { name: QUERY_NAME }));
    await user.type(screen.getByRole('textbox', { name: QUERY_NAME }), 'Renomeada');
    await user.click(screen.getByRole('button', { name: 'Salvar' }));
    await waitFor(() => expect(mock.to('PATCH', '/api/hunt/queries/abc')).toHaveLength(1));
    expect(await screen.findByRole('heading', { name: 'Renomeada', level: 1 })).toBeInTheDocument();
    await user.click(await screen.findByRole('button', { name: 'Excluir' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Excluir' }));
    await waitFor(() => expect(mock.to('DELETE', '/api/hunt/queries/abc')).toHaveLength(1));
    await waitFor(() => expect(router.state.location.pathname).toBe('/investigation/queries'));
  });

  it('offers "toda a equipe" only to administrators', async () => {
    installFetch(base([], 'analyst'));
    const first = renderApp('/investigation/queries/new');
    const select = await screen.findByLabelText('Quem vê', undefined, SLOW);
    expect(within(select).getByRole('option', { name: 'Toda a equipe' })).toBeDisabled();
    first.unmount();
    installFetch(base([], 'admin'));
    renderApp('/investigation/queries/new');
    expect(within(await screen.findByLabelText('Quem vê', undefined, SLOW)).getByRole('option', { name: 'Toda a equipe' })).toBeEnabled();
  });

  it('keeps an edited SQL as a draft of the tab and brings it back, saying so', async () => {
    installFetch(base());
    const first = renderApp(`${URL_LAKE}?mode=design`);
    await screen.findByLabelText('SQL da consulta', undefined, SLOW);
    const view = EditorView.findFromDOM(document.querySelector('.cm-editor') as HTMLElement) as EditorView;
    view.dispatch({ changes: { from: view.state.doc.length, insert: ' LIMIT 5' } });
    expect(await screen.findByText('Alterações não salvas')).toBeInTheDocument();
    await waitFor(() => expect(window.sessionStorage.getItem('openedr.queries.draft.system:dl_x')).toContain('LIMIT 5'), SLOW);
    first.unmount();
    renderApp(`${URL_LAKE}?mode=design`);
    expect(await screen.findByText('rascunho restaurado', undefined, SLOW)).toBeInTheDocument();
    expect((EditorView.findFromDOM(document.querySelector('.cm-editor') as HTMLElement) as EditorView).state.doc.toString()).toContain('LIMIT 5');
    await userEvent.click(screen.getByRole('button', { name: 'Descartar rascunho' }));
    await waitFor(() => expect((EditorView.findFromDOM(document.querySelector('.cm-editor') as HTMLElement) as EditorView).state.doc.toString()).toBe(SQL));
  });

  it('asks before leaving a page with unsaved changes', async () => {
    const user = userEvent.setup();
    installFetch(base());
    const { router } = renderApp(`${URL_LAKE}?mode=design`);
    await screen.findByLabelText('SQL da consulta', undefined, SLOW);
    const view = EditorView.findFromDOM(document.querySelector('.cm-editor') as HTMLElement) as EditorView;
    view.dispatch({ changes: { from: 0, insert: '-- x\n' } });
    await screen.findByText('Alterações não salvas');
    await user.click(within(screen.getByRole('navigation', { name: 'Trilha de navegação' })).getByRole('link', { name: 'Consultas' }));
    const dialog = await screen.findByRole('dialog', { name: 'Sair sem salvar?' });
    await user.click(within(dialog).getByRole('button', { name: 'Ficar' }));
    expect(router.state.location.pathname).toContain('/query/');
  });
});

describe('Consultas: execução, erros e limites', () => {
  async function runIt(extra: Route[], url = URL_LAKE) {
    const user = userEvent.setup();
    const mock = installFetch(base(extra));
    const view = renderApp(url);
    await user.click(await screen.findByRole('button', { name: 'Executar' }, SLOW));
    return { user, mock, ...view };
  }

  it('sends the typed values: comma decimals, lists, and leaves an empty optional number out', () => {
    const vars = [
      { name: 'A', label: 'A', type: 'float', default: '', required: false },
      { name: 'B', label: 'B', type: 'list_string', default: '', required: false },
      { name: 'C', label: 'C', type: 'int', default: '', required: false },
      { name: 'D', label: 'D', type: 'datetime', default: '', required: true },
      { name: 'E', label: 'E', type: 'string', default: '', required: false },
    ];
    expect(toRunVariables(vars, { A: '0,5', B: 'x, y', C: '', D: '2026-11-30 10:00', E: '' })).toEqual([
      { name: 'A', type: 'float', value: '0.5' },
      { name: 'B', type: 'list_string', value: ['x', 'y'] },
      { name: 'D', type: 'datetime', value: '2026-11-30T10:00:00.000Z' },
      { name: 'E', type: 'string', value: '' },
    ]);
  });

  it('does not take __proto__ or constructor as a ready query', () => {
    expect(builtinQuery('builtin:prevalence___proto__')).toBeNull();
    expect(builtinQuery('builtin:prevalence_constructor')).toBeNull();
  });

  it('opens a query whose default came as a number (the system library sent 1000) and runs with it', async () => {
    const numeric = { ...lake, variables: [lake.variables[0], { ...lake.variables[1], default: 1000 as unknown as string }] };
    const { mock } = await runIt([
      ['GET', '/api/hunt/library', () => json(200, { ...LIBRARY, queries: [numeric, live] })],
      ['POST', '/api/hunt/runs', () => json(202, { id: 'r1', status: 'queued' })],
      ['GET', '/api/hunt/runs/r1', () => json(200, run())],
    ]);
    expect(screen.queryByText(/Não foi possível abrir esta página/)).toBeNull();
    await waitFor(() => expect(mock.calls.some((c) => c.method === 'POST' && c.url.includes('/api/hunt/runs'))).toBe(true));
    const body = mock.calls.find((c) => c.method === 'POST' && c.url.includes('/api/hunt/runs'))?.body as { variables: { name: string; value: unknown }[] };
    expect(String(body.variables.find((v) => v.name === 'Port')?.value)).toBe('1000');
  });

  it('marks the line of a 422 sql_invalid on the run and sends to the SQL tab', async () => {
    await runIt([
      ['POST', '/api/hunt/runs', () => json(422, { error: { code: 'sql_invalid', message: 'tabela crua', detail: { line: 1, column: 20, token: 'process' } } })],
    ]);
    expect(await screen.findByText(/Linha 1, coluna 20: tabela crua/)).toBeInTheDocument();
    expect(await screen.findByRole('tab', { name: 'SQL', selected: true }, SLOW)).toBeInTheDocument();
  });

  it('keeps the error of the run when the background check of the same SQL would answer later', async () => {
    const { mock } = await runIt([
      ['POST', '/api/hunt/runs', () => json(422, { error: { code: 'sql_invalid', message: 'tabela crua', detail: { line: 1, column: 20, token: 'process' } } })],
    ]);
    expect(await screen.findByText(/Linha 1, coluna 20: tabela crua/)).toBeInTheDocument();
    const checks = () => mock.calls.filter((c) => c.url.includes('/api/hunt/validate')).length;
    const before = checks();
    // além dos 500 ms da validação automática
    await new Promise((resolve) => setTimeout(resolve, 800));
    expect(checks()).toBe(before);
    expect(screen.getByText(/Linha 1, coluna 20: tabela crua/)).toBeInTheDocument();
    expect(screen.queryByText(/SQL válido/)).toBeNull();
  });

  it('says in Portuguese what 429 and a failed run mean, with the server text folded away', async () => {
    const { user } = await runIt([['POST', '/api/hunt/runs', () => apiError(429, 'too_many_runs')]]);
    expect(await screen.findByText(/3 execuções em andamento/)).toBeInTheDocument();
    expect(within(screen.getByRole('alert')).getByText(/3 execuções/)).toBeInTheDocument();
    expect(user).toBeDefined();
  });

  it.each([
    [{ code: 'timeout', message: 'a consulta passou de 30 s' }, /tempo limite \(30 s\)/],
    [{ code: 'memory_limit', message: 'memória' }, /memória demais/],
    ['DB::Exception: Timeout exceeded', /tempo limite/],
  ])('shows a failed run (%j) as a next step and keeps the original under "Detalhes técnicos"', async (error, text) => {
    await runIt([
      ['POST', '/api/hunt/runs', () => json(202, { id: 'r1', status: 'running' })],
      ['GET', '/api/hunt/runs/r1', () => json(200, run({ status: 'error', rows: [], row_count: 0, error }))],
    ]);
    const alert = await screen.findByRole('alert');
    await waitFor(() => expect(within(alert).getByText(text)).toBeInTheDocument());
    expect(within(alert).getByText('Detalhes técnicos')).toBeInTheDocument();
  });

  it.each([
    ['hunting_unavailable', 503, /provision-roles/],
    ['too_many_runs_tenant', 429, /organização já tem execuções demais/],
    ['rate_limited', 429, /30 execuções por minuto/],
    ['result_quota', 429, /512 MiB/],
  ])('maps the API code %s to a next step in Portuguese', async (code, status, text) => {
    await runIt([['POST', '/api/hunt/runs', () => apiError(status, code, 'texto original')]]);
    expect(await screen.findByText(text)).toBeInTheDocument();
    expect(within(screen.getByRole('alert')).getByText('Detalhes técnicos')).toBeInTheDocument();
  });

  it.each([
    ['too_much_data', /dados demais/],
    ['quota_exceeded', /cota de resultados/],
    ['busy', /ocupado/],
  ])('maps the failed-run code %s', async (code, text) => {
    await runIt([
      ['POST', '/api/hunt/runs', () => json(202, { id: 'r1', status: 'running' })],
      ['GET', '/api/hunt/runs/r1', () => json(200, run({ status: 'error', rows: [], row_count: 0, error: { code, message: 'x' } }))],
    ]);
    await waitFor(() => expect(within(screen.getByRole('alert')).getByText(text)).toBeInTheDocument());
  });

  it('says the run shows as "(modificada)" when the server says its SQL no longer matches the query', async () => {
    installFetch(base([['GET', '/api/hunt/runs/r1', () => json(200, run({ ref_matches: false }))]]));
    renderApp(`${URL_LAKE}?run=r1`);
    expect(await screen.findByText(/Processos X \(modificada\)/, undefined, SLOW)).toBeInTheDocument();
  });

  it('says so when the result expired or came back empty', async () => {
    installFetch(base([['GET', '/api/hunt/runs/r1', () => json(200, run({ expired: true, rows: [], row_count: 0 }))]]));
    const first = renderApp(`${URL_LAKE}?run=r1`);
    expect(await screen.findByText(/expirou/, undefined, SLOW)).toBeInTheDocument();
    first.unmount();
    installFetch(base([['GET', '/api/hunt/runs/r1', () => json(200, run({ rows: [], row_count: 0 }))]]));
    renderApp(`${URL_LAKE}?run=r1`);
    expect(await screen.findByText(/não devolveu linhas/, undefined, SLOW)).toBeInTheDocument();
  });

  it('warns when the result hit the limit, with how much there was to read, and labels the histogram', async () => {
    installFetch(base([['GET', '/api/hunt/runs/r1', () => json(200, run({ row_count: 2 }))]]));
    renderApp(`${URL_LAKE}?run=r1&limit=1000`);
    await screen.findByRole('table', { name: 'Resultado da consulta' }, SLOW);
    expect(screen.queryByText(/Pode haver mais/)).not.toBeInTheDocument();
    cleanupRender();
    installFetch(base([['GET', '/api/hunt/runs/r1', () => json(200, run({ truncated: true }))]]));
    renderApp(`${URL_LAKE}?run=r1`);
    expect(await screen.findByText(/Pode haver mais/, undefined, SLOW)).toHaveTextContent('cerca de 500.000 linhas');
    expect(screen.getByText(/resultado cortado no limite/)).toBeInTheDocument();
  });

  it('warns about a wide window with nothing restricting it, and lets the analyst go on or narrow it', async () => {
    const user = userEvent.setup();
    const mock = installFetch(base([['POST', '/api/hunt/runs', () => json(202, { id: 'r1', status: 'running' })], ['GET', '/api/hunt/runs/r1', () => json(200, run())]]));
    renderApp(`${URL_LAKE}?range=7d&v.Device=%25`);
    await user.click(await screen.findByRole('button', { name: 'Executar' }, SLOW));
    expect(await screen.findByText(/sem nenhum filtro nas variáveis/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/hunt/runs')).toHaveLength(0);
    await user.click(screen.getByRole('button', { name: 'Restringir a 24 h' }));
    await waitFor(() => expect(mock.to('POST', '/api/hunt/runs')).toHaveLength(1));
    const b = mock.to('POST', '/api/hunt/runs')[0].body as Record<string, string>;
    expect(Date.parse(b.to) - Date.parse(b.from)).toBe(86_400_000);
  });

  it('retries a failed poll and stops asking when the page goes away', async () => {
    let calls = 0;
    const mock = installFetch(
      base([
        [
          'GET',
          '/api/hunt/runs/r1',
          () => {
            calls += 1;
            return calls === 1 ? apiError(502, 'bad_gateway') : json(200, run());
          },
        ],
      ]),
    );
    const view = renderApp(`${URL_LAKE}?run=r1`);
    await screen.findByRole('table', { name: 'Resultado da consulta' }, SLOW);
    expect(mock.to('GET', '/api/hunt/runs/r1').length).toBeGreaterThanOrEqual(2);
    view.unmount();
    const after = mock.to('GET', '/api/hunt/runs/r1').length;
    await new Promise((r) => setTimeout(r, 60));
    expect(mock.to('GET', '/api/hunt/runs/r1')).toHaveLength(after);
  });

  it('announces the run in a status region that is always there, and Ctrl+Enter runs', async () => {
    const mock = installFetch(base([['POST', '/api/hunt/runs', () => json(202, { id: 'r1', status: 'running' })], ['GET', '/api/hunt/runs/r1', () => json(200, run())]]));
    renderApp(URL_LAKE);
    await screen.findByRole('button', { name: 'Executar' }, SLOW);
    const status = screen.getAllByRole('status').find((s) => s.classList.contains('sr-only')) as HTMLElement;
    expect(screen.getByRole('alert')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('tab', { name: 'SQL' }));
    await screen.findByLabelText('SQL da consulta');
    const content = document.querySelector('.cm-content') as HTMLElement;
    fireEvent.keyDown(content, { key: 'Enter', ctrlKey: true });
    await waitFor(() => expect(mock.to('POST', '/api/hunt/runs')).toHaveLength(1));
    await waitFor(() => expect(status).toHaveTextContent('Consulta concluída: 2 linhas.'));
  });

  it('warns when the result came from another SQL than the one in the editor', async () => {
    window.sessionStorage.setItem('openedr.queries.run.r1', JSON.stringify({ sql: 'SELECT 1 FROM process', limit: 1000 }));
    installFetch(base([['GET', '/api/hunt/runs/r1', () => json(200, run())]]));
    renderApp(`${URL_LAKE}?run=r1`);
    expect(await screen.findByText(/veio de um SQL diferente/, undefined, SLOW)).toBeInTheDocument();
    expect(screen.getByText('Ver o SQL desta execução')).toBeInTheDocument();
  });

  it('runs a ready pivot query by itself, but ignores autorun on any other query', async () => {
    const mock = installFetch(base([['POST', '/api/hunt/runs', () => json(202, { id: 'r1', status: 'running' })], ['GET', '/api/hunt/runs/r1', () => json(200, run())]]));
    const first = renderApp('/investigation/queries/query/builtin%3Aprevalence_ip?v.IP=203.0.113.7&range=30d&autorun=1');
    await waitFor(() => expect(mock.to('POST', '/api/hunt/runs')).toHaveLength(1), SLOW);
    first.unmount();
    renderApp(`${URL_LAKE}?autorun=1`);
    await screen.findByRole('button', { name: 'Executar' }, SLOW);
    await new Promise((r) => setTimeout(r, 50));
    expect(mock.to('POST', '/api/hunt/runs')).toHaveLength(1);
  });
});

function cleanupRender() {
  cleanup();
}

describe('Consultas: ao vivo (segurança operacional)', () => {
  const devices = (n: number) =>
    Array.from({ length: n }, (_, i) => deviceFixture({ id: `d${i}`, hostname: `h${i}`, os: i === 0 ? 'windows' : 'linux' }));
  function liveRoutes(eligible: number, extra: Route[] = []): Route[] {
    return base([
      ...extra,
      ['GET', '/api/devices', () => json(200, { items: devices(3), total: 3 })],
      [
        'POST',
        '/api/live-discover/targets/preview',
        () => json(200, { matched: eligible, eligible, offline: 0, inactive: 0, too_many: false, max: 500, devices: [{ id: 'd1', hostname: 'h1', online: true, group: null, tags: null }] }),
      ],
      [
        'POST',
        '/api/live-discover/runs',
        () => json(201, { run: { id: 'lr1', name: 'x', query_ref: null, sql: '', reason: '', target: {}, online_only: true, device_count: eligible, created_by: null, created_at: '2026-11-30T10:00:00Z', state: 'running', counts: { pending: 1, running: 0, succeeded: 0, failed: 0, rejected: 0, expired: 0, cancelled: 0 } }, skipped: [] }),
      ],
      ['GET', '/api/live-discover/runs/lr1', () => apiError(500, 'x')],
    ]);
  }

  it('hides the devices of another system and says how many', async () => {
    installFetch(liveRoutes(1));
    renderApp(URL_LIVE);
    expect(await screen.findByText(/1 fora por sistema/, undefined, SLOW)).toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: /h0/ })).not.toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: /h1/ })).toBeInTheDocument();
  });

  it('sends the comment and the chosen comparison, and can test on one device', async () => {
    const user = userEvent.setup();
    const mock = installFetch(liveRoutes(1));
    renderApp(`${URL_LIVE}?v.name=bash&m.name=contains`);
    await user.click(await screen.findByRole('checkbox', { name: /h1/ }, SLOW));
    await user.type(screen.getByLabelText(/Comentário \(opcional/), 'triagem INC-1');
    await screen.findByRole('button', { name: 'Executar em 1 dispositivo' });
    await user.click(screen.getByRole('button', { name: 'Testar em 1 dispositivo' }));
    await waitFor(() => expect(mock.to('POST', '/api/live-discover/runs')).toHaveLength(1));
    const body = mock.to('POST', '/api/live-discover/runs')[0].body as Record<string, unknown>;
    expect(body.match).toEqual({ name: 'contains' });
    expect(body.target).toEqual({ device_ids: ['d1'] });
    expect(String(body.reason)).toContain('triagem INC-1');
  });

  it('asks for a confirmation above 10 devices because a live run cannot be cancelled', async () => {
    const user = userEvent.setup();
    const mock = installFetch(liveRoutes(40));
    renderApp(URL_LIVE);
    await user.click(await screen.findByRole('checkbox', { name: /h1/ }, SLOW));
    await user.click(await screen.findByRole('button', { name: 'Executar em 40 dispositivos' }));
    const dialog = await screen.findByRole('dialog', { name: 'Executar em 40 dispositivos?' });
    expect(within(dialog).getByText(/não pode ser cancelada/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/live-discover/runs')).toHaveLength(0);
    await user.click(within(dialog).getByRole('button', { name: 'Executar em 40 dispositivos' }));
    await waitFor(() => expect(mock.to('POST', '/api/live-discover/runs')).toHaveLength(1));
  });
});

describe('Consultas: redirecionamentos levam o state', () => {
  it('keeps the SQL a reopened run carries to the new page', async () => {
    installFetch(base());
    const { router } = renderApp('/investigation/live-discover/new?source=live');
    await waitFor(() => expect(router.state.location.pathname).toBe('/investigation/queries/new'), SLOW);
    router.navigate('/investigation/live-discover/new?v.x=1', { state: { sql: 'SELECT 1', title: 'Reaberta' } });
    await waitFor(() => expect(router.state.location.pathname).toBe('/investigation/queries/new'));
    expect(router.state.location.search).toContain('v.x=1');
    expect((router.state.location.state as { sql?: string }).sql).toBe('SELECT 1');
    expect(router.state.location.pathname).toBe('/investigation/queries/new');
  });
});
