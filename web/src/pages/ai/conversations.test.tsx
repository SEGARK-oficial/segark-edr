import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import {
  FX_ACCESS,
  FX_ACCESSES,
  FX_CAPTURE,
  FX_ERASURES,
  FX_GRANTS,
  FX_KEY_CODE,
  FX_SEARCH,
  FX_TREE,
  FX_TREE_MISSING,
  fxSessionDetail,
  fxSessions,
  fxSettings,
} from './conversationFixtures';

// Sessões de IA (investigação de conversas com IA). Dados fictícios (conversationFixtures.ts).

vi.setConfig({ testTimeout: 30_000 });

const SESSION = `/api/ai/conversations/sessions/${FX_KEY_CODE}`;

function routes(opts: { role?: 'analyst' | 'admin'; granted?: boolean; tree?: typeof FX_TREE } = {}, extra: Route[] = []): Route[] {
  const granted = opts.granted ?? false;
  return [
    ...sessionRoutes(opts.role ?? 'analyst'),
    ...extra,
    ['GET', '/api/ai/conversations/sessions', (c) => json(200, fxSessions(new URL(c.url, 'https://console.test')))],
    ['GET', SESSION, (c) => json(200, fxSessionDetail(granted, c.query.get('access') === FX_ACCESS.id))],
    ['GET', `${SESSION}/tree`, () => json(200, opts.tree ?? FX_TREE)],
    ['GET', '/api/ai/conversations/settings', () => json(200, fxSettings(granted))],
    ['GET', '/api/ai/conversations/capture', () => json(200, FX_CAPTURE)],
    ['GET', '/api/ai/conversations/grants', () => json(200, { items: FX_GRANTS })],
    ['GET', '/api/ai/conversations/accesses', () => json(200, { items: FX_ACCESSES })],
    ['GET', '/api/ai/conversations/erasures', () => json(200, { items: FX_ERASURES })],
    ['GET', '/api/users', () => json(200, { items: [], total: 0, limit: 200, offset: 0 })],
    ['POST', '/api/ai/conversations/access', () => json(200, FX_ACCESS)],
    ['POST', '/api/ai/conversations/search', () => json(200, FX_SEARCH)],
  ];
}

describe('Sessões de IA: lista', () => {
  it('shows volume columns and signals, and the risk tiles filter the list through the URL', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes());
    renderApp('/ai/conversas');
    const table = await screen.findByRole('table', { name: /Sessões de IA/ });
    expect(within(table).getAllByRole('row')).toHaveLength(5);
    // a sessão só do gateway MCP aponta a conversa do cliente onde as chamadas foram juntadas
    expect(within(table).getByText(/parte da sessão/)).toHaveTextContent('parte da sessão 5e0c9a7b');
    const row = within(table).getByRole('row', { name: /pagamentos/ });
    // só o que pede uma pessoa vira selo, com a contagem; máscara e perda são texto
    const [, , attention, events, calls] = within(row).getAllByRole('cell');
    expect([...attention.querySelectorAll('.badge')].map((b) => b.textContent)).toEqual(['1 chamada negada', '1 ação destrutiva', 'Segredo mascarado pela plataforma']);
    expect(attention.querySelector('.cell-sub')).toHaveTextContent('4 segredos mascarados');
    expect(attention.querySelector('.cell-sub')).toHaveTextContent('3 eventos perdidos ou cortados');
    expect([events.textContent, calls.textContent]).toEqual(['12', '4']);
    const tiles = screen.getByRole('group', { name: /Sinais que pedem atenção/ });
    const denied = within(tiles).getByRole('button', { name: /Chamada negada/ });
    await vi.waitFor(() => expect(denied).toHaveTextContent('1'));
    await user.click(denied);
    expect(denied).toHaveAttribute('aria-pressed', 'true');
    await vi.waitFor(() => expect(mock.to('GET', '/api/ai/conversations/sessions').at(-1)?.query.get('risk')).toBe('denied'));
    expect(await screen.findByText(/sess(ão|ões) nos últimos 7 dias com estes filtros/)).toBeInTheDocument();
    // o filtro ativo está à vista e sai com um clique
    await user.click(within(screen.getByRole('list', { name: 'Filtros ativos' })).getByRole('button', { name: 'Remover o filtro Chamada negada' }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/ai/conversations/sessions').at(-1)?.query.get('risk')).toBeNull());
    expect(screen.queryByRole('list', { name: 'Filtros ativos' })).toBeNull();
  });

  it('keeps the text filters in the URL and sends them to the API', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes());
    renderApp('/ai/conversas');
    await screen.findByRole('table', { name: /Sessões de IA/ });
    await user.type(screen.getByRole('textbox', { name: 'Usuário' }), 'ana');
    // os menos usados começam recolhidos
    expect(screen.queryByRole('combobox', { name: 'Origem' })).toBeNull();
    await user.click(screen.getByRole('button', { name: /Mais filtros/ }));
    await user.selectOptions(screen.getByRole('combobox', { name: 'Origem' }), 'hook');
    await user.type(screen.getByRole('textbox', { name: 'Usuário' }), 'b');
    await user.click(screen.getByRole('button', { name: 'Aplicar' }));
    await vi.waitFor(() => {
      const last = mock.to('GET', '/api/ai/conversations/sessions').at(-1);
      expect(last?.query.get('user')).toBe('anab');
      expect(last?.query.get('source')).toBe('hook');
    });
  });

  it('content search needs the permission: without it, it says why and never calls the API', async () => {
    const mock = installFetch(routes());
    renderApp('/ai/conversas?tab=busca');
    expect(await screen.findByText(/precisa da permissão/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Buscar' })).toBeNull();
    expect(mock.to('POST', '/api/ai/conversations/search')).toHaveLength(0);
  });

  it('content search asks for a justification and shows masked snippets', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes({ granted: true }));
    renderApp('/ai/conversas?tab=busca');
    await user.type(await screen.findByRole('searchbox', { name: /Texto a procurar/ }), 'git push');
    await user.click(screen.getByRole('button', { name: 'Buscar' }));
    expect(await screen.findByText(/pelo menos 10 caracteres/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/ai/conversations/search')).toHaveLength(0);
    await user.type(screen.getByRole('textbox', { name: /Justificativa/ }), 'Procurar outros pushes forçados');
    await user.click(screen.getByRole('button', { name: 'Buscar' }));
    const hits = await screen.findByRole('list', { name: 'Trechos encontrados' });
    expect(hits).toHaveTextContent('git push --force');
    expect(mock.to('POST', '/api/ai/conversations/search')[0].body).toMatchObject({ q: 'git push', justification: 'Procurar outros pushes forçados' });
  });

  it('privacy: admins see grants, accesses and erasures; analysts only the policy and retention', async () => {
    installFetch(routes({ role: 'admin' }));
    const { unmount } = renderApp('/ai/conversas?tab=privacidade');
    expect(await screen.findByRole('table', { name: /Concessões/ })).toHaveTextContent('Diego Exemplo');
    expect(screen.getByRole('table', { name: /Acessos ao conteúdo/ })).toHaveTextContent('git push --force');
    expect(screen.getByRole('table', { name: /Exclusões por titular/ })).toHaveTextContent('joao.antigo');
    expect(screen.getByRole('list', { name: /Reduções/ })).toHaveTextContent('grupo Jurídico: Só metadados');
    expect(screen.getByRole('list', { name: /Reduções/ })).toHaveTextContent('usuários maria.souza: Desligada');
    expect(screen.getByText('relativo ao home (~)')).toBeInTheDocument();
    unmount();
    const mock = installFetch(routes({ role: 'analyst' }));
    renderApp('/ai/conversas?tab=privacidade');
    expect(await screen.findByText(/só administradores/)).toBeInTheDocument();
    expect(mock.to('GET', '/api/ai/conversations/grants')).toHaveLength(0);
  });
});

describe('Sessões de IA: sessão', () => {
  it('without the permission shows only metadata, hashes and mask counts', async () => {
    installFetch(routes());
    renderApp(`/ai/conversas/${FX_KEY_CODE}`);
    expect(await screen.findByText(/Conteúdo restrito: requer a permissão/, { selector: 'p.conv-banner' })).toBeInTheDocument();
    expect(screen.getAllByText('Conteúdo restrito: requer a permissão Ver conteúdo de IA.').length).toBeGreaterThan(3);
    expect(screen.queryByText(/faturas ORDER BY/)).toBeNull();
    expect(screen.queryByRole('button', { name: 'Ver conteúdo…' })).toBeNull();
    expect(screen.getAllByText(/máscaras: aws_key × 1/).length).toBeGreaterThan(0);
    expect(screen.getByText(/segredo mascarado pela plataforma/)).toBeInTheDocument();
  });

  it('the justification dialog validates, calls the API and shows the content with the access banner', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes({ granted: true }));
    renderApp(`/ai/conversas/${FX_KEY_CODE}`);
    const open = await screen.findByRole('button', { name: 'Ver conteúdo…' });
    await user.click(open);
    const dialog = screen.getByRole('dialog', { name: 'Ver o conteúdo desta sessão' });
    await user.click(within(dialog).getByRole('button', { name: 'Abrir conteúdo' }));
    expect(within(dialog).getByText(/pelo menos 10 caracteres/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/ai/conversations/access')).toHaveLength(0);
    await user.type(within(dialog).getByRole('textbox', { name: /Justificativa/ }), FX_ACCESS.justification);
    await user.click(within(dialog).getByRole('button', { name: 'Abrir conteúdo' }));
    expect(mock.to('POST', '/api/ai/conversations/access')[0].body).toEqual({ session_key: FX_KEY_CODE, justification: FX_ACCESS.justification });
    expect(await screen.findByText(/acesso registrado/, { selector: 'p.conv-banner' })).toBeInTheDocument();
    expect(mock.to('GET', SESSION).at(-1)?.query.get('access')).toBe(FX_ACCESS.id);
    // com a justificativa, o motivo dos marcos (é conteúdo)
    expect(await screen.findByRole('list', { name: 'Marcos da sessão' })).toHaveTextContent(/início \(startup\).*outro motivo \(other\)/);
    // the secret is a mark, never a value; the mark is highlighted
    const marks = document.querySelectorAll('mark.conv-mask');
    expect([...marks].map((m) => m.textContent)).toContain('[AWS_KEY]');
    expect(document.body.textContent).not.toMatch(/AKIA[0-9A-Z]{8,}/);
  });

  it('tool calls are expandable cards with arguments, result and the governance decision', async () => {
    const user = userEvent.setup();
    installFetch(routes({ granted: true }));
    renderApp(`/ai/conversas/${FX_KEY_CODE}`);
    // a chamada negada já vem aberta: argumentos e decisão à vista
    const denied = (await screen.findAllByText('Negada'))[0].closest('details')!;
    expect(denied).toHaveAttribute('open');
    expect(within(denied).getByText('Destrutiva')).toBeInTheDocument();
    expect(within(denied).getByRole('heading', { name: 'Argumentos' })).toBeInTheDocument();
    expect(within(denied).getByRole('heading', { name: 'Resultado' })).toBeInTheDocument();
    expect(within(denied).getByText(/Decisão da política: negada, no cliente de IA\. Efeito: não encaminhada/)).toBeInTheDocument();
    await user.click(within(denied).getByText(/Chamada de ferramenta/));
    expect(denied).not.toHaveAttribute('open');
    const allowed = screen.getByText('run_query').closest('details')!;
    expect(allowed).not.toHaveAttribute('open');
    // the subagent's own call is nested under it
    expect(document.querySelectorAll('.conv-nested').length).toBeGreaterThan(0);
  });

  it('the risk tab goes back to the turn and the tree links to the conversation and the process', async () => {
    const user = userEvent.setup();
    installFetch(routes());
    renderApp(`/ai/conversas/${FX_KEY_CODE}?tab=risco`);
    const [go] = await screen.findAllByRole('button', { name: /Ir ao turno: Chamada de ferramenta Bash/ });
    await user.click(go);
    await vi.waitFor(() => expect(document.activeElement?.id).toMatch(/^evt-/));
    expect(document.activeElement).toHaveAttribute('open');

    await user.click(screen.getByRole('tab', { name: 'Árvore de chamadas' }));
    const tree = await screen.findByRole('list', { name: 'Árvore de chamadas da sessão' });
    expect(within(tree).getByText('db.interno.example:5432')).toBeInTheDocument();
    expect(within(tree).getByText(/vínculo: janela de tempo/)).toBeInTheDocument();
    expect(within(tree).getByRole('link', { name: 'Árvore do processo' })).toHaveAttribute('href', expect.stringContaining('guid=9f3a1c2e'));
    expect(screen.getByText(/Vínculos não provados/)).toBeInTheDocument();
  });

  it('one item per fact: the prompt and the denied call seen by the transcript and the hook appear once, with the sources', async () => {
    const user = userEvent.setup();
    installFetch(routes());
    renderApp(`/ai/conversas/${FX_KEY_CODE}`);
    await screen.findAllByText('Negada');
    // 16 eventos de origem, 12 itens, um turno; SessionStart e SessionEnd são marcos, não turnos nem mensagens
    expect(screen.getAllByRole('article', { name: /^Pergunta/ })).toHaveLength(1);
    expect(screen.getByRole('heading', { name: 'Turno 1' })).toBeInTheDocument();
    expect(screen.queryByRole('heading', { name: 'Turno 2' })).toBeNull();
    expect(screen.queryByRole('article', { name: /^Sistema/ })).toBeNull();
    expect(screen.getByText(/12 itens da conversa \(16 eventos de origem\)/)).toBeInTheDocument();
    const marks = screen.getByRole('list', { name: 'Marcos da sessão' });
    // o motivo (startup, other) é conteúdo: sem a justificativa, só o marco e a hora
    expect(marks).toHaveTextContent(/Sessão iniciada.*Sessão encerrada/);
    expect(marks).not.toHaveTextContent(/startup/);
    // o selo discreto das fontes
    const prompt = screen.getByRole('article', { name: /^Pergunta/ });
    expect(within(prompt).getByText('histórico + ao vivo')).toBeInTheDocument();
    // "ver eventos de origem" mostra os eventos crus ligados, com o event_id do agente
    const origin = within(prompt).getByText(/Ver eventos de origem \(2\)/);
    await user.click(origin);
    const list = origin.closest('details')!;
    expect(list).toHaveAttribute('open');
    expect(within(list).getByText('Histórico do cliente')).toBeInTheDocument();
    expect(within(list).getByText('Ao vivo, pelo cliente')).toBeInTheDocument();
    expect(within(list).getAllByText(/event_id do agente/)).toHaveLength(2);
    const denied = screen.getAllByText('Negada')[0].closest('details')!;
    expect(within(denied).getAllByText('histórico + ao vivo').length).toBeGreaterThan(0);
  });

  it('the timeline shows the session milestones and the sources of each item', async () => {
    installFetch(routes());
    renderApp(`/ai/conversas/${FX_KEY_CODE}?tab=linha`);
    const tl = await screen.findByRole('list', { name: 'Linha do tempo da sessão' });
    const rows = within(tl).getAllByRole('listitem');
    expect(rows[0]).toHaveTextContent('Sessão iniciada');
    expect(rows.at(-1)).toHaveTextContent('Sessão encerrada');
    expect(rows).toHaveLength(14); // 12 itens e 2 marcos
  });

  it('the tree explains processes missing from the data lake and offers the pivots by process_guid and instance', async () => {
    installFetch(routes({ tree: FX_TREE_MISSING }));
    renderApp(`/ai/conversas/${FX_KEY_CODE}?tab=arvore`);
    const box = (await screen.findByRole('heading', { name: 'Processos fora do data lake' })).closest('section')!;
    expect(box).toHaveTextContent(/chegou sem a telemetria de processos do host/);
    const find = within(box).getByRole('link', { name: 'Procurar o processo na busca de eventos' });
    expect(decodeURIComponent(find.getAttribute('href')!)).toContain('f=process_guid~eq~9f3a1c2e:4242:1234567');
    expect(decodeURIComponent(within(box).getByRole('link', { name: /mesma instância/ }).getAttribute('href')!)).toContain(
      'feed=exec_ai_tool_calls',
    );
    // a explicação não se repete na lista de vínculos não provados
    expect(screen.queryByText(/Vínculos não provados/)).toBeNull();
  });

  it('opens on the event of the link (?evento=), and says when that event is not in the session', async () => {
    installFetch(routes());
    const first = renderApp(`/ai/conversas/${FX_KEY_CODE}?evento=${fxSessionDetail().items[1].id}`);
    await vi.waitFor(() => expect(document.activeElement?.id).toBe(`evt-${fxSessionDetail().items[1].id.slice(0, 16)}`));
    expect(document.activeElement).toHaveClass('conv-focus');
    first.unmount();
    installFetch(routes());
    renderApp(`/ai/conversas/${FX_KEY_CODE}?evento=nao-existe`);
    expect(await screen.findByText(/O evento deste link não está nesta sessão/)).toBeInTheDocument();
  });

  it('an injection sign is an observation, never a promise of protection', async () => {
    const d = fxSessionDetail();
    d.items[0] = { ...d.items[0], injection: [{ kind: 'injection_instruction', count: 2 }, { kind: 'injection_hidden_text', count: 1 }] };
    d.session = { ...d.session, signals: ['injection_signals', 'loss'] };
    installFetch([['GET', `/api/ai/conversations/sessions/${FX_KEY_CODE}`, () => json(200, d)], ...routes()]);
    renderApp(`/ai/conversas/${FX_KEY_CODE}`);
    const note = (await screen.findByText('Indício de injeção de instrução:')).closest('p')!;
    expect(note).toHaveTextContent('texto com ordens para a IA (2 vezes), texto escondido');
    expect(note).toHaveTextContent('nada foi bloqueado');
    // no cabeçalho, só o sinal que pede atenção é selo; fontes, captura e perda são texto
    const meta = document.querySelector('.page-meta')!;
    expect([...meta.querySelectorAll('.badge')].map((b) => b.textContent)).toEqual(['Indício de injeção']);
    expect(meta).toHaveTextContent('Perda ou corte');
  });
});

describe('Sessões de IA: a captura diz onde a política não vale', () => {
  it('counts the Windows hosts that do not follow it, says when it was not measured, and is quiet when all do', async () => {
    const capture = (windows_hosts: unknown): Route[] => [['GET', '/api/ai/conversations/capture', () => json(200, { ...FX_CAPTURE, windows_hosts })]];
    const unsupported_hosts = [
      { device_id: 'd-win', hostname: 'estacao-win-ficticia', os: 'windows', agent_version: '3.2.0' },
      { device_id: 'd-lin', hostname: 'servidor-ficticio', os: 'linux', agent_version: '3.1.0' },
    ];
    installFetch(routes({ role: 'admin' }, [['GET', '/api/ai/conversations/capture', () => json(200, { ...FX_CAPTURE, windows_hosts: { total: 7, honoring: 4, not_honoring: 3 }, unsupported_hosts })]]));
    const first = renderApp('/ai/politicas?tab=captura');
    expect(await screen.findByText(/3 hosts Windows ainda não seguem esta política \(de 7\)/)).toBeInTheDocument();
    // a lista é a dos que não seguem, não a de todos os Windows
    expect(screen.getByRole('link', { name: 'estacao-win-ficticia' })).toHaveAttribute('href', '/devices/d-win');
    expect(screen.queryByRole('link', { name: 'servidor-ficticio' })).toBeNull();
    expect(screen.getByRole('link', { name: 'Ver os hosts Windows' })).toHaveAttribute('href', '/devices?platform=windows');
    first.unmount();
    installFetch(routes({ role: 'admin' }, capture(null)));
    const second = renderApp('/ai/politicas?tab=captura');
    expect(await screen.findByText(/Não foi medido quantos hosts Windows/)).toBeInTheDocument();
    second.unmount();
    installFetch(routes({ role: 'admin' }, capture({ total: 7, honoring: 7, not_honoring: 0 })));
    renderApp('/ai/politicas?tab=captura');
    expect(await screen.findByText('Limite por mensagem')).toBeInTheDocument();
    expect(screen.queryByText(/hosts? Windows/)).toBeNull();
  });
});
