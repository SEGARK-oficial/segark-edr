import { act, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { apiError, installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { FX_DEVICE, FX_HOST } from './aiFixtures';
import {
  FX_BINDING_HASH,
  FX_COVERAGE,
  FX_HOSTS,
  FX_LOCK,
  FX_PENDING,
  FX_POLICY,
  FX_SUMMARY,
  FX_SIMULATION,
  fromNow,
  fxApproval,
  fxCalls,
  fxLock,
  fxPending,
} from './governanceFixtures';

// Dados fictícios (governanceFixtures.ts).

// Formulários grandes (editor da política, simulação, trava) digitados no jsdom: mais lentos que o padrão de 5 s.
vi.setConfig({ testTimeout: 30_000 });

function routes(role: 'analyst' | 'responder' | 'admin' = 'responder', extra: Route[] = []): Route[] {
  return [
    ...sessionRoutes(role),
    ...extra,
    ['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, items: [fxPending()], total: 1 })],
    ['GET', '/api/ai/governance/approvals', () => json(200, { items: [fxApproval()], total: 1, limit: 20, offset: 0 })],
    ['GET', '/api/ai/governance/changed-tools', () => json(200, { available: true, items: [], total: 0 })],
    ['GET', '/api/ai/governance/auto-locks', () => json(200, { available: true, items: [], total: 0, now: fromNow(0) })],
    ['GET', '/api/ai/governance/calls', () => json(200, fxCalls())],
    ['GET', '/api/ai/governance/coverage', () => json(200, FX_COVERAGE)],
    ['GET', '/api/ai/governance/hosts', () => json(200, { items: FX_HOSTS })],
    ['GET', '/api/ai/governance/locks', () => json(200, { items: [fxLock()], total: 1, limit: 25, offset: 0 })],
    ['GET', '/api/ai/governance/policy', () => json(200, FX_POLICY)],
  ];
}

/** O valor de um par rotulado do cartão da chamada. */
const fact = (item: HTMLElement, label: string) => within(item).getByText(label, { selector: '.ai-call-facts dt' }).nextElementSibling as HTMLElement;

describe('Governança ativa de IA: aprovações', () => {
  it('shows a held call by its redacted summary and approves it bound to the binding hash', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('responder', [['POST', '/api/ai/governance/approvals', () => json(200, fxApproval({ state: 'awaiting_second', second: null }))]]),
    );
    renderApp('/ai/ativa');
    expect(await screen.findByRole('heading', { name: 'Aprovações e resposta', level: 1 })).toBeInTheDocument();
    const inbox = await screen.findByRole('list', { name: 'Chamadas retidas' });
    const item = within(inbox).getAllByRole('listitem')[0];
    // what will happen, where, by whom, until when and how many people are missing, each under its own label
    expect(within(item).getByRole('heading', { name: 'Apagar ou sobrescrever dados com delete_branch no servidor repositorio-ficticio 1.4.2' })).toBeInTheDocument();
    expect(within(item).getByText('Ação destrutiva')).toBeInTheDocument();
    expect(within(item).getByText('vence em 6 min')).toBeInTheDocument();
    expect(fact(item, 'Host')).toHaveTextContent(FX_HOST);
    expect(fact(item, 'Agente de IA')).toHaveTextContent('Claude Code, pelo gateway MCP');
    // only the key names: never an argument value
    expect(fact(item, 'Argumentos')).toHaveTextContent(/^branch, repo$/);
    expect(fact(item, 'Regra')).toHaveTextContent('g-destrutiva');
    expect(fact(item, 'Aprovação')).toHaveTextContent('0 de 2 · faltam duas pessoas');
    // the size and the hash are for support: folded
    const tech = within(item).getByText('Detalhes técnicos').closest('details')!;
    expect(tech).not.toHaveAttribute('open');
    expect(within(tech).getByText('41 bytes')).toBeInTheDocument();
    expect(within(tech).getByText(FX_BINDING_HASH)).toBeInTheDocument();
    expect(item).not.toHaveTextContent(/vínculo/i);
    await user.click(within(item).getByRole('button', { name: 'Aprovar…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Aprovar esta chamada' });
    expect(within(dialog).getByText(/uma única/)).toBeInTheDocument();
    expect(within(dialog).getByText(/dois aprovadores/)).toBeInTheDocument();
    // a ação é destrutiva: sem justificativa de 4 caracteres não há como aprovar
    const approve = within(dialog).getByRole('button', { name: 'Aprovar (primeiro operador)' });
    const note = within(dialog).getByRole('textbox', { name: /Justificativa \(obrigatória/ });
    expect(approve).toBeDisabled();
    await user.type(note, 'abc');
    expect(approve).toBeDisabled();
    await user.type(note, 'd: ramo já mesclado');
    await user.click(approve);
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/governance/approvals')).toHaveLength(1));
    expect(mock.to('POST', '/api/ai/governance/approvals')[0].body).toEqual({
      device_id: FX_DEVICE,
      pending_id: FX_PENDING,
      verdict: 'approve',
      binding_hash: FX_BINDING_HASH,
      note: 'abcd: ramo já mesclado',
    });
  });

  it('a non-destructive call keeps the justification optional', async () => {
    const user = userEvent.setup();
    installFetch(routes('responder', [['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, items: [fxPending({ summary: { ...FX_SUMMARY, action: 'write' } })], total: 1 })]]));
    renderApp('/ai/resposta');
    await user.click(await screen.findByRole('button', { name: 'Aprovar…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Aprovar esta chamada' });
    expect(within(dialog).getByRole('textbox', { name: 'Justificativa (opcional)' })).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Aprovar (primeiro operador)' })).toBeEnabled();
  });

  it('leads to the arguments in the session, and says so when there is no conversation or no content', async () => {
    const list = (conversation: unknown, id: string) => ({ ...fxPending({ pending_id: id }), conversation });
    installFetch(
      routes('responder', [
        [
          'GET',
          '/api/ai/governance/approvals/pending',
          () =>
            json(200, {
              available: true,
              total: 3,
              items: [
                list({ session_key: 'ses/1', event_id: 'evt-9', has_content: true }, 'p1'),
                list({ session_key: 'ses2', event_id: 'evt-8', has_content: false }, 'p2'),
                list(null, 'p3'),
              ],
            }),
        ],
      ]),
    );
    renderApp('/ai/resposta');
    expect(await screen.findByRole('link', { name: 'Ver os argumentos na sessão' })).toHaveAttribute('href', '/ai/conversas/ses%2F1?evento=evt-9');
    expect(screen.getByText(/pede a permissão “Ver conteúdo de IA”/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Ver a chamada na sessão' })).toHaveAttribute('href', '/ai/conversas/ses2?evento=evt-8');
    expect(screen.getByText(/só metadados: a sessão mostra o contexto, sem os argumentos/)).toBeInTheDocument();
    expect(screen.getByText(/Sem conversa ligada a esta chamada/)).toBeInTheDocument();
  });

  it('does not read "the conversations did not answer" as "this call has no conversation"', async () => {
    installFetch(
      routes('responder', [
        ['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, total: 1, conversations_available: false, items: [{ ...fxPending(), conversation: null }] })],
      ]),
    );
    renderApp('/ai/resposta');
    expect(await screen.findByText(/As conversas não responderam agora/)).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/Sem conversa ligada a esta chamada/);
  });

  it('asks a second operator, and the first one cannot confirm their own approval', async () => {
    const second = { by: { id: '22222222-2222-4222-8222-222222222222', name: 'Bruno (fictício)' }, at: '2026-12-20T10:01:00Z', id: 'x' };
    installFetch(
      routes('responder', [
        ['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, items: [fxPending({ awaiting_second: { ...second, mine: false } })], total: 1 })],
      ]),
    );
    renderApp('/ai/ativa');
    expect(await screen.findByRole('button', { name: 'Confirmar a aprovação…' })).toBeInTheDocument();
    expect(fact(document.body, 'Aprovação')).toHaveTextContent(/^1 de 2 · Bruno \(fictício\) aprovou \(.+\); falta outra pessoa$/);
  });

  it('the first approver only sees that a second one is missing', async () => {
    installFetch(
      routes('responder', [
        [
          'GET',
          '/api/ai/governance/approvals/pending',
          () => json(200, { available: true, items: [fxPending({ awaiting_second: { by: { id: 'me', name: 'Ana' }, at: '2026-12-20T10:01:00Z', id: 'x', mine: true } })], total: 1 }),
        ],
      ]),
    );
    renderApp('/ai/ativa');
    expect(await screen.findByText('Você aprovou. Falta outro operador confirmar.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Aprovar|Confirmar a aprovação/ })).toBeNull();
  });

  it('an expired call says so and offers no decision', async () => {
    installFetch(
      routes('responder', [['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, items: [fxPending({ pending_at: fromNow(-12), expires_at: fromNow(-2) })], total: 1 })]]),
    );
    renderApp('/ai/resposta');
    expect(await screen.findByText('Prazo vencido')).toBeInTheDocument();
    expect(screen.getByText(/não aceita mais uma decisão sobre esta chamada/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Aprovar|Recusar|Confirmar a aprovação/ })).toBeNull();
    expect(screen.queryByText(/vence em/)).toBeNull();
    expect(fact(document.body, 'Aprovação')).toHaveTextContent(/^0 de 2$/);
  });

  it('a call that expires with the page open loses its buttons, is announced and keeps the focus in the card', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      installFetch(
        routes('responder', [['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, items: [fxPending({ expires_at: fromNow(1.5) })], total: 1 })]]),
      );
      renderApp('/ai/resposta');
      const approve = await screen.findByRole('button', { name: 'Aprovar…' });
      expect(screen.getByText('vence em 1 min')).toHaveClass('is-soon');
      approve.focus();
      await act(() => vi.advanceTimersByTimeAsync(100_000));
      expect(screen.getByText('Prazo vencido')).toBeInTheDocument();
      expect(screen.queryByRole('button', { name: /Aprovar|Recusar/ })).toBeNull();
      expect(screen.getByRole('status', { name: 'Prazos vencidos' })).toHaveTextContent('Prazo vencido: delete_branch em estacao-ficticia-01.');
      expect(screen.getByRole('article')).toHaveFocus();
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ['ahead', 30],
    ['behind', -30],
  ])('counts the deadline on the server clock when this computer is %s', async (_name, skew) => {
    // the server says it is `skew` minutes away from here; the call has 6 minutes left there
    const server = fromNow(-skew);
    installFetch(
      routes('responder', [['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, now: server, items: [fxPending({ expires_at: fromNow(-skew + 6.5) })], total: 1 })]]),
    );
    renderApp('/ai/resposta');
    expect(await screen.findByText('vence em 6 min')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Aprovar…' })).toBeInTheDocument();
  });

  it('several calls come by deadline, the expired ones last', async () => {
    const at = (id: string, min: number) => fxPending({ pending_id: id, expires_at: fromNow(min), summary: { ...FX_SUMMARY, tool: id } });
    installFetch(
      routes('responder', [['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, items: [at('vencida', -1), at('longe', 50.5), at('perto', 1.5), at('meio', 9.5)], total: 9 })]]),
    );
    renderApp('/ai/resposta');
    const inbox = await screen.findByRole('list', { name: 'Chamadas retidas' });
    expect(within(inbox).getAllByRole('heading').map((h) => /com (\S+)/.exec(h.textContent!)![1])).toEqual(['perto', 'meio', 'longe', 'vencida']);
    // a list cut by the server does not pass for the whole
    expect(screen.getByText(/Mostrando 4 de 9/)).toBeInTheDocument();
  });

  it('a binding that does not match can only be refused, and an analyst cannot decide', async () => {
    installFetch(routes('responder', [['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, items: [fxPending({ binding_matches: false })], total: 1 })]]));
    const { unmount } = renderApp('/ai/ativa');
    expect(await screen.findByText(/não pode ser aprovada, só recusada/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Aprovar…' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Recusar…' })).toBeInTheDocument();
    unmount();
    installFetch(routes('analyst'));
    renderApp('/ai/ativa');
    expect(await screen.findByText(/Requer o papel .* para decidir/)).toBeInTheDocument();
  });

  it('the history says the approval was used by the call', async () => {
    installFetch(routes());
    renderApp('/ai/ativa');
    const table = await screen.findByRole('table', { name: /Decisões sobre chamadas retidas/ });
    expect(within(table).getByText('Usada pela chamada')).toBeInTheDocument();
    expect(within(table).getByText(/e Bruno/)).toBeInTheDocument();
    // the call's hash is folded and named, not "vínculo bcbc…" in the row
    expect(table).not.toHaveTextContent(/vínculo/i);
    expect(within(table).getByText(FX_BINDING_HASH).closest('details')).not.toHaveAttribute('open');
  });

  it('says the data lake is down instead of an empty inbox', async () => {
    installFetch(routes('responder', [['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: false, items: [], total: 0 })]]));
    renderApp('/ai/ativa');
    expect(await screen.findByText(/Data Lake está indisponível/)).toBeInTheDocument();
  });
});

describe('Governança ativa de IA: chamadas e cobertura', () => {
  it('an aggregated line says how many calls it stands for', async () => {
    const page = fxCalls();
    const [first] = page.items;
    installFetch(routes('analyst', [['GET', '/api/ai/governance/calls', () => json(200, { ...page, total: 1, counts: { effective: { deny: 1 }, forward_state: {}, reason: {} }, items: [{ ...first, effective: 'deny', contingency: true, represents: 1200 }], calls_by_effective: { deny: 1200 } })]]));
    renderApp('/ai/resposta?tab=chamadas');
    expect(await screen.findByText(/Esta linha vale por 1\.200 chamadas/)).toBeInTheDocument();
    expect(screen.getByText(/1 linha nos últimos/)).toHaveTextContent('1.200 chamadas');
  });

  it('lists the decisions with the reason and the outcome, unknown and invalidated in words', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes());
    renderApp('/ai/ativa?tab=chamadas');
    const table = await screen.findByRole('table', { name: /Chamadas de ferramenta decididas/ });
    expect(within(table).getAllByText('Sem desfecho conhecido').length).toBeGreaterThan(0);
    expect(within(table).getByText('padrão para o que a política não cobre')).toBeInTheDocument();
    expect(within(table).getByText('Seria negada (auditoria)')).toBeInTheDocument();
    expect(within(table).getByText(/Não é uma chamada: a identidade da ferramenta mudou/)).toBeInTheDocument();
    expect(within(table).getByText('desconhecido: resource')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /sem desfecho conhecido/ }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/ai/governance/calls').at(-1)!.query.get('forward_state')).toBe('unknown'));
  });

  it('shows coverage as mediated or without mediation, never as blocked', async () => {
    installFetch(routes());
    renderApp('/ai/ativa?tab=cobertura');
    const table = await screen.findByRole('table', { name: /Cobertura da governança por host/ });
    expect(within(table).getByText('Mediado pelo gateway')).toBeInTheDocument();
    expect(within(table).getByText('Sem mediação')).toBeInTheDocument();
    expect(within(table).getByText('Cliente sem verificação')).toBeInTheDocument();
    expect(screen.getByText('Sem mediação não é bloqueio.')).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/bloquead/i);
  });
});

describe('Governança ativa de IA: trava', () => {
  it('locks with one operator and asks a second for the release', async () => {
    const user = userEvent.setup();
    let released = false;
    const mock = installFetch(
      routes('responder', [
        ['POST', '/api/ai/governance/locks', () => json(201, fxLock({ state: 'locking', created: true }))],
        [
          'POST',
          `/api/ai/governance/locks/${FX_LOCK}/unlock-request`,
          () => {
            released = true;
            return json(200, fxLock({ state: 'unlock_requested' }));
          },
        ],
        ['GET', '/api/ai/governance/locks', () => json(200, { items: [fxLock(released ? { state: 'unlock_requested' } : {})], total: 1, limit: 25, offset: 0 })],
      ]),
    );
    renderApp('/ai/ativa?tab=travas');
    const table = await screen.findByRole('table', { name: /Travas do gateway de ferramentas/ });
    const live = screen.getByRole('status', { name: 'Mudanças das travas' });
    expect(live).toBeEmptyDOMElement();
    expect(within(table).getByText('Travada')).toBeInTheDocument();
    expect(within(table).getByText(/teste: negou \(trava do gateway de ferramentas\), nada encaminhado/)).toBeInTheDocument();
    expect(within(table).getByText(/2 aprovações invalidadas/)).toBeInTheDocument();
    // only hosts that announce the lock are offered
    const host = await screen.findByRole('combobox', { name: /^Host/ });
    expect(within(host).queryByText('estacao-antiga-02')).toBeNull();
    await user.selectOptions(host, FX_DEVICE);
    await user.type(screen.getByRole('textbox', { name: /^Identificador da instância/ }), '1a2b3c4d:4242:99001');
    await user.type(screen.getByRole('textbox', { name: /^Motivo/ }), 'exfiltração suspeita');
    await user.click(screen.getByRole('button', { name: 'Travar agora' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/governance/locks')).toHaveLength(1));
    expect(mock.to('POST', '/api/ai/governance/locks')[0].body).toEqual({
      device_id: FX_DEVICE,
      scope: 'ai_instance',
      target: '1a2b3c4d:4242:99001',
      order_id: null,
      reason: 'exfiltração suspeita',
    });
    expect(await screen.findByText(/Trava enviada: travando/)).toBeInTheDocument();
    await user.click(within(table).getByRole('button', { name: 'Pedir liberação…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Pedir a liberação da trava' });
    expect(within(dialog).getByText(/Outro operador precisa confirmar/)).toBeInTheDocument();
    await user.type(within(dialog).getByRole('textbox'), 'falso positivo');
    await user.click(within(dialog).getByRole('button', { name: 'Pedir liberação' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/governance/locks/${FX_LOCK}/unlock-request`)).toHaveLength(1));
    // a mudança da trava (pela releitura da lista) é anunciada na região viva
    await vi.waitFor(() => expect(live).toHaveTextContent(`Trava (Instância de IA) em ${FX_HOST}: Liberação pedida`));
  });

  it('the requester of the release waits for someone else', async () => {
    installFetch(routes('responder', [['GET', '/api/ai/governance/locks', () => json(200, { items: [fxLock({ state: 'unlock_requested', can_request_unlock: false })], total: 1, limit: 25, offset: 0 })]]));
    renderApp('/ai/ativa?tab=travas');
    expect(await screen.findByText('Falta outro operador confirmar.')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Confirmar a liberação…' })).toBeNull();
  });
});

describe('Governança ativa de IA: política', () => {
  it('shows the rules, what each host receives and the strict validation error with its path', async () => {
    const user = userEvent.setup();
    installFetch(
      routes('admin', [
        ['POST', '/api/ai/governance/policy/validate', () => json(200, { valid: false, error: { path: 'governance.rules[0].approval.extra', message: 'unknown field' } })],
      ]),
    );
    renderApp('/ai/ativa?tab=politica');
    expect(await screen.findByText('Sem regras de ferramenta: o agente deste host não as aplica')).toBeInTheDocument();
    expect(screen.getByText('Recebe as regras de ferramenta')).toBeInTheDocument();
    expect(screen.queryByText(/Envio assinado aos hosts ainda não disponível/)).toBeNull();
    const delivery = screen.getByRole('table', { name: 'Entrega da política de controle de aplicativos por host' });
    const rows = within(delivery).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('Aplicada pelo agente');
    expect(rows[1]).toHaveTextContent('Enviada: revisão 2026-12-20.1');
    expect(rows[2]).toHaveTextContent('Assinada, aguardando o agente');
    expect(rows[2]).toHaveTextContent('O agente aplicou o envio 3');
    expect(screen.getByText(/Aplicada pelo agente: 1 · Assinada, aguardando o agente: 1/)).toBeInTheDocument();
    const rules = screen.getByRole('list', { name: 'Regras de ferramenta' });
    expect(rules).toHaveTextContent('Pedir aprovação');
    expect(rules).toHaveTextContent('servidor repositorio-ficticio, ação destrutiva');
    expect(rules).toHaveTextContent('dois aprovadores, vale 10 min · precedência 6');
    await user.click(screen.getByRole('button', { name: 'Validar' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('governance.rules[0].approval.extra');
    // sem mudança não há o que salvar
    expect(screen.getByRole('button', { name: 'Revisar e salvar…' })).toBeDisabled();
  });

  it('simulates a fictitious call and shows decision, rule and reason', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes('analyst', [['POST', '/api/ai/governance/simulate', () => json(200, FX_SIMULATION)]]));
    renderApp('/ai/ativa?tab=politica');
    await user.click(await screen.findByRole('button', { name: 'Simular' }));
    const result = await screen.findByRole('region', { name: 'Resultado da simulação' });
    expect(within(result).getByText('Retida para aprovação')).toBeInTheDocument();
    expect(within(result).getByText(/regra da política/)).toBeInTheDocument();
    expect(within(result).getByText('g-destrutiva')).toBeInTheDocument();
    expect(within(result).getByText('branch, repo')).toBeInTheDocument();
    const body = mock.to('POST', '/api/ai/governance/simulate')[0].body as { document: unknown; call: { tool: string } };
    expect(body.document).toBeNull(); // the current revision
    expect(body.call.tool).toBe('delete_branch');
    // an analyst can read and simulate, not save
    expect(screen.queryByRole('button', { name: 'Revisar e salvar…' })).toBeNull();
  });

  it('a refused save shows the API error in the dialog', async () => {
    const user = userEvent.setup();
    installFetch(routes('admin', [['POST', '/api/ai/governance/policy', () => apiError(409, 'rev_exists', 'this rev was already saved')]]));
    renderApp('/ai/ativa?tab=politica');
    await user.selectOptions(await screen.findByRole('combobox', { name: 'No gateway MCP' }), 'ask');
    await user.click(screen.getByRole('button', { name: 'Revisar e salvar…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Salvar a política' });
    await user.click(within(dialog).getByRole('button', { name: 'Salvar' }));
    expect((await within(dialog).findAllByText(/already saved/)).length).toBeGreaterThan(0);
  });

  it('edits by form, tests the draft, says what changes and saves the whole document under a new revision', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('admin', [
        ['POST', '/api/ai/governance/simulate', () => json(200, FX_SIMULATION)],
        ['POST', '/api/ai/governance/policy', () => json(201, FX_POLICY.current)],
      ]),
    );
    renderApp('/ai/politicas');
    await user.click(await screen.findByRole('radio', { name: 'Auditoria' }));
    await user.click(screen.getByRole('button', { name: 'Nova regra' }));
    // a regra vazia diz o que falta e segura o salvar
    expect(screen.getByText(/Diga a que a regra se aplica/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Revisar e salvar…' })).toBeDisabled();
    await user.type(screen.getByRole('textbox', { name: /Ferramenta/, description: 'Vazio vale para todas.' }), 'apagar');
    await user.selectOptions(screen.getByRole('combobox', { name: 'Decisão' }), 'deny');
    const changes = screen.getByRole('region', { name: 'Mudanças ainda não salvas' });
    expect(changes).toHaveTextContent('Modo: Aplicação → Auditoria · menos restritivo');
    expect(changes).toHaveTextContent('Regra nova: negar ferramenta apagar · mais restritivo');
    await user.click(screen.getByRole('button', { name: 'Simular' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/governance/simulate')).toHaveLength(1));
    const draft = (mock.to('POST', '/api/ai/governance/simulate')[0].body as { document: { governance: { mode: string } } }).document;
    expect(draft.governance.mode).toBe('audit');
    await user.click(screen.getByRole('button', { name: 'Revisar e salvar…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Salvar a política' });
    expect(dialog).toHaveTextContent('Regra nova: negar ferramenta apagar');
    await user.click(within(dialog).getByRole('button', { name: 'Salvar' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/governance/policy')).toHaveLength(1));
    const saved = (mock.to('POST', '/api/ai/governance/policy')[0].body as { document: Record<string, unknown> }).document;
    const before = FX_POLICY.current!.document as Record<string, Record<string, unknown>>;
    expect(saved.rev).not.toBe(before.rev);
    expect(saved).toEqual({
      ...before,
      rev: saved.rev,
      governance: { ...before.governance, mode: 'audit', rules: [...(before.governance.rules as unknown[]), { id: 'regra-2', decision: 'deny', match: { tool: 'apagar' } }] },
    });
  });

  it.each(['{"governance":{"rules":{}}}', '{"governance":{"rules":[null]}}', '{"governance":[]}'])('a valid JSON of the wrong shape does not take the editor down: %s', async (typed) => {
    const user = userEvent.setup();
    installFetch(routes('admin'));
    renderApp('/ai/politicas');
    await user.click(await screen.findByRole('radio', { name: 'JSON avançado' }));
    const box = screen.getByRole('textbox', { name: 'Documento da política (JSON)' });
    await user.clear(box);
    await user.click(box);
    await user.paste(typed);
    expect(box).toHaveValue(typed);
    expect(screen.getByRole('region', { name: 'Mudanças ainda não salvas' })).toHaveTextContent('Documento fora do formato esperado');
    await user.click(screen.getByRole('radio', { name: 'Formulário' }));
    expect(screen.getByText(/O formulário não mostra este documento/)).toBeInTheDocument();
  });

  it('a broken JSON keeps the form out of the way instead of losing what was typed', async () => {
    const user = userEvent.setup();
    installFetch(routes('admin'));
    renderApp('/ai/politicas');
    await user.click(await screen.findByRole('radio', { name: 'JSON avançado' }));
    await user.type(screen.getByRole('textbox', { name: 'Documento da política (JSON)' }), 'x');
    await user.click(screen.getByRole('radio', { name: 'Formulário' }));
    expect(screen.getByText(/o formulário não consegue mostrá-lo/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Revisar e salvar…' })).toBeDisabled();
  });
});
