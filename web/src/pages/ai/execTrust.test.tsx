import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { apiError, installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { deliveryText } from './governanceLabels';
import {
  FX_DIGEST,
  FX_ENFORCEMENT,
  FX_EXCEPTION,
  FX_EXCEPTIONS,
  FX_LEARNED,
  FX_ME,
  FX_OVERVIEW,
  FX_PROPOSAL,
  fxException,
  fxProposal,
} from './execTrustFixtures';

// Dados fictícios (execTrustFixtures.ts).

vi.setConfig({ testTimeout: 30_000 });

function routes(role: 'analyst' | 'responder' | 'admin' = 'analyst', extra: Route[] = []): Route[] {
  return [
    ...sessionRoutes(role),
    ...extra,
    ['GET', '/api/ai/exec-trust/overview', () => json(200, FX_OVERVIEW)],
    ['GET', '/api/ai/exec-trust/proposals', () => json(200, { items: [fxProposal()], current_rev: '2026-12-20.1' })],
    ['GET', `/api/ai/exec-trust/proposals/${FX_PROPOSAL}`, () => json(200, fxProposal())],
    ['GET', '/api/ai/exec-trust/learned', () => json(200, FX_LEARNED)],
    ['GET', '/api/ai/exec-trust/exceptions', () => json(200, FX_EXCEPTIONS)],
    ['GET', '/api/ai/exec-trust/enforcement', () => json(200, FX_ENFORCEMENT)],
  ];
}

describe('Perfil de execução: perfil proposto', () => {
  it('shows the current profile, the reduced coverage and the learned set with the divergence', async () => {
    installFetch(routes());
    renderApp('/ai/confianca');
    expect(await screen.findByRole('heading', { name: 'Políticas e cobertura', level: 1 })).toBeInTheDocument();
    const line = await screen.findByRole('group', { name: 'Política vigente' });
    expect(line).toHaveTextContent('Revisão 2026-12-20.1');
    expect(line).toHaveTextContent('perfil Aprendizado');
    expect(line).toHaveTextContent('1 exceção vigente');
    expect(within(line).getByText('1 host não o aplica')).toBeInTheDocument();
    const learned = await screen.findByRole('table', { name: /Sujeitos aprendidos/ });
    expect(within(learned).getByText('/srv/ficticio/rotina.py')).toBeInTheDocument();
    expect(within(learned).getByText('Permitir pelo SHA-256 do script')).toBeInTheDocument();
    expect(within(learned).getByText(/O agente propôs: Permitir pelo caminho/)).toBeInTheDocument();
    expect(within(learned).getByText('Permitir pelo caminho (fraca)')).toBeInTheDocument();
    expect(within(learned).getByText('Instalador dpkg')).toBeInTheDocument();
    expect(screen.getByText('1 divergência')).toBeInTheDocument();
  });

  it('generates a proposal without the weak rules and opens it', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes('analyst', [['POST', '/api/ai/exec-trust/proposals', () => json(201, fxProposal())]]));
    const { router } = renderApp('/ai/confianca');
    await user.click(await screen.findByRole('checkbox', { name: /Incluir regras fracas/ }));
    await user.click(screen.getByRole('button', { name: 'Gerar proposta de perfil estrito' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/exec-trust/proposals')).toHaveLength(1));
    expect(mock.to('POST', '/api/ai/exec-trust/proposals')[0].body).toEqual({ include_weak: false });
    await vi.waitFor(() => expect(router.state.location.search).toContain(`proposta=${FX_PROPOSAL}`));
  });

  it('shows the diff and lets an independent administrator approve it bound to the digest', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('admin', [['POST', `/api/ai/exec-trust/proposals/${FX_PROPOSAL}/approve`, () => json(200, fxProposal({ status: 'published' }))]]),
    );
    renderApp(`/ai/confianca?proposta=${FX_PROPOSAL}`);
    const added = await screen.findByRole('table', { name: 'Regras que a proposta acrescenta' });
    expect(within(added).getAllByRole('row')).toHaveLength(4);
    expect(within(added).getByText('Fraca')).toBeInTheDocument();
    expect(screen.getByText(/Perfil:/).closest('li')).toHaveTextContent('Aprendizado → Estrito');
    expect(screen.getByText(/regra explícita de bloqueio/)).toHaveTextContent('r-proibido');
    await user.click(screen.getByRole('button', { name: 'Aprovar e publicar…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Aprovar o perfil estrito e publicar a nova revisão' });
    expect(within(dialog).getByText('2026-12-20.estrito-3')).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Aprovar e publicar' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/exec-trust/proposals/${FX_PROPOSAL}/approve`)).toHaveLength(1));
    expect(mock.to('POST', `/api/ai/exec-trust/proposals/${FX_PROPOSAL}/approve`)[0].body).toEqual({ digest: FX_DIGEST, note: null });
  });

  it('never lets the proposer approve, nor an analyst', async () => {
    const own = fxProposal({ created_by: { id: FX_ME, name: 'Ana Analista' } });
    installFetch(routes('admin', [['GET', `/api/ai/exec-trust/proposals/${FX_PROPOSAL}`, () => json(200, own)]]));
    const first = renderApp(`/ai/confianca?proposta=${FX_PROPOSAL}`);
    const approve = await screen.findByRole('button', { name: 'Aprovar e publicar…' });
    expect(approve).toBeDisabled();
    expect(screen.getAllByText(/Quem propôs não aprova/).length).toBeGreaterThan(0);
    first.unmount();
    installFetch(routes('analyst'));
    renderApp(`/ai/confianca?proposta=${FX_PROPOSAL}`);
    expect(await screen.findByRole('button', { name: 'Aprovar e publicar…' })).toBeDisabled();
    expect(screen.getAllByText(/Requer o papel Administrador/).length).toBeGreaterThan(0);
  });

  it('a stale proposal cannot be approved', async () => {
    installFetch(routes('admin', [['GET', `/api/ai/exec-trust/proposals/${FX_PROPOSAL}`, () => json(200, fxProposal({ stale: true }))]]));
    renderApp(`/ai/confianca?proposta=${FX_PROPOSAL}`);
    expect(await screen.findByText(/A política mudou depois desta proposta/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Aprovar e publicar…' })).toBeDisabled();
  });
});

describe('Perfil de execução: exceções', () => {
  it('requests an exception with scope, ticket and validity, and refuses more than 90 days', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes('analyst', [['POST', '/api/ai/exec-trust/exceptions', () => json(201, fxException({ exception_id: 'exc-3' }))]]));
    renderApp('/ai/confianca?tab=excecoes');
    const form = (await screen.findByRole('heading', { name: 'Pedir exceção temporária' })).closest('section')!;
    await user.type(within(form).getByRole('textbox', { name: 'Caminho' }), '/home/ficticio/bin/exportar');
    await user.type(within(form).getByRole('textbox', { name: 'UIDs (opcional)' }), '1102, 1103');
    const days = within(form).getByRole('spinbutton', { name: 'Validade em dias' });
    await user.clear(days);
    await user.type(days, '91');
    await user.type(within(form).getByRole('textbox', { name: 'Justificativa' }), 'migração de dados (fictícia)');
    await user.type(within(form).getByRole('textbox', { name: 'Chamado (opcional)' }), 'CHG-2001');
    expect(within(form).getByText('De 1 a 90 dias.')).toBeInTheDocument();
    expect(within(form).getByRole('button', { name: 'Pedir exceção' })).toBeDisabled();
    await user.clear(days);
    await user.type(days, '14');
    await user.click(within(form).getByRole('button', { name: 'Pedir exceção' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/exec-trust/exceptions')).toHaveLength(1));
    expect(mock.to('POST', '/api/ai/exec-trust/exceptions')[0].body).toEqual({
      match: { path: '/home/ficticio/bin/exportar' },
      uids: [1102, 1103],
      reason: 'migração de dados (fictícia)',
      ticket: 'CHG-2001',
      valid_days: 14,
    });
    expect(await screen.findByRole('status')).toHaveTextContent('Exceção exc-3 pedida');
  });

  it('shows validity, trail and the four eyes: an administrator approves what someone else requested', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('admin', [['POST', `/api/ai/exec-trust/exceptions/${FX_EXCEPTION}/approve`, () => json(200, fxException({ state: 'active' }))]]),
    );
    renderApp('/ai/confianca?tab=excecoes');
    const table = await screen.findByRole('table', { name: /Exceções temporárias/ });
    const rows = within(table).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('Aguardando aprovação');
    expect(rows[1]).toHaveTextContent('Validade pedida: 14 dias a partir da aprovação');
    expect(rows[2]).toHaveTextContent('Vigente');
    expect(rows[2]).toHaveTextContent('(20 dias)');
    expect(rows[2]).toHaveTextContent('Na revisão 2026-12-20.excecao-1');
    expect(rows[3]).toHaveTextContent('Vencida');
    // a vigente foi pedida por mim (FX_ME): posso revogar como administrador; a pendente é de outra pessoa
    expect(within(rows[2]).getByRole('button', { name: 'Revogar…' })).toBeInTheDocument();
    await user.click(within(rows[1]).getByRole('button', { name: 'Aprovar…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Aprovar a exceção exc-2' });
    expect(within(dialog).getByText(/Vale por 14 dias/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Aprovar e publicar' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/exec-trust/exceptions/${FX_EXCEPTION}/approve`)).toHaveLength(1));
  });

  it('the requester cannot approve their own exception, only cancel it', async () => {
    const mine = { ...FX_EXCEPTIONS, items: [fxException({ requested_by: { id: FX_ME, name: 'Ana Analista' } })] };
    installFetch(routes('admin', [['GET', '/api/ai/exec-trust/exceptions', () => json(200, mine)]]));
    renderApp('/ai/confianca?tab=excecoes');
    const table = await screen.findByRole('table', { name: /Exceções temporárias/ });
    expect(within(table).getByRole('button', { name: 'Aprovar…' })).toBeDisabled();
    expect(within(table).getByRole('button', { name: 'Cancelar pedido' })).toBeInTheDocument();
  });

  it('shows the server refusal of the four eyes', async () => {
    const user = userEvent.setup();
    installFetch(
      routes('admin', [
        ['POST', `/api/ai/exec-trust/exceptions/${FX_EXCEPTION}/approve`, () => apiError(403, 'four_eyes', 'the requester cannot approve their own request')],
      ]),
    );
    renderApp('/ai/confianca?tab=excecoes');
    const table = await screen.findByRole('table', { name: /Exceções temporárias/ });
    await user.click(within(within(table).getAllByRole('row')[1]).getByRole('button', { name: 'Aprovar…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Aprovar a exceção exc-2' });
    await user.click(within(dialog).getByRole('button', { name: 'Aprovar e publicar' }));
    expect(await within(dialog).findByText(/Regra dos quatro olhos/)).toBeInTheDocument();
  });
});

describe('Perfil de execução: contenção, prevenção e cobertura', () => {
  it('keeps containment apart from prevention per host', async () => {
    installFetch(routes());
    renderApp('/ai/confianca?tab=contencao');
    const table = await screen.findByRole('table', { name: 'Contenção e prevenção por host no período' });
    const head = within(table).getAllByRole('columnheader').map((h) => h.textContent);
    expect(head).toEqual([
      'Host',
      'Prevenção',
      'Contenção',
      'Observação',
      'Contenção recusada',
      'Pelo perfil estrito',
      'Permitidos por exceção',
      'Último evento',
    ]);
    const row = within(table).getAllByRole('row')[1];
    expect(within(row).getAllByRole('cell').slice(0, 3).map((c) => c.textContent)).toEqual(['4', '2', '9']);
    expect(screen.getByText(/A contenção nunca conta como prevenção/)).toBeInTheDocument();
  });

  it('lists who receives the execution profile and who cannot apply it', async () => {
    installFetch(routes());
    renderApp('/ai/confianca?tab=cobertura');
    const table = await screen.findByRole('table', { name: 'Entrega da política por host' });
    const rows = within(table).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('Recebe');
    expect(rows[2]).toHaveTextContent('O agente não aplica');
    expect(rows[2]).toHaveTextContent('r-rotina');
  });

  it('the governance delivery text says what the host receives, in words', () => {
    expect(deliveryText({ delivers: 3, governance: 'applies', exec_trust: 'applies', dropped_rules: [] })).toBe(
      'Recebe as regras de ferramenta · recebe o perfil de execução',
    );
    expect(deliveryText({ delivers: 1, governance: 'absent', exec_trust: 'not_applicable', dropped_rules: ['r-a', 'r-b'] })).toBe(
      'A política não tem regras de ferramenta · sem o perfil de execução: o agente deste host não o aplica · 2 regras de execução ficam de fora',
    );
    expect(deliveryText({ delivers: 2, governance: 'applies' })).toBe('Recebe as regras de ferramenta');
  });
});
