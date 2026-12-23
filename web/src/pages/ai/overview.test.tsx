import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { apiError, installFetch, json, sequence, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { FX_OVERVIEW_EMPTY, FX_OVERVIEW_PARTIAL, fxHostCoverage, fxOverview } from './overviewFixtures';

const routes = (body: unknown = fxOverview(), role: 'analyst' | 'admin' = 'analyst'): Route[] => [
  ...sessionRoutes(role),
  ['GET', '/api/ai/overview', () => json(200, body)],
  ['GET', '/api/ai/overview/hosts', (c) => json(200, fxHostCoverage(c.query.get('state')))],
];

const card = async (name: string) => (await screen.findByRole('heading', { name })).closest('section')!;

describe('Governança de IA: visão geral', () => {
  it('opens on what needs a person, the urgent first, each number leading to its own list', async () => {
    installFetch(routes());
    renderApp('/ai');
    const queue = await card('Exige ação agora');
    expect(within(queue).getAllByRole('link').map((l) => [l.querySelector('.ai-queue-value')?.textContent, l.getAttribute('href')])).toEqual([
      ['3', '/ai/resposta'],
      ['1', '/ai/resposta?tab=contencoes&state=awaiting_approval'],
      ['2', '/ai/resposta?tab=coordenada&open=1'],
      ['1', '/ai/politicas?tab=execucao'],
      ['4', '/ai/inventario?tab=cadeia&status=open'],
    ]);
    expect(queue).toHaveTextContent(/A mais antiga espera há .+, desde/);
    // nada para decidir (exceções em zero) não ocupa lugar
    expect(queue).not.toHaveTextContent('exceç');
  });

  it('ranks agents with the reason in words, and a missing number is "não medido", never zero', async () => {
    installFetch(routes());
    renderApp('/ai');
    const table = await screen.findByRole('table', { name: /Agentes de IA, do maior risco/ });
    const rows = within(table).getAllByRole('row').slice(1);
    expect(rows[0]).toHaveTextContent('Claude Code');
    expect(rows[0]).toHaveTextContent('Alto');
    expect(within(rows[0]).getByRole('link', { name: '7 sessões com chamada negada' })).toHaveAttribute('href', '/ai/conversas?client=claude_code&risk=denied');
    expect(within(rows[0]).getByRole('link', { name: '1 sessão com indício de injeção' })).toHaveAttribute('href', '/ai/conversas?client=claude_code&risk=injection_signals');
    expect(within(rows[0]).getByRole('link', { name: '212 sessões de Claude Code' })).toHaveAttribute('href', '/ai/conversas?client=claude_code');
    expect(rows[2]).toHaveTextContent('não medido');
    expect(rows[3]).toHaveTextContent('nenhum motivo no período');
    expect(screen.getByText(/6 agentes em uso: 1 de risco alto, 2 de risco médio, 1 de risco baixo, 2 sem sinal · 1 novo no período · abaixo, os 4 de maior risco/)).toBeInTheDocument();
  });

  it('coverage and changes open the same universe, with the same window', async () => {
    const mock = installFetch(routes());
    const user = userEvent.setup();
    renderApp('/ai?days=30');
    const coverage = await card('Cobertura');
    expect(mock.to('GET', '/api/ai/overview')[0].query.get('days')).toBe('30');
    expect(within(coverage).getByRole('link', { name: 'Hosts governados: 12' })).toHaveAttribute('href', '/ai/politicas?tab=cobertura&state=governed&days=30');
    expect(within(coverage).getByRole('link', { name: 'Hosts sem cobertura: 11' })).toHaveAttribute('href', '/ai/politicas?tab=cobertura&state=not_reporting&days=30');
    const changes = await card('Mudanças no período');
    expect(within(changes).getByRole('link', { name: 'Mudanças de alto risco: 2' })).toHaveAttribute('href', '/ai/inventario?tab=mudancas&days=30&risk=high');
    const sessions = await card('Sessões no período');
    expect(within(sessions).getByRole('link', { name: 'Com chamada negada: 7' })).toHaveAttribute('href', '/ai/conversas?risk=denied&days=30');
    await user.click(within(coverage).getByRole('link', { name: 'Hosts só observados: 19' }));
    expect(await screen.findByRole('table', { name: 'Cobertura da governança de IA por host' })).toHaveTextContent('estacao-ficticia-02');
    expect(mock.to('GET', '/api/ai/overview/hosts').at(-1)!.query.toString()).toBe('days=30&state=observed_only&limit=50&offset=0');
  });

  it('a host that reports but sent nothing in the window is not "never"', async () => {
    const page = fxHostCoverage('observed_only');
    installFetch([['GET', '/api/ai/overview/hosts', () => json(200, { ...page, items: page.items.map((h) => ({ ...h, last_report_at: null })) })], ...routes(fxOverview())]);
    renderApp('/ai/politicas?tab=cobertura&state=observed_only');
    const table = await screen.findByRole('table', { name: 'Cobertura da governança de IA por host' });
    expect(table).toHaveTextContent('nada de IA no período');
    expect(table).not.toHaveTextContent('nunca');
  });

  it('a partial answer names what is missing and keeps the rest', async () => {
    installFetch(routes(FX_OVERVIEW_PARTIAL));
    renderApp('/ai');
    expect(await screen.findByText(/Sem leitura agora: sessões\./)).toBeInTheDocument();
    const sessions = await card('Sessões no período');
    expect(within(sessions).getAllByText('não medido')).toHaveLength(4);
    expect(sessions).not.toHaveTextContent('0');
    const queue = await card('Exige ação agora');
    // com uma fila sem medida, a tela não pode dizer que nada espera
    expect(queue).toHaveTextContent('Nada à espera no que foi medido');
    expect(queue).not.toHaveTextContent('Nada espera por você');
    expect(queue).toHaveTextContent('Não medido agora: ativos a reavaliar');
  });

  it('nothing seen yet: how to start, never "all clear"', async () => {
    installFetch(routes(FX_OVERVIEW_EMPTY));
    renderApp('/ai');
    expect(await screen.findByText('Nenhuma IA vista ainda')).toBeInTheDocument();
    expect(screen.getByText(/ausência de dados, não prova de que ninguém usa IA/)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Abrir a política' })).toHaveAttribute('href', '/ai/politicas');
    // instalar agentes é do administrador
    expect(screen.queryByRole('link', { name: 'Instalar agentes' })).toBeNull();
    expect(screen.queryByText(/Nada espera por você/)).toBeNull();
  });

  it('an error offers a retry; a failed refresh keeps the last numbers, flagged', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/ai/overview', sequence(() => apiError(500, 'internal'), () => json(200, fxOverview()), () => apiError(500, 'internal'))],
    ]);
    renderApp('/ai');
    await user.click(await screen.findByRole('button', { name: 'Tentar de novo' }));
    await card('Exige ação agora');
    await user.click(screen.getByRole('button', { name: 'Atualizar' }));
    expect(await screen.findByText(/mostrando os últimos dados/)).toBeInTheDocument();
    expect(await card('Exige ação agora')).toHaveTextContent('chamadas retidas');
  });

  it('says when the numbers are old, and keeps a null block from breaking the page', async () => {
    installFetch(routes(fxOverview({ available: false, generated_at: '2026-12-20T10:00:00Z', agents: null, coverage: null, changes: null, sessions: null })));
    renderApp('/ai');
    expect(await screen.findByText(/Estes números são de/)).toBeInTheDocument();
    expect(screen.getByText(/O Data Lake está indisponível agora/)).toBeInTheDocument();
    await waitFor(async () => expect(within(await card('Cobertura')).getAllByText('não medido')).toHaveLength(5));
  });
});
