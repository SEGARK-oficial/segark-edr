import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { AutoLock, ChangedTool } from '../../api/aiGovernance';
import { apiError, installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { FX_DEVICE, FX_HOST } from './aiFixtures';
import { AppControlNativeCard } from './AppControlNativeCard';
import { FX_BINDING_HASH, FX_COVERAGE, FX_HOSTS, FX_POLICY, FX_SIMULATION, FX_SUMMARY, fromNow, fxApproval, call as fxCall, fxCalls, fxLock, fxPending } from './governanceFixtures';
import { deliveryText, nativeText } from './governanceLabels';

// Dados fictícios. Prevenção com risco: política, travas automáticas, ferramentas alteradas e contorno.
vi.setConfig({ testTimeout: 30_000 });

const empty = { available: true, items: [], total: 0 };

function routes(role: 'analyst' | 'responder' | 'admin', extra: Route[] = []): Route[] {
  return [
    ...sessionRoutes(role),
    ...extra,
    ['GET', '/api/ai/governance/approvals/pending', () => json(200, empty)],
    ['GET', '/api/ai/governance/approvals', () => json(200, { items: [], total: 0, limit: 20, offset: 0 })],
    ['GET', '/api/ai/governance/changed-tools', () => json(200, empty)],
    ['GET', '/api/ai/governance/auto-locks', () => json(200, { ...empty, now: fromNow(0) })],
    ['GET', '/api/ai/governance/calls', () => json(200, fxCalls())],
    ['GET', '/api/ai/governance/coverage', () => json(200, FX_COVERAGE)],
    ['GET', '/api/ai/governance/hosts', () => json(200, { items: FX_HOSTS })],
    ['GET', '/api/ai/governance/locks', () => json(200, { items: [], total: 0, limit: 25, offset: 0 })],
    ['GET', '/api/ai/governance/policy', () => json(200, FX_POLICY)],
  ];
}

const autoLock = (o: Partial<AutoLock> = {}): AutoLock => ({
  device_id: FX_DEVICE,
  hostname: FX_HOST,
  lock_id: 'auto-0123456789abcdef',
  cause: 'credential',
  at: fromNow(-1),
  until: fromNow(14),
  scope: 'ai_session',
  target: 'ses-ficticia',
  call_id: 'cal-1',
  client: 'claude_code',
  server: 'builtin',
  tool: 'Bash',
  ...o,
});

const changed = (o: Partial<ChangedTool> = {}): ChangedTool => ({
  device_id: FX_DEVICE,
  hostname: FX_HOST,
  tool_key: 'tk-1',
  summary: FX_SUMMARY,
  binding_hash: FX_BINDING_HASH,
  tool_identity: 'cd'.repeat(32),
  effective: 'audit',
  requirements: { ttl_s: 900, four_eyes: true, rule_known: true, note: 'required' } as ChangedTool['requirements'],
  at: fromNow(-1),
  awaiting_second: null,
  ...o,
});

describe('Risco na política', () => {
  it('starts off, says what each choice does and warns which hosts do not apply it', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes('admin', [['POST', '/api/ai/governance/policy', () => json(201, FX_POLICY.current)]]));
    renderApp('/ai/politicas');
    const section = await screen.findByRole('region', { name: 'Risco' });
    const injection = within(section).getByRole('combobox', { name: 'Texto com sinal de injeção' });
    expect(injection).toHaveDisplayValue('Desligado');
    expect(within(section).getByText(/Comece por Auditar/)).toBeInTheDocument();
    expect(within(section).queryByRole('status')).toBeNull();
    await user.selectOptions(injection, 'audit');
    expect(injection).toHaveAccessibleDescription('As chamadas sensíveis que vierem depois são marcadas e seguem.');
    await user.selectOptions(within(section).getByRole('combobox', { name: 'O sinal vale por' }), '600');
    await user.click(within(section).getByRole('checkbox', { name: 'Claude Code' }));
    // nenhum host do cenário anuncia a capacidade; o que nem aplica regras de ferramenta não entra na conta
    expect(within(section).getByRole('status')).toHaveTextContent('1 host tem um agente que não aplica estas opções');
    await user.click(screen.getByRole('button', { name: 'Revisar e salvar…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Salvar a política' });
    expect(dialog).toHaveTextContent('Texto com sinal de injeção: Desligado → Auditar');
    await user.click(within(dialog).getByRole('button', { name: 'Salvar' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/governance/policy')).toHaveLength(1));
    const saved = (mock.to('POST', '/api/ai/governance/policy')[0].body as { document: { governance: Record<string, unknown> } }).document.governance;
    expect(saved.risk).toEqual({ injection: { action: 'audit', window_s: 600 } });
    expect(saved.managed_config).toEqual({ claude_code: { forbid_bypass: true } });
  });

  it('simulates the call under a risk and says that it would lock', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('analyst', [
        ['POST', '/api/ai/governance/simulate', () => json(200, { ...FX_SIMULATION, reason: 'auto_locked', auto_lock: { locks: true, cause: 'external_send', ttl_s: 900 } })],
      ]),
    );
    renderApp('/ai/politicas');
    await user.click(await screen.findByRole('checkbox', { name: 'Depois de um sinal de injeção' }));
    await user.click(screen.getByRole('button', { name: 'Simular' }));
    const result = await screen.findByRole('region', { name: 'Resultado da simulação' });
    expect(result).toHaveTextContent('Travaria a sessão por 15 min: a chamada mandou dado para fora depois de um sinal de injeção.');
    expect(result).toHaveTextContent('trava automática por risco');
    expect((mock.to('POST', '/api/ai/governance/simulate')[0].body as { risk: unknown }).risk).toEqual({ injection: true, tool_changed: false });
  });

  it('the delivery text names the loss', () => {
    expect(deliveryText({ delivers: 2, governance: 'applies', risk: 'not_applicable' })).toBe('Recebe as regras de ferramenta · sem as reações a risco: atualize o agente deste host');
    expect(deliveryText({ delivers: 2, governance: 'applies', risk: 'applies' })).toBe('Recebe as regras de ferramenta');
  });
});

describe('Travas automáticas', () => {
  it('asks for the release with a reason, and leaves alone the one without a session', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('responder', [
        ['GET', '/api/ai/governance/auto-locks', () => json(200, { available: true, items: [autoLock(), autoLock({ lock_id: 'auto-2', scope: null, target: null })], total: 2, now: fromNow(0) })],
        ['POST', '/api/ai/governance/auto-locks/unlock-request', () => json(200, fxLock())],
      ]),
    );
    renderApp('/ai/ativa?tab=travas');
    const table = await screen.findByRole('table', { name: /Travas automáticas em vigor/ });
    const rows = within(table).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('A chamada tocou uma credencial depois de um sinal de injeção');
    expect(within(rows[2]).queryByRole('button')).toBeNull();
    expect(rows[2]).toHaveTextContent(/Não dá para liberar antes/);
    await user.click(within(rows[1]).getByRole('button', { name: 'Pedir liberação…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Liberar a trava automática antes do prazo' });
    expect(dialog).toHaveTextContent('Outro operador precisa confirmar');
    const confirm = within(dialog).getByRole('button', { name: 'Pedir liberação' });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox'), 'falso positivo');
    await user.click(confirm);
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/governance/auto-locks/unlock-request')).toHaveLength(1));
    expect(mock.to('POST', '/api/ai/governance/auto-locks/unlock-request')[0].body).toEqual({ device_id: FX_DEVICE, lock_id: 'auto-0123456789abcdef', reason: 'falso positivo' });
  });

  it('an analyst reads and cannot release; none in force shows nothing; a failure is said', async () => {
    installFetch(routes('analyst', [['GET', '/api/ai/governance/auto-locks', () => json(200, { available: true, items: [autoLock()], total: 1, now: fromNow(0) })]]));
    const first = renderApp('/ai/ativa?tab=travas');
    const table = await screen.findByRole('table', { name: /Travas automáticas em vigor/ });
    expect(within(table).queryByRole('button', { name: 'Pedir liberação…' })).toBeNull();
    first.unmount();
    installFetch(routes('responder'));
    const second = renderApp('/ai/ativa?tab=travas');
    expect(await screen.findByText('Nenhuma trava.')).toBeInTheDocument();
    await vi.waitFor(() => expect(screen.queryByText('Travas automáticas em vigor')).toBeNull());
    second.unmount();
    installFetch(routes('responder', [['GET', '/api/ai/governance/auto-locks', () => apiError(500, 'internal', 'falhou')]]));
    renderApp('/ai/ativa?tab=travas');
    const card = (await screen.findByText('Travas automáticas em vigor')).closest('section, .card') as HTMLElement;
    expect(await within(card).findByRole('button', { name: /Tentar/ })).toBeInTheDocument();
  });

  it('the list tells the lock of the agent from the one of an operator', async () => {
    const until = fromNow(-1);
    installFetch(
      routes('responder', [
        ['GET', '/api/ai/governance/locks', () => json(200, { items: [fxLock({ state: 'expired', requested_by: null, lock_action: null, automatic: { cause: 'credential', until }, can_request_unlock: false })], total: 1, limit: 25, offset: 0 })],
      ]),
    );
    renderApp('/ai/ativa?tab=travas');
    const badge = await screen.findByText('Acabou no prazo');
    const row = badge.closest('tr') as HTMLElement;
    expect(row).toHaveTextContent('pelo próprio agente');
    expect(row).toHaveTextContent('aplicada pelo agente');
    expect(row).not.toHaveTextContent('acaba sozinha');
  });
});

describe('Ferramenta que mudou', () => {
  it('approves the new definition with a justification; the first operator cannot confirm', async () => {
    const user = userEvent.setup();
    const mine = changed({ tool_key: 'tk-2', awaiting_second: { by: null, at: fromNow(-1), id: 'ap-1', mine: true } as ChangedTool['awaiting_second'] });
    const mock = installFetch(
      routes('responder', [
        ['GET', '/api/ai/governance/changed-tools', () => json(200, { available: true, items: [changed(), mine], total: 2 })],
        ['POST', '/api/ai/governance/changed-tools', () => json(200, fxApproval({ state: 'awaiting_second', second: null }))],
      ]),
    );
    renderApp('/ai/resposta');
    const table = await screen.findByRole('table', { name: /Ferramentas com a definição alterada/ });
    const rows = within(table).getAllByRole('row');
    expect(rows[2]).toHaveTextContent('Você aprovou. Falta outro operador confirmar.');
    await user.click(within(rows[1]).getByRole('button', { name: 'Aprovar a nova definição…' }));
    const dialog = await screen.findByRole('dialog');
    const confirm = within(dialog).getByRole('button', { name: 'Aprovar (primeiro operador)' });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByRole('textbox'), 'versão nova conferida');
    await user.click(confirm);
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/governance/changed-tools')).toHaveLength(1));
    expect(mock.to('POST', '/api/ai/governance/changed-tools')[0].body).toEqual({ device_id: FX_DEVICE, tool_key: 'tk-1', binding_hash: FX_BINDING_HASH, note: 'versão nova conferida' });
  });

  it('a call held by risk says so instead of blaming the default', async () => {
    installFetch(
      routes('responder', [
        ['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, items: [fxPending({ last_reason: 'injection_risk', summary: { ...FX_SUMMARY, rule_id: null } })], total: 1 })],
      ]),
    );
    renderApp('/ai/resposta');
    expect(await screen.findByText(/Retida por risco: texto com sinal de injeção chegou ao agente há pouco/)).toBeInTheDocument();
    expect(screen.queryByText(/valeu o padrão da política/)).toBeNull();
  });
});

describe('Chamadas e cobertura', () => {
  it('says when a call locked the session and when it only would have', async () => {
    const lock = { lock_id: null, cause: 'credential', until: null } as const;
    installFetch(
      routes('responder', [
        [
          'GET',
          '/api/ai/governance/calls',
          () =>
            json(200, fxCalls([
              fxCall({ call_id: 'c1', reason: 'auto_locked', auto_lock: { ...lock, kind: 'auto_lock', lock_id: 'auto-1', until: 1, stopped_by: null } }),
              fxCall({ call_id: 'c2', auto_lock: { ...lock, kind: 'would_lock', stopped_by: null } }),
              fxCall({ call_id: 'c3', auto_lock: { ...lock, kind: 'would_lock', stopped_by: 'breaker' } }),
            ])),
        ],
      ]),
    );
    renderApp('/ai/resposta?tab=chamadas');
    expect(await screen.findByText(/^travou a sessão: tocou uma credencial/)).toBeInTheDocument();
    expect(screen.getByText(/^travaria a sessão \(auditoria\)/)).toBeInTheDocument();
    expect(screen.getByText(/^não travou, porque o host já teve travas demais/)).toBeInTheDocument();
  });

  it('shows the bypass next to the route of the same client', async () => {
    const hook = FX_COVERAGE.items[2];
    const items = [hook, { ...hook, route: 'hook_removed' as const }, { ...hook, route: 'bypass_mode' as const }];
    installFetch(routes('analyst', [['GET', '/api/ai/governance/coverage', () => json(200, { ...FX_COVERAGE, items, total: 3, totals: { ...FX_COVERAGE.totals, bypass_mode: 1, hook_removed: 1, drift: 0 } })]]));
    renderApp('/ai/ativa?tab=cobertura');
    expect(await screen.findByText('Gancho retirado')).toBeInTheDocument();
    expect(screen.getByText('Rodando sem pedir permissão')).toBeInTheDocument();
    expect(screen.getByText(/contorno: 1 rodando sem pedir permissão, 1 com o gancho retirado/)).toBeInTheDocument();
    expect(screen.queryByText(/configuração alterada/)).toBeNull();
  });
});

describe('Regras de aplicativos pelo Windows', () => {
  it('never calls audit a block, counts items and explains what is left out', () => {
    const audit = { phase: 'audit', denials: 3, skipped: [{ code: 'command_line_only', items: 2 }, { code: 'codigo_novo', items: 1 }], hold: null } as const;
    const { container } = render(<AppControlNativeCard n={{ ...audit, skipped: [...audit.skipped] }} />);
    expect(container).toHaveTextContent('só registrando, nada é bloqueado');
    expect(container).toHaveTextContent('Execuções que seriam negadas');
    expect(container).not.toHaveTextContent(/bloqueando/);
    expect(screen.getByText('2 itens: depende da linha de comando')).toBeInTheDocument();
    expect(screen.getByText('1 item: codigo_novo')).toBeInTheDocument();
    expect(nativeText({ ...audit, skipped: [...audit.skipped] })).toBe('regras de aplicativos pelo Windows: só registrando, nada é bloqueado · 3 itens não aplicados pelo Windows');
  });

  it('tells nothing to translate from everything translated, and why it stopped', () => {
    const { container, rerender } = render(<AppControlNativeCard n={{ phase: 'enforced', denials: 0, skipped: [], hold: null }} />);
    expect(container).toHaveTextContent('nada: tudo foi traduzido');
    rerender(<AppControlNativeCard n={{ phase: null, denials: null, skipped: null, hold: 'smart_app_control' }} />);
    expect(container).toHaveTextContent('estado não informado');
    expect(container).toHaveTextContent('não há regra a traduzir');
    expect(container).toHaveTextContent('o Smart App Control do Windows está ligado');
  });
});

