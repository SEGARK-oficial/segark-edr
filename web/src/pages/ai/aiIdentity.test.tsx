import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import type { Role } from '../../api/types';
import { apiError, installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import {
  FX_AGENT,
  FX_CONN_COPILOT,
  FX_CONN_ENTRA,
  FX_CONNECTORS,
  FX_EXCESSIVE,
  FX_ID_DEVICE,
  FX_LINK,
  FX_ROWS,
  FX_RUNAS,
  FX_SPECS,
  forAnalyst,
  fxAgentDetail,
  fxCopilotConnector,
  fxEntraConnector,
  fxExcessiveDetail,
  fxIdentityList,
} from './aiIdentityFixtures';

// Dados fictícios (aiIdentityFixtures.ts).

function routes(role: Role = 'analyst', extra: Route[] = []): Route[] {
  const admin = role === 'admin';
  return [
    ...extra,
    ...sessionRoutes(role),
    ['GET', '/api/ai/identities', (c) => json(200, fxIdentityList({ kind: c.query.get('kind'), state: c.query.get('state'), q: c.query.get('q') }))],
    ['GET', `/api/ai/identities/agent/${FX_AGENT}`, () => json(200, fxAgentDetail({ permissions: { approve: admin, link: role !== 'analyst' } }))],
    ['GET', `/api/ai/identities/principal/${FX_EXCESSIVE}`, () => json(200, fxExcessiveDetail({ permissions: { approve: admin, link: role !== 'analyst' } }))],
    ['GET', '/api/ai/connectors', () => json(200, { items: admin ? FX_CONNECTORS : FX_CONNECTORS.map(forAnalyst), can_manage: admin })],
    ['GET', '/api/ai/connectors/kinds', () => json(200, { items: FX_SPECS })],
  ];
}

describe('Identidades e agentes', () => {
  it('counts each state with the same predicate as the list it opens, and says which connector is behind', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes());
    renderApp('/ai?tab=identidades');
    const table = await screen.findByRole('table', { name: 'Agentes e identidades nos provedores' });
    expect(within(table).getAllByRole('row')).toHaveLength(FX_ROWS.length + 1);
    const tiles = screen.getByRole('group', { name: 'Agentes e identidades por estado' });
    const orphan = within(tiles).getByRole('button', { name: /Órfãos/ });
    expect(orphan).toHaveTextContent('1');
    // a connector that is not up to date is said above the list, with the way to its health
    const note = screen.getByRole('note');
    expect(note).toHaveTextContent('Um conector não está em dia.');
    expect(note).toHaveTextContent('Degradado');
    expect(within(note).getByRole('link', { name: 'Ver a saúde dos conectores' }).getAttribute('href')).toContain('tab=conectores');
    await user.click(orphan);
    expect(orphan).toHaveAttribute('aria-pressed', 'true');
    await vi.waitFor(() => expect(mock.to('GET', '/api/ai/identities').at(-1)!.query.get('state')).toBe('orphan'));
    const filtered = await screen.findByRole('table', { name: 'Agentes e identidades nos provedores' });
    await vi.waitFor(() => expect(within(filtered).getAllByRole('row')).toHaveLength(2));
    expect(filtered).toHaveTextContent('app-relatorios-ficticio');
  });

  it('marks only what calls for action as a badge and tells never seen from no source', async () => {
    installFetch(routes());
    renderApp('/ai?tab=identidades');
    const table = await screen.findByRole('table', { name: 'Agentes e identidades nos provedores' });
    const row = (name: string) => within(table).getByRole('link', { name }).closest('tr')!;
    const agent = row('Assistente de compras (fictício)');
    expect(within(agent).getByText('Não aprovada').className).toContain('badge');
    expect(within(agent).getByText(/Cobertura insuficiente/).className).not.toContain('badge');
    expect(agent).toHaveTextContent('confiança reduzida');
    expect(agent).toHaveTextContent('Sem fonte de uso');
    expect(agent).toHaveTextContent('fonte sem permissão');
    expect(agent).toHaveTextContent('autoridade desconhecida');
    const dormant = row('agente-atendimento-ficticio');
    expect(dormant).toHaveTextContent('Nunca visto');
    expect(within(dormant).getByText(/Dormente/).className).not.toContain('badge');
    const orphan = row('app-relatorios-ficticio');
    expect(within(orphan).getByText('Órfão').className).toContain('badge');
    expect(orphan).toHaveTextContent('Em análise');
    expect(orphan).toHaveTextContent('(inativo)');
    const excessive = row('integracao-email-ficticia');
    expect(within(excessive).getByText('Permissão excessiva').className).toContain('badge');
    expect(excessive).toHaveTextContent('Risco 5 de 5');
    expect(excessive).toHaveTextContent('(estado desconhecido)');
    expect(within(table).getByRole('link', { name: 'integracao-email-ficticia' })).toHaveAttribute('href', `/ai/identities/principal/${FX_EXCESSIVE}`);
  });

  it('explains how to start when nothing is inventoried yet', async () => {
    installFetch(routes('admin', [['GET', '/api/ai/identities', () => json(200, fxIdentityList({}, [], []))]]));
    renderApp('/ai?tab=identidades');
    expect(await screen.findByText('Nenhum agente ou identidade inventariado ainda')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Configurar um conector' }).getAttribute('href')).toContain('tab=conectores');
  });
});

describe('Conectores', () => {
  it('shows the health per resource and no administration to an analyst', async () => {
    installFetch(routes());
    renderApp('/ai?tab=conectores');
    const copilot = await screen.findByRole('region', { name: fxCopilotConnector().name });
    expect(copilot).toHaveTextContent('Degradado');
    expect(copilot).toHaveTextContent('falta o papel Bot Transcript Viewer');
    const resources = within(copilot).getByRole('table', { name: 'Recursos lidos' });
    expect(resources).toHaveTextContent('Sem permissão');
    expect(resources).toHaveTextContent('essencial ao inventário');
    expect(screen.getByRole('region', { name: fxEntraConnector().name })).toHaveTextContent('Em dia');
    expect(screen.queryByRole('button', { name: /Sincronizar agora|Adicionar conector/ })).toBeNull();
    expect(screen.queryByText(/Credencial de leitura/)).toBeNull();
  });

  it('creates a connector from its declaration, with the future response permissions apart', async () => {
    const user = userEvent.setup();
    const created = fxEntraConnector({ id: 'c0000000-0000-4000-8000-0000000000e9', name: 'Entra ID de teste (fictício)', health: { status: 'never', reasons: [], resources: [] }, credential: { read: null, response: null } });
    const mock = installFetch(routes('admin', [['POST', '/api/ai/connectors', () => json(201, created)]]));
    renderApp('/ai?tab=conectores');
    await user.click(await screen.findByRole('button', { name: 'Adicionar conector' }));
    const form = await screen.findByRole('region', { name: 'Novo conector' });
    expect(form).toHaveTextContent('Escopo nativo');
    expect(form).toHaveTextContent('AgentIdentity.Read.All');
    expect(form).toHaveTextContent('Separadas e não solicitadas agora');
    expect(form).toHaveTextContent('AgentIdentity.EnableDisable.All');
    // required fields are pointed out in the field, nothing is sent
    await user.click(within(form).getByRole('button', { name: 'Criar o conector' }));
    expect(within(form).getByText('Dê um nome ao conector.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/ai/connectors')).toHaveLength(0);
    await user.type(within(form).getByRole('textbox', { name: /^Nome/ }), 'Entra ID de teste (fictício)');
    await user.type(within(form).getByRole('textbox', { name: /ID do tenant/ }), '00000000-0000-4000-8000-0000000000aa');
    await user.type(within(form).getByRole('textbox', { name: /ID do aplicativo de leitura/ }), '00000000-0000-4000-8000-0000000000bb');
    await user.type(within(form).getByRole('textbox', { name: /Tags no escopo/ }), 'agente-ia{Enter}piloto');
    await user.click(within(form).getByRole('radio', { name: /Simulado/ }));
    await user.click(within(form).getByRole('button', { name: 'Criar o conector' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/connectors')).toHaveLength(1));
    expect(mock.to('POST', '/api/ai/connectors')[0].body).toEqual({
      kind: 'entra_id',
      name: 'Entra ID de teste (fictício)',
      mode: 'simulated',
      config: { tenant_id: '00000000-0000-4000-8000-0000000000aa', client_id: '00000000-0000-4000-8000-0000000000bb', tags: ['agente-ia', 'piloto'] },
      sync_interval_min: 60,
      dormancy_days: 30,
    });
    const card = await screen.findByRole('region', { name: 'Entra ID de teste (fictício)' });
    expect(card).toHaveTextContent('Aguardando a primeira sincronização');
    expect(card).toHaveTextContent('Conector criado.');
  });

  it('a simulated connector has no credential to store', async () => {
    installFetch(
      routes('admin', [
        ['GET', '/api/ai/connectors', () => json(200, { items: [fxEntraConnector({ mode: 'simulated', credential: { read: null, response: null } })], can_manage: true })],
      ]),
    );
    renderApp('/ai?tab=conectores');
    const card = await screen.findByRole('region', { name: fxEntraConnector().name });
    expect(card).toHaveTextContent('Provedor simulado com dados fictícios: não usa credencial');
    expect(within(card).queryByLabelText('Segredo do aplicativo de leitura')).toBeNull();
  });

  it('stores the read credential write-only and shows only when and its last characters', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('admin', [
        ['PUT', `/api/ai/connectors/${FX_CONN_COPILOT}/credential`, () => json(200, fxCopilotConnector({ credential: { read: { set_at: '2026-12-20T09:10:00Z', hint: 'Q7zP', expires_at: null }, response: null } }))],
      ]),
    );
    renderApp('/ai?tab=conectores');
    const card = await screen.findByRole('region', { name: fxCopilotConnector().name });
    expect(card).toHaveTextContent('Nenhuma credencial de leitura guardada.');
    const entra = screen.getByRole('region', { name: fxEntraConnector().name });
    expect(entra).toHaveTextContent('termina em …x9Q2');
    const secret = within(card).getByLabelText('Segredo do aplicativo de leitura');
    expect(secret).toHaveAttribute('type', 'password');
    await user.type(secret, 'segredo-ficticio-123456Q7zP');
    await user.click(within(card).getByRole('button', { name: 'Gravar a credencial de leitura' }));
    await vi.waitFor(() => expect(mock.to('PUT', `/api/ai/connectors/${FX_CONN_COPILOT}/credential`)).toHaveLength(1));
    expect(mock.to('PUT', `/api/ai/connectors/${FX_CONN_COPILOT}/credential`)[0].body).toEqual({ secret: 'segredo-ficticio-123456Q7zP', purpose: 'read' });
    expect(await within(card).findByText(/Credencial gravada e cifrada/)).toBeInTheDocument();
    expect(card).toHaveTextContent('termina em …Q7zP');
    expect(within(card).getByLabelText('Novo segredo (substitui o guardado)')).toHaveValue('');
    expect(card).not.toHaveTextContent('segredo-ficticio');
  });

  it('syncs now, waits, shows the result, and says when a sync is already running', async () => {
    const user = userEvent.setup();
    let release: () => void = () => undefined;
    let calls = 0;
    const mock = installFetch(
      routes('admin', [
        [
          'POST',
          `/api/ai/connectors/${FX_CONN_ENTRA}/sync`,
          () => {
            calls += 1;
            if (calls > 1) return apiError(409, 'sync_in_progress');
            return new Promise<Response>((resolve) => {
              release = () =>
                resolve(
                  json(200, {
                    connector: fxEntraConnector({ last_attempt_at: '2026-12-20T09:20:00Z' }),
                    result: {
                      status: 'ok',
                      resources: { principals: { status: 'complete', count: 14, message: null } },
                      changes: { principals: { added: 1, updated: 2, removed: 0 } },
                    },
                  }),
                );
            });
          },
        ],
      ]),
    );
    renderApp('/ai?tab=conectores');
    const card = await screen.findByRole('region', { name: fxEntraConnector().name });
    await user.click(within(card).getByRole('button', { name: 'Sincronizar agora' }));
    const waiting = await within(card).findByRole('button', { name: 'Sincronizando…' });
    expect(waiting).toBeDisabled();
    release();
    expect(await within(card).findByText(/Sincronização concluída: em dia/)).toBeInTheDocument();
    expect(card).toHaveTextContent('Identidades: 1 novo, 2 atualizados, 0 removidos');
    await user.click(within(card).getByRole('button', { name: 'Sincronizar agora' }));
    expect(await within(card).findByText(/já está em andamento/)).toBeInTheDocument();
    expect(mock.to('POST', `/api/ai/connectors/${FX_CONN_ENTRA}/sync`)).toHaveLength(2);
  });

  it('disables the sync after a confirmation that says what stops', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes('admin', [['PATCH', `/api/ai/connectors/${FX_CONN_ENTRA}`, () => json(200, fxEntraConnector({ enabled: false }))]]));
    renderApp('/ai?tab=conectores');
    const card = await screen.findByRole('region', { name: fxEntraConnector().name });
    await user.click(within(card).getByRole('button', { name: 'Desabilitar a sincronização' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('cobertura insuficiente');
    await user.click(within(dialog).getByRole('button', { name: 'Desabilitar' }));
    await vi.waitFor(() => expect(mock.to('PATCH', `/api/ai/connectors/${FX_CONN_ENTRA}`)[0]?.body).toEqual({ enabled: false }));
    expect(await within(card).findByRole('button', { name: 'Habilitar a sincronização' })).toBeInTheDocument();
    expect(card).toHaveTextContent('sincronização desabilitada');
  });
});

describe('Detalhe do agente ou identidade', () => {
  it('puts the unknown authority first and groups what is reachable by context, with the grant path', async () => {
    installFetch(routes());
    renderApp(`/ai/identities/agent/${FX_AGENT}`);
    expect(await screen.findByRole('heading', { level: 1, name: 'Assistente de compras (fictício)' })).toBeInTheDocument();
    const pending = screen.getByRole('region', { name: /Autoridade desconhecida/ });
    expect(pending).toHaveTextContent('1 condição decisiva está pendente');
    expect(pending).toHaveTextContent('não lida em nenhum conector de identidade');
    // the reachable relation, one block per context (token, resource, user)
    const app = screen.getByRole('region', { name: 'Token de aplicativo · Microsoft Graph' });
    expect(app).toHaveTextContent('Alcançável');
    expect(app).toHaveTextContent('sem usuário');
    const path = within(app).getByRole('list', { name: 'Caminho de concessão de Mail.Send' });
    expect(within(path).getAllByRole('listitem').map((li) => li.textContent)).toEqual([
      'Agente Assistente de compras (fictício)',
      '→Identidade id-assistente-compras-ficticioApp ID 00000000-0000-4000-8000-0000000000ee',
      '→Concessão Permissão de aplicativo',
      '→Recurso e permissão Microsoft Graph / Mail.Send',
    ]);
    const delegated = screen.getByRole('region', { name: 'Token delegado · Microsoft Graph' });
    expect(delegated).toHaveTextContent('Em nome de usuário');
    expect(delegated).toHaveTextContent('em nome de qualquer usuário que use o agente');
    expect(screen.getByRole('region', { name: 'Token de aplicativo · Recurso não lido' })).toHaveTextContent('Desconhecida');
    // the exercised relation always carries the fixed sentence
    expect(screen.getByText('A ausência de uso não prova ausência de permissão.')).toBeInTheDocument();
    expect(screen.getByText('Credencial do autor · Equipe Compras (fictícia)')).toBeInTheDocument();
    // risk with its factors and the reduced confidence
    const risk = screen.getByRole('region', { name: 'Risco' });
    expect(risk).toHaveTextContent('Risco 3 de 5');
    expect(risk).toHaveTextContent('confiança reduzida');
    expect(within(risk).getByRole('list', { name: 'Fatores do risco' })).toHaveTextContent('+2 Permissão ampla alcançável: Mail.Send');
    // an analyst reads; no decision, no link
    expect(screen.queryByRole('button', { name: /Decidir|Vincular|Remover|Confirmar uma/ })).toBeNull();
    expect(screen.getAllByText('Vínculo confirmado por analista; nunca por nome parecido.')).toHaveLength(2);
  });

  it('shows the excessive path and lets an administrator record the decision', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('admin', [
        [
          'PUT',
          `/api/ai/identities/principal/${FX_EXCESSIVE}/approval`,
          () => json(200, fxExcessiveDetail({ approval: { status: 'approved', allowed: ['Mail.Read', 'Mail.Send'], note: 'Revisado (fictício).', decided_at: '2026-12-20T09:30:00Z', decided_by: { id: 'x', name: 'Alice Admin (fictícia)' } }, states: [], permissions: { approve: true, link: true } })),
        ],
      ]),
    );
    renderApp(`/ai/identities/principal/${FX_EXCESSIVE}`);
    const states = await screen.findByRole('region', { name: 'Estados de governança' });
    expect(within(states).getByText('Permissão excessiva').className).toContain('badge');
    expect(within(states).getByRole('list', { name: 'Caminho de concessão de Mail.Send' })).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: /Autoridade desconhecida/ })).toBeNull();
    expect(screen.getByText(/Lê e envia neste mesmo contexto: Mail.Read \+ Mail.Send/)).toBeInTheDocument();
    // the facts: only the present ones, labelled in Portuguese
    const facts = screen.getByRole('region', { name: 'Identificação' });
    expect(facts).toHaveTextContent('Conta habilitada');
    expect(facts).not.toHaveTextContent('Removido em');
    const decision = screen.getByRole('region', { name: 'Decisão de governança' });
    await user.click(within(decision).getByRole('button', { name: 'Alterar a decisão' }));
    const allowed = within(decision).getByRole('textbox', { name: /Permissões admitidas/ });
    expect(allowed).toHaveValue('Mail.Read');
    await user.type(allowed, '{Enter}Mail.Send');
    await user.type(within(decision).getByRole('textbox', { name: 'Nota' }), ' Revisado.');
    await user.click(within(decision).getByRole('button', { name: 'Gravar a decisão' }));
    await vi.waitFor(() => expect(mock.to('PUT', `/api/ai/identities/principal/${FX_EXCESSIVE}/approval`)).toHaveLength(1));
    expect(mock.to('PUT', `/api/ai/identities/principal/${FX_EXCESSIVE}/approval`)[0].body).toEqual({
      status: 'approved',
      allowed: ['Mail.Read', 'Mail.Send'],
      note: 'Leitura da caixa de integrações (fictícia). Revisado.',
    });
    expect(await within(decision).findByText(/Decisão gravada/)).toBeInTheDocument();
    expect(await screen.findByText('Nenhum estado de atenção: decisão aprovada, responsável ativo, em uso e fontes em dia.')).toBeInTheDocument();
  });

  it('lets a responder link the subject to an endpoint asset and confirm a run-as identity, by evidence', async () => {
    const user = userEvent.setup();
    const linked = fxAgentDetail({ permissions: { approve: false, link: true } });
    const mock = installFetch(
      routes('responder', [
        ['POST', `/api/ai/identities/agent/${FX_AGENT}/links`, () => json(200, linked)],
        ['DELETE', `/api/ai/identities/agent/${FX_AGENT}/links/${FX_LINK}`, () => json(200, { ...linked, links: [] })],
        ['POST', `/api/ai/identities/agent/${FX_AGENT}/run-as`, () => json(200, linked)],
      ]),
    );
    renderApp(`/ai/identities/agent/${FX_AGENT}`);
    const links = await screen.findByRole('region', { name: 'Vínculos com o endpoint' });
    expect(within(links).getByRole('link', { name: 'estacao-ficticia-01' })).toHaveAttribute('href', `/devices/${FX_ID_DEVICE}`);
    await user.click(within(links).getByRole('button', { name: 'Vincular a um ativo' }));
    await user.click(within(links).getByRole('button', { name: 'Vincular ao ativo' }));
    expect(within(links).getByText('Descreva o que comprova o vínculo.')).toBeInTheDocument();
    await user.type(within(links).getByRole('textbox', { name: /ID do dispositivo/ }), FX_ID_DEVICE);
    await user.type(within(links).getByRole('textbox', { name: /ID do ativo de IA/ }), 'mcp:ficticio');
    await user.type(within(links).getByRole('textbox', { name: /Evidência/ }), 'client_id igual ao App ID');
    await user.click(within(links).getByRole('button', { name: 'Vincular ao ativo' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/identities/agent/${FX_AGENT}/links`)).toHaveLength(1));
    expect(mock.to('POST', `/api/ai/identities/agent/${FX_AGENT}/links`)[0].body).toEqual({ device_id: FX_ID_DEVICE, asset_id: 'mcp:ficticio', evidence: 'client_id igual ao App ID' });
    await user.click(await within(links).findByRole('button', { name: 'Remover o vínculo com estacao-ficticia-01' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remover o vínculo' }));
    await vi.waitFor(() => expect(mock.to('DELETE', `/api/ai/identities/agent/${FX_AGENT}/links/${FX_LINK}`)).toHaveLength(1));
    expect(await within(links).findByText('Nenhum vínculo com um ativo de IA dos hosts.')).toBeInTheDocument();

    const runAs = screen.getByRole('region', { name: 'Identidades de execução confirmadas' });
    expect(within(runAs).getByRole('link', { name: 'id-assistente-compras-ficticio' })).toHaveAttribute('href', `/ai/identities/principal/${FX_RUNAS}`);
    await user.click(within(runAs).getByRole('button', { name: 'Confirmar uma identidade de execução' }));
    const select = within(runAs).getByRole('combobox', { name: /Identidade/ });
    await vi.waitFor(() => expect(within(select).getAllByRole('option').length).toBeGreaterThan(1));
    await user.selectOptions(select, FX_EXCESSIVE);
    await user.type(within(runAs).getByRole('textbox', { name: /Evidência/ }), 'App ID na página do agente');
    await user.click(within(runAs).getByRole('button', { name: 'Confirmar a identidade' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/identities/agent/${FX_AGENT}/run-as`)).toHaveLength(1));
    expect(mock.to('POST', `/api/ai/identities/agent/${FX_AGENT}/run-as`)[0].body).toEqual({ principal_id: FX_EXCESSIVE, evidence: 'App ID na página do agente' });
  });
});
