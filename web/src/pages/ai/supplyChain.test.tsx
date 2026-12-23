import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { FX_DEVICE } from './aiFixtures';
import { fxApproval } from './governanceFixtures';
import {
  FX_AIBOM,
  FX_AIBOM_SUMMARY,
  FX_ASSESS_MODEL,
  FX_ASSESS_OLD,
  FX_ASSESS_TOOL,
  FX_CONTROLS,
  FX_SC_CHANGES,
  fxAssessmentDetail,
  fxAssessmentList,
  fxDecided,
  fxScAssets,
} from './supplyChainFixtures';

// Dados fictícios (supplyChainFixtures.ts).

vi.setConfig({ testTimeout: 30_000 });

type Role = 'analyst' | 'responder' | 'admin';

function routes(role: Role = 'responder', extra: Route[] = []): Route[] {
  return [
    ...sessionRoutes(role),
    ...extra,
    ['GET', '/api/ai/assets', () => json(200, fxScAssets())],
    ['GET', '/api/ai/changes', () => json(200, { available: true, days: 30, total: FX_SC_CHANGES.length, limit: 50, offset: 0, items: FX_SC_CHANGES })],
    ['GET', '/api/ai/supply-chain/assessments', (c) => json(200, fxAssessmentList(c.query.get('status')))],
    ['GET', /^\/api\/ai\/supply-chain\/assessments\/[^/]+$/, (c) => json(200, fxAssessmentDetail(c.path.split('/').pop()!))],
    ['GET', '/api/ai/supply-chain/controls', () => json(200, FX_CONTROLS)],
  ];
}

afterEach(() => vi.restoreAllMocks());

describe('Cadeia de suprimentos: inventário e mudanças', () => {
  it('keeps an incomplete analysis visible in the list and in the panel, with provenance and assessments', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes('analyst'));
    renderApp('/ai/inventario');
    const table = await screen.findByRole('table', { name: 'Ativos de IA nos hosts' });
    expect(within(table).getByText(/Análise: truncada/)).toBeInTheDocument();
    expect(within(table).getByText('Identidade só pelo nome')).toBeInTheDocument();
    expect(within(table).getByText('Identidade verificada')).toBeInTheDocument();
    await user.click(within(table).getByRole('button', { name: 'modelo-ficticio:8b' }));
    const panel = await screen.findByRole('complementary', { name: 'modelo-ficticio:8b' });
    expect(within(panel).getByText(/não quer dizer que o ativo não tem risco/)).toHaveTextContent('Análise truncada.');
    expect(within(panel).getByRole('list', { name: 'Sinais' })).toHaveTextContent('Pickle (executa ao carregar)');
    expect(within(panel).getByRole('button', { name: 'Copiar o SHA-256' })).toBeInTheDocument();
    const prov = within(panel).getByRole('region', { name: 'Procedência' });
    expect(prov).toHaveTextContent('ollama');
    expect(prov).toHaveTextContent('Calculado e declarado conferem');
    expect(prov).toHaveTextContent(/Assinatura\s*não verificada/);
    const assess = within(panel).getByRole('region', { name: 'Avaliações' });
    expect(await within(assess).findByText(/O ativo mudou/)).toBeInTheDocument();
    const call = mock.to('GET', '/api/ai/supply-chain/assessments').at(-1)!;
    expect(call.query.get('subject_key')).toBe('model:/home/outro/.ollama/models/blobs/sha256-ficticio');
    expect(call.query.get('device_id')).toBe(FX_DEVICE);
    expect(within(assess).getByRole('link', { name: 'Abrir na cadeia de suprimentos' }).getAttribute('href')).toContain('tab=cadeia');
  });

  it('shows provenance of an MCP server: declared dependency, permissions and the unverified signature', async () => {
    const user = userEvent.setup();
    installFetch(routes('analyst'));
    renderApp('/ai/inventario');
    await user.click(await screen.findByRole('button', { name: 'repositorio-ficticio' }));
    const panel = await screen.findByRole('complementary', { name: 'repositorio-ficticio' });
    const prov = within(panel).getByRole('region', { name: 'Procedência' });
    expect(prov).toHaveTextContent('pacote-extra-ficticio@2.0.1');
    expect(prov).toHaveTextContent('env:TOKEN_FICTICIO');
    expect(prov).toHaveTextContent('Só pelo nome');
    expect(prov).toHaveTextContent('não verificada');
  });

  it('an old agent without the phase 5 fields still renders, without the new sections', async () => {
    const user = userEvent.setup();
    const { fxAssets } = await import('./aiFixtures');
    installFetch(routes('analyst', [['GET', '/api/ai/assets', () => json(200, fxAssets())]]));
    renderApp('/ai/inventario');
    await user.click(await screen.findByRole('button', { name: 'repositorio-ficticio' }));
    const panel = await screen.findByRole('complementary', { name: 'repositorio-ficticio' });
    expect(within(panel).queryByRole('region', { name: 'Procedência' })).toBeNull();
    expect(within(panel).queryByRole('note')).toBeNull();
    expect(within(panel).getByRole('region', { name: 'Avaliações' })).toBeInTheDocument();
  });

  it('says what changed, and that the agent did not say why when the aspects are empty', async () => {
    installFetch(routes('analyst'));
    renderApp('/ai?tab=mudancas');
    const list = await screen.findByRole('list', { name: /Mudanças, da mais recente/ });
    const items = within(list).getAllByRole('listitem').filter((li) => li.classList.contains('ai-tl-item'));
    expect(items[0]).toHaveTextContent('O que mudou: Dependência, Permissões');
    expect(items[1]).toHaveTextContent('O que mudou: motivo não informado pelo agente');
    expect(items[1]).toHaveTextContent('Análise: truncada');
  });
});

describe('Cadeia de suprimentos: reavaliações', () => {
  it('counts by status, opens an assessment with what it invalidated and decides it', async () => {
    const user = userEvent.setup();
    let decided = false;
    const mock = installFetch(
      routes('responder', [
        ['GET', `/api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}`, () => json(200, decided ? { ...fxDecided(), history: [] } : fxAssessmentDetail(FX_ASSESS_TOOL))],
        [
          'POST',
          `/api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}/decision`,
          () => {
            decided = true;
            return json(200, fxDecided());
          },
        ],
      ]),
    );
    renderApp('/ai?tab=cadeia');
    const table = await screen.findByRole('table', { name: /Reavaliações da cadeia de suprimentos/ });
    const tiles = screen.getByRole('group', { name: 'Reavaliações por situação' });
    expect(within(tiles).getByRole('button', { name: /Abertas/ })).toHaveTextContent('2');
    expect(within(tiles).getByRole('button', { name: /Aceitas com exceção/ })).toHaveTextContent('1');
    expect(within(table).getAllByRole('row')).toHaveLength(4);
    expect(within(table).getByText(/Análise: truncada/)).toBeInTheDocument();

    await user.click(within(tiles).getByRole('button', { name: /Abertas/ }));
    await vi.waitFor(() => expect(mock.to('GET', '/api/ai/supply-chain/assessments').at(-1)!.query.get('status')).toBe('open'));

    await user.click(within(await screen.findByRole('table', { name: /Reavaliações/ })).getByRole('button', { name: 'criar_branch' }));
    const panel = await screen.findByRole('complementary', { name: 'criar_branch' });
    await within(panel).findByRole('region', { name: 'Aprovações invalidadas' });
    expect(panel).toHaveTextContent('A identidade da ferramenta MCP mudou');
    expect(panel).toHaveTextContent('Descrição, Esquema de entrada');
    const invalidated = within(panel).getByRole('region', { name: 'Aprovações invalidadas' });
    expect(invalidated).toHaveTextContent('criar_branch');
    const exceptions = within(panel).getByRole('region', { name: 'Exceções incompatíveis' });
    expect(exceptions).toHaveTextContent('Fixada na identidade antiga');
    expect(exceptions).toHaveTextContent('Não fixada na identidade: revisar');
    expect(exceptions).toHaveTextContent('CHG-0001');
    const sessions = within(panel).getByRole('list', { name: /Sessões que chamaram a ferramenta/ });
    expect(within(sessions).getAllByRole('listitem')).toHaveLength(2);
    expect(sessions).toHaveTextContent('3 chamadas');
    const history = within(panel).getByRole('region', { name: 'Histórico deste ativo' });
    expect(history).toHaveTextContent('Aceita com exceção');

    const decision = within(panel).getByRole('region', { name: 'Decisão' });
    await user.click(within(decision).getByRole('radio', { name: 'Recusar' }));
    await user.type(within(decision).getByRole('textbox', { name: /Nota/ }), 'curta');
    await user.click(within(decision).getByRole('button', { name: 'Registrar a decisão' }));
    expect(within(decision).getByText(/pelo menos 8 caracteres/)).toBeInTheDocument();
    expect(mock.to('POST', `/api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}/decision`)).toHaveLength(0);
    await user.type(within(decision).getByRole('textbox', { name: /Nota/ }), ' e suficiente');
    await user.click(within(decision).getByRole('button', { name: 'Registrar a decisão' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}/decision`)).toHaveLength(1));
    expect(mock.to('POST', `/api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}/decision`)[0].body).toEqual({ decision: 'reject', note: 'curta e suficiente' });

    // decidida: quem e quando, e os controles desabilitados
    expect(await within(panel).findByText(/por Ana Exemplo \(fictícia\)/)).toBeInTheDocument();
    const after = within(panel).getByRole('region', { name: 'Decisão' });
    expect(within(after).getByRole('button', { name: 'Registrar a decisão' })).toBeDisabled();
    expect(within(after).getByRole('radio', { name: 'Aceitar' })).toBeDisabled();
    expect(within(after).getByText(/não está aberta/)).toBeInTheDocument();
  });

  it('asks for the validity of an exception before accepting with it', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('responder', [['POST', `/api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}/decision`, () => json(200, fxDecided())]]),
    );
    renderApp(`/ai?tab=cadeia&aval=${FX_ASSESS_TOOL}`);
    const panel = await screen.findByRole('complementary', { name: 'criar_branch' });
    const decision = await within(panel).findByRole('region', { name: 'Decisão' });
    await user.click(within(decision).getByRole('radio', { name: 'Aceitar com exceção' }));
    await user.type(within(decision).getByRole('textbox', { name: /Nota/ }), 'Exceção até a revisão do time');
    await user.click(within(decision).getByRole('button', { name: 'Registrar a decisão' }));
    expect(within(decision).getByText('Informe até quando a exceção vale.')).toBeInTheDocument();
    await user.type(within(decision).getByRole('textbox', { name: /A exceção vale até/ }), '31/12/2099 18:00');
    await user.click(within(decision).getByRole('button', { name: 'Registrar a decisão' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}/decision`)).toHaveLength(1));
    const body = mock.to('POST', `/api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}/decision`)[0].body as { decision: string; valid_until: string };
    expect(body.decision).toBe('accept_with_exception');
    expect(new Date(body.valid_until).getFullYear()).toBe(2099);
  });

  it('says the sessions are not tracked for a model, and an analyst cannot decide', async () => {
    installFetch(routes('analyst'));
    renderApp(`/ai?tab=cadeia&aval=${FX_ASSESS_MODEL}`);
    const panel = await screen.findByRole('complementary', { name: 'modelo-ficticio:8b' });
    expect(await within(panel).findByText('Sessões não rastreadas para este tipo de ativo.')).toBeInTheDocument();
    expect(within(panel).getAllByRole('note')[0]).toHaveTextContent('Análise truncada.');
    expect(within(panel).getByRole('list', { name: 'Sinais' })).toHaveTextContent('Pickle importa módulo perigoso');
    const decision = within(panel).getByRole('region', { name: 'Decisão' });
    expect(within(decision).queryByRole('button', { name: 'Registrar a decisão' })).toBeNull();
    expect(decision).toHaveTextContent(/Requer o papel .* para decidir/);
  });

  it('shows who decided an old assessment and keeps its form disabled', async () => {
    installFetch(routes('responder'));
    renderApp(`/ai?tab=cadeia&aval=${FX_ASSESS_OLD}`);
    const panel = await screen.findByRole('complementary', { name: 'criar_branch' });
    const decision = await within(panel).findByRole('region', { name: 'Decisão' });
    expect(decision).toHaveTextContent(/Aceita com exceção por Bruno Exemplo \(fictício\)/);
    expect(decision).toHaveTextContent(/Nota: “Mudança revisada/);
    expect(within(decision).getByRole('button', { name: 'Registrar a decisão' })).toBeDisabled();
  });

  it('warns when the data lake is down instead of failing', async () => {
    installFetch(routes('analyst', [['GET', '/api/ai/supply-chain/assessments', () => json(200, fxAssessmentList(null, [], false))]]));
    renderApp('/ai?tab=cadeia');
    expect(await screen.findByText(/O Data Lake está indisponível agora: reavaliações novas/)).toBeInTheDocument();
    expect(screen.getByText(/Nenhuma reavaliação\. Ela abre quando/)).toBeInTheDocument();
  });
});

describe('Cadeia de suprimentos: AI-BOM', () => {
  it('summarises the scope and downloads the CycloneDX file with the scope and date in the name', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('analyst', [
        [
          'GET',
          '/api/ai/supply-chain/aibom',
          (c) =>
            c.query.get('summary') === '1'
              ? json(200, FX_AIBOM_SUMMARY)
              : new Response(JSON.stringify(FX_AIBOM), { status: 200, headers: { 'content-type': 'application/vnd.cyclonedx+json', 'content-disposition': 'attachment; filename="ai-bom.cdx.json"' } }),
        ],
      ]),
    );
    const createUrl = vi.fn(() => 'blob:aibom');
    const original = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
    URL.createObjectURL = createUrl;
    URL.revokeObjectURL = vi.fn();
    const names: string[] = [];
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      names.push(this.download);
    });
    try {
      renderApp('/ai?tab=cadeia&secao=aibom');
      expect(await screen.findByText('CycloneDX 1.7')).toBeInTheDocument();
      expect(screen.getByText(/dependências são só as declaradas/)).toBeInTheDocument();
      const summaryCall = mock.to('GET', '/api/ai/supply-chain/aibom').at(-1)!;
      expect(summaryCall.query.get('summary')).toBe('1');
      expect(summaryCall.query.get('include_hostnames')).toBe('false');
      expect(summaryCall.query.get('device_id')).toBeNull();
      const checkbox = screen.getByRole('checkbox', { name: /Incluir o nome do host/ });
      expect(checkbox).not.toBeChecked();

      await user.click(screen.getByRole('button', { name: /Exportar AI-BOM/ }));
      await vi.waitFor(() => expect(names).toHaveLength(1));
      const day = new Date();
      const date = `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, '0')}-${String(day.getDate()).padStart(2, '0')}`;
      expect(names[0]).toBe(`ai-bom-organizacao-${date}.cdx.json`);
      expect(await screen.findByText(/AI-BOM exportada/)).toBeInTheDocument();

      // um host, com o nome
      await user.click(screen.getByRole('radio', { name: 'Um host' }));
      await user.selectOptions(await screen.findByRole('combobox', { name: /Host/ }), FX_DEVICE);
      // sem o nome do host no documento, o arquivo também não o leva
      await user.click(screen.getByRole('button', { name: /Exportar AI-BOM/ }));
      await vi.waitFor(() => expect(names).toHaveLength(2));
      expect(names[1]).toBe(`ai-bom-${FX_DEVICE.slice(0, 8)}-${date}.cdx.json`);
      await user.click(checkbox);
      await user.click(screen.getByRole('button', { name: /Exportar AI-BOM/ }));
      await vi.waitFor(() => expect(names).toHaveLength(3));
      expect(names[2]).toBe(`ai-bom-estacao-ficticia-01-${date}.cdx.json`);
      const download = mock.to('GET', '/api/ai/supply-chain/aibom').filter((c) => !c.query.get('summary')).at(-1)!;
      expect(download.query.get('device_id')).toBe(FX_DEVICE);
      expect(download.query.get('include_hostnames')).toBe('true');
      expect(createUrl).toHaveBeenCalledTimes(3);
    } finally {
      URL.createObjectURL = original.create;
      URL.revokeObjectURL = original.revoke;
    }
  });
});

describe('Cadeia de suprimentos: AI-BOM com o Data Lake fora do ar', () => {
  it('says so and does not offer the export', async () => {
    installFetch(routes('analyst', [['GET', '/api/ai/supply-chain/aibom', () => json(200, { available: false })]]));
    renderApp('/ai?tab=cadeia&secao=aibom');
    expect(await screen.findByText(/a AI-BOM e o resumo saem quando ele voltar/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Exportar AI-BOM/ })).toBeDisabled();
  });
});

describe('Cadeia de suprimentos: controles', () => {
  it('says the mapping does not certify, marks the unverified reference and lets an admin edit a control', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('admin', [
        ['PUT', '/api/ai/supply-chain/controls/aibom-exportada', (c) => json(200, { ...FX_CONTROLS.items[2], ...(c.body as object), status: 'valid' })],
      ]),
    );
    renderApp('/ai?tab=cadeia&secao=controles');
    expect(await screen.findByText('O mapeamento indica evidência do produto; não certifica conformidade.')).toBeInTheDocument();
    expect(screen.getByText('não verificado na fonte primária')).toBeInTheDocument();
    const table = await screen.findByRole('table', { name: /Controles e a evidência/ });
    expect(table).toHaveTextContent('Válido');
    expect(table).toHaveTextContent('Vencido');
    expect(table).toHaveTextContent('Sem escopo definido');
    expect(table).toHaveTextContent('Sem responsável');
    await user.click(within(table).getByRole('button', { name: 'Editar o controle AI-BOM exportada' }));
    const panel = await screen.findByRole('complementary', { name: 'AI-BOM exportada' });
    await user.type(within(panel).getByRole('textbox', { name: /Escopo/ }), 'Toda a organização');
    await user.type(within(panel).getByRole('textbox', { name: /Responsável/ }), 'exemplo');
    await user.type(within(panel).getByRole('textbox', { name: /Validade/ }), '30/06/2027 00:00');
    await user.click(within(panel).getByRole('button', { name: 'Salvar o controle' }));
    await vi.waitFor(() => expect(mock.to('PUT', '/api/ai/supply-chain/controls/aibom-exportada')).toHaveLength(1));
    const body = mock.to('PUT', '/api/ai/supply-chain/controls/aibom-exportada')[0].body as Record<string, string | null>;
    expect(body.scope).toBe('Toda a organização');
    expect(body.owner).toBe('exemplo');
    expect(body.exceptions).toBeNull();
    expect(new Date(body.valid_until!).getFullYear()).toBe(2027);
    expect(await within(panel).findByText('Controle salvo.')).toBeInTheDocument();
    expect(within(table).getAllByText('Válido')).toHaveLength(2);
  });

  it('an analyst reads the controls without the edit button', async () => {
    installFetch(routes('analyst'));
    renderApp('/ai?tab=cadeia&secao=controles');
    expect(await screen.findByRole('table', { name: /Controles e a evidência/ })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Editar o controle/ })).toBeNull();
  });
});

describe('Governança ativa: aprovação invalidada', () => {
  it('shows the invalidated approval with the reason and the link to the assessment', async () => {
    installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/ai/governance/approvals/pending', () => json(200, { available: true, items: [], total: 0 })],
      [
        'GET',
        '/api/ai/governance/approvals',
        () =>
          json(200, {
            items: [fxApproval({ state: 'invalidated', invalidated: { at: '2026-12-20T09:00:05Z', reason: 'tool_identity_changed', assessment_id: FX_ASSESS_TOOL } })],
            total: 1,
            limit: 20,
            offset: 0,
          }),
      ],
    ]);
    renderApp('/ai/ativa');
    const table = await screen.findByRole('table', { name: /Decisões sobre chamadas retidas/ });
    expect(await within(table).findByText('Invalidada')).toBeInTheDocument();
    expect(table).toHaveTextContent('a identidade da ferramenta mudou');
    expect(within(table).getByRole('link', { name: 'ver a reavaliação' }).getAttribute('href')).toContain(`aval=${FX_ASSESS_TOOL}`);
  });
});
