import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { FX_BR_COVERAGE, FX_BR_SIMULATION, FX_TOKENS, FX_TOKEN_TEXT, fxBrowserPolicy, fxDecisions, fxNetwork } from './browserFixtures';

// Navegador e dados (fase 4A). Dados fictícios (browserFixtures.ts).

vi.setConfig({ testTimeout: 30_000 });

function routes(role: 'analyst' | 'admin' = 'analyst', extra: Route[] = []): Route[] {
  return [
    ...sessionRoutes(role),
    ...extra,
    ['GET', '/api/ai/browser/coverage', () => json(200, FX_BR_COVERAGE)],
    ['GET', '/api/ai/browser/decisions', () => json(200, fxDecisions())],
    ['GET', '/api/ai/browser/network', () => json(200, fxNetwork())],
    ['GET', '/api/ai/browser/policy', () => json(200, fxBrowserPolicy())],
    ['GET', '/api/ai/browser/tokens', () => json(200, { items: FX_TOKENS })],
  ];
}

describe('Navegador e dados: cobertura', () => {
  it('counts what the list shows and never calls a gap a block', async () => {
    installFetch(routes());
    renderApp('/ai/navegador');
    expect(await screen.findByRole('heading', { name: 'Políticas e cobertura', level: 1 })).toBeInTheDocument();
    expect(await screen.findByText(/3 instalações cobertas/)).toBeInTheDocument();
    expect(screen.getByText(/5 sem cobertura/)).toBeInTheDocument();
    const installs = screen.getByRole('table', { name: /Instalações da extensão/ });
    expect(within(installs).getAllByRole('row')).toHaveLength(1 + FX_BR_COVERAGE.items.length);
    expect(within(installs).getByText('extensão inativa')).toBeInTheDocument();
    expect(within(installs).getByText('perfil não gerenciado')).toBeInTheDocument();
    expect(within(installs).getByText('rules[3].decision')).toBeInTheDocument();
    const gaps = screen.getByRole('table', { name: 'Navegadores sem a extensão' });
    expect(within(gaps).getAllByRole('row')).toHaveLength(1 + FX_BR_COVERAGE.gaps.length);
    expect(within(gaps).getByText('navegador sem a extensão')).toBeInTheDocument();
    // a gap is "sem cobertura", never a block: the only labels are coberto, só relata and sem cobertura
    const labels = [installs, gaps].flatMap((t) => [...t.querySelectorAll('.badge')].map((b) => b.textContent));
    expect(new Set(labels)).toEqual(new Set(['Coberto', 'Só relata', 'Política antiga', 'Sem cobertura']));
    expect([installs.textContent, gaps.textContent].join(' ')).not.toMatch(/bloquead|recusad[oa] o envio/i);
    // a política recusada não derruba a cobertura, mas diz o campo e desde quando vale a que está em uso
    const stale = within(installs).getByText('Política antiga').closest('tr')!;
    expect(stale).toHaveTextContent('campo rules[0].decision');
    expect(stale).toHaveTextContent(/desde .*2026|desde há/);
    // coberto é a entrada: a conta e a resposta que ninguém lê são ditas
    expect(screen.getByText(/Dos 38 apps do catálogo, a extensão lê a conta em 0 e a resposta em 0/)).toBeInTheDocument();
    const byBrowser = screen.getByRole('table', { name: 'Cobertura por navegador' });
    const chrome = within(byBrowser).getByRole('row', { name: /Chrome/ });
    expect(within(chrome).getAllByRole('cell').map((c) => c.textContent)).toEqual(['Chrome', '2', '0', '4']);
  });
});

describe('Navegador e dados: decisões e rede', () => {
  it('shows only metadata and keeps the filters in the URL', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes());
    renderApp('/ai/navegador?tab=decisoes');
    const table = await screen.findByRole('table', { name: /Decisões da extensão/ });
    expect(within(table).getAllByRole('row')).toHaveLength(5);
    expect(within(table).getAllByText('cpf × 2')).toHaveLength(3);
    expect(within(table).getByText(/\.pdf, 20 KiB/)).toBeInTheDocument();
    // a output that the rule would block is reported only
    const out = within(table).getByRole('row', { name: /Resposta/ });
    expect(within(out).getByText('Relatada')).toBeInTheDocument();
    await user.selectOptions(screen.getByRole('combobox', { name: 'Conta' }), 'personal');
    await vi.waitFor(() => expect(mock.to('GET', '/api/ai/browser/decisions').at(-1)?.query.get('account')).toBe('personal'));
  });

  it('shows the name with its source and confidence, and the limits', async () => {
    installFetch(routes());
    renderApp('/ai/navegador?tab=rede');
    const table = await screen.findByRole('table', { name: /Destinos de rede/ });
    expect(within(table).getByText('api.modelo-ficticio.example')).toBeInTheDocument();
    expect(within(table).getByText(/SNI do mesmo socket/)).toBeInTheDocument();
    expect(within(table).getByText(/um de: a\.exemplo-ficticio\.example, b\.exemplo-ficticio\.example/)).toBeInTheDocument();
    expect(within(table).getAllByText(/bytes não dizem o conteúdo/)).toHaveLength(2);
    expect(screen.getByText(/2 linhas de 1 instância/)).toBeInTheDocument();
  });
});

describe('Navegador e dados: política e distribuição', () => {
  it('simulates an action through the same decider and validates the editor', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('analyst', [
        ['POST', '/api/ai/browser/simulate', () => json(200, FX_BR_SIMULATION)],
        ['POST', '/api/ai/browser/policy/validate', () => json(200, { valid: false, error: { path: 'rules[0].extra', message: 'campo desconhecido' } })],
      ]),
    );
    renderApp('/ai/navegador?tab=politica');
    expect(await screen.findByText('Revisão vigente')).toBeInTheDocument();
    expect(screen.getByText(/não é lido: a extensão não roda nesses endereços; só dá para bloquear/)).toBeInTheDocument();
    expect(screen.getByText(/Requer o papel/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Simular' }));
    const result = await screen.findByRole('region', { name: 'Resultado da simulação' });
    expect(within(result).getByText('Recusada')).toBeInTheDocument();
    expect(mock.to('POST', '/api/ai/browser/simulate')[0].body).toEqual({
      document: null,
      action: { app: 'chat_lab', account: 'personal', direction: 'input', action: 'paste', detections: { cpf: 1 }, file_ext: null },
    });
    await user.click(screen.getByRole('button', { name: 'Validar' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('rules[0].extra');
  });

  it('issues a token once and downloads an artifact with it (admin)', async () => {
    const user = userEvent.setup();
    const saved: string[] = [];
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: () => 'blob:x', revokeObjectURL: () => undefined }));
    HTMLAnchorElement.prototype.click = function () {
      saved.push(this.download);
    };
    const mock = installFetch(
      routes('admin', [
        ['POST', '/api/ai/browser/tokens', () => json(201, { ...FX_TOKENS[0], id: 't2', token: FX_TOKEN_TEXT })],
        [
          'POST',
          '/api/ai/browser/artifact',
          () => new Response('{"ExtensionSettings":{}}', { status: 200, headers: { 'content-type': 'application/json', 'content-disposition': 'attachment; filename="openedr-navegador-bdp.json"' } }),
        ],
      ]),
    );
    renderApp('/ai/navegador?tab=distribuicao');
    await user.click(await screen.findByRole('button', { name: 'Emitir token…' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Emitir' }));
    expect(await screen.findByText(FX_TOKEN_TEXT)).toBeInTheDocument();
    await user.type(screen.getByRole('textbox', { name: /Token de ingestão/ }), FX_TOKEN_TEXT);
    const settings = screen.getByRole('textbox', { name: /ExtensionSettings que a empresa já distribui/ });
    await user.click(settings);
    await user.paste('{"*":');
    expect(screen.getByRole('button', { name: 'Baixar o artefato' })).toBeDisabled();
    await user.paste('{"installation_mode":"blocked"}}');
    await user.click(screen.getByRole('checkbox', { name: /Desligar a janela anônima/ }));
    await user.click(screen.getByRole('button', { name: 'Baixar o artefato' }));
    await vi.waitFor(() => expect(saved).toEqual(['openedr-navegador-bdp.json']));
    expect(mock.to('POST', '/api/ai/browser/artifact')[0].body).toEqual({
      format: 'linux_json',
      token: FX_TOKEN_TEXT,
      heartbeat_s: 300,
      existing_settings: { '*': { installation_mode: 'blocked' } },
      close_private: true,
    });
  });

  it('tells an analyst that distribution needs an admin', async () => {
    installFetch(routes('analyst'));
    renderApp('/ai/navegador?tab=distribuicao');
    expect(await screen.findByText(/para emitir o token de ingestão/)).toBeInTheDocument();
  });
});
