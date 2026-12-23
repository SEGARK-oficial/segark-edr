import { screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { aiHref, aiLegacyTarget } from '../../lib/aiRoutes';
import { installFetch, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

/** Toda URL antiga da governança de IA e onde ela mora agora, com os filtros que ela já aceitava (contrato C7). */
const REDIRECTS: [string, string, string, string][] = [
  // [antiga, nova, destino, aba]
  ['/ai?tab=ativos', '/ai/inventario', 'Inventário', 'Ativos'],
  ['/ai?type=model&risk=high&q=servidor%20x&removed=1', '/ai/inventario?type=model&risk=high&q=servidor+x&removed=1', 'Inventário', 'Ativos'],
  ['/ai?tab=mudancas&days=7&change=added&asset_id=mcp%3Aa&device_id=d1', '/ai/inventario?tab=mudancas&days=7&change=added&asset_id=mcp%3Aa&device_id=d1', 'Inventário', 'Mudanças'],
  ['/ai?tab=cadeia', '/ai/inventario?tab=cadeia', 'Inventário', 'Cadeia de suprimentos'],
  ['/ai?tab=cadeia&secao=aibom&device_id=d1', '/ai/inventario?tab=cadeia&secao=aibom&device_id=d1', 'Inventário', 'Cadeia de suprimentos'],
  ['/ai?tab=cadeia&status=open&subject_key=s&aval=a1', '/ai/inventario?tab=cadeia&status=open&subject_key=s&aval=a1', 'Inventário', 'Cadeia de suprimentos'],
  ['/ai?tab=identidades&kind=agent&state=active&q=bot', '/ai/inventario?tab=identidades&kind=agent&state=active&q=bot', 'Inventário', 'Identidades e agentes'],
  ['/ai?tab=saude', '/ai/politicas?tab=saude', 'Políticas e cobertura', 'Saúde da coleta'],
  ['/ai?tab=conectores&novo=1', '/ai/politicas?tab=conectores&novo=1', 'Políticas e cobertura', 'Conectores'],
  ['/ai?tab=contencoes&device_id=d1', '/ai/resposta?tab=contencoes&device_id=d1', 'Aprovações e resposta', 'Contenções'],
  ['/ai/ativa', '/ai/resposta', 'Aprovações e resposta', 'Aprovações'],
  ['/ai/ativa?tab=aprovacoes', '/ai/resposta', 'Aprovações e resposta', 'Aprovações'],
  ['/ai/ativa?tab=chamadas&days=30&effective=deny&forward=refused&channel=hook', '/ai/resposta?tab=chamadas&days=30&effective=deny&forward=refused&channel=hook', 'Aprovações e resposta', 'Registro de chamadas'],
  ['/ai/ativa?tab=travas', '/ai/resposta?tab=travas', 'Aprovações e resposta', 'Travas'],
  ['/ai/ativa?tab=cobertura', '/ai/politicas?tab=cobertura&secao=ferramentas', 'Políticas e cobertura', 'Cobertura'],
  ['/ai/ativa?tab=politica', '/ai/politicas', 'Políticas e cobertura', 'Ferramentas'],
  ['/ai/confianca', '/ai/politicas?tab=execucao', 'Políticas e cobertura', 'Execução'],
  ['/ai/confianca?proposta=p1', '/ai/politicas?tab=execucao&proposta=p1', 'Políticas e cobertura', 'Execução'],
  ['/ai/confianca?tab=perfil', '/ai/politicas?tab=execucao', 'Políticas e cobertura', 'Execução'],
  ['/ai/confianca?tab=excecoes&estado=pending', '/ai/politicas?tab=execucao&secao=excecoes&estado=pending', 'Políticas e cobertura', 'Execução'],
  ['/ai/confianca?tab=contencao&dias=30', '/ai/politicas?tab=execucao&secao=contencao&dias=30', 'Políticas e cobertura', 'Execução'],
  ['/ai/confianca?tab=cobertura', '/ai/politicas?tab=cobertura&secao=execucao', 'Políticas e cobertura', 'Cobertura'],
  ['/ai/navegador', '/ai/politicas?tab=cobertura&secao=navegador', 'Políticas e cobertura', 'Cobertura'],
  ['/ai/navegador?tab=cobertura', '/ai/politicas?tab=cobertura&secao=navegador', 'Políticas e cobertura', 'Cobertura'],
  ['/ai/navegador?tab=decisoes&days=30&account=personal&direction=input&effective=block', '/ai/politicas?tab=navegador&secao=decisoes&days=30&account=personal&direction=input&effective=block', 'Políticas e cobertura', 'Navegador e rede'],
  ['/ai/navegador?tab=rede&days=1&confidence=high', '/ai/politicas?tab=navegador&secao=rede&days=1&confidence=high', 'Políticas e cobertura', 'Navegador e rede'],
  ['/ai/navegador?tab=politica', '/ai/politicas?tab=navegador', 'Políticas e cobertura', 'Navegador e rede'],
  ['/ai/navegador?tab=distribuicao', '/ai/politicas?tab=navegador&secao=distribuicao', 'Políticas e cobertura', 'Navegador e rede'],
  ['/ai/conversas?tab=privacidade', '/ai/politicas?tab=captura', 'Políticas e cobertura', 'Captura e privacidade'],
];

describe('Governança de IA: endereços antigos', () => {
  it.each(REDIRECTS)('%s → %s', async (from, to, destination, tab) => {
    installFetch(sessionRoutes('analyst'));
    const { router } = renderApp(from);
    const nav = await screen.findByRole('navigation', { name: 'Governança de IA' });
    await waitFor(() => expect(router.state.location.pathname + router.state.location.search).toBe(to));
    expect(within(nav).getByRole('link', { name: destination })).toHaveAttribute('aria-current', 'page');
    expect(await screen.findByRole('tab', { name: tab })).toHaveAttribute('aria-selected', 'true');
  });

  it.each(['/ai', '/ai?days=30', '/ai?tab=constructor', '/ai/conversas?tab=busca', '/ai/conversas?risk=denied', '/ai/resposta', '/ai/politicas?tab=cobertura', '/ai/toString'])(
    '%s é atual: não redireciona',
    (url) => {
      const [path, search = ''] = url.split('?');
      expect(aiLegacyTarget(path, search ? `?${search}` : '')).toBeNull();
    },
  );

  it('keeps the hash and never loops', () => {
    expect(aiLegacyTarget('/ai/ativa/', '?tab=travas', '#x')).toBe('/ai/resposta?tab=travas#x');
    for (const [, to] of REDIRECTS) {
      const [path, search = ''] = to.split('?');
      expect(aiLegacyTarget(path, search && `?${search}`)).toBeNull();
    }
  });

  it('has the five destinations, one of them current', async () => {
    installFetch(sessionRoutes('analyst'));
    renderApp('/ai');
    const nav = await screen.findByRole('navigation', { name: 'Governança de IA' });
    const links = within(nav).getAllByRole('link');
    expect(links.map((l) => [l.textContent, l.getAttribute('href')])).toEqual([
      ['Visão geral', '/ai'],
      ['Inventário', '/ai/inventario'],
      ['Sessões', '/ai/conversas'],
      ['Aprovações e resposta', '/ai/resposta'],
      ['Políticas e cobertura', '/ai/politicas'],
    ]);
    expect(links.filter((l) => l.hasAttribute('aria-current'))).toHaveLength(1);
    expect(aiHref('ativos', { q: '', risk: null })).toBe('/ai/inventario');
  });
});
