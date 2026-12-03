import { describe, expect, it } from 'vitest';
import { legacyTarget } from './legacyRoutes';

/** The target split into path, query (as parsed pairs) and hash, so encoding choices do not matter. */
function parse(target: string | null) {
  expect(target).not.toBeNull();
  const url = new URL(target as string, 'http://console.test');
  return { path: url.pathname, query: [...url.searchParams.entries()], hash: url.hash };
}

const target = (old: string) => {
  const url = new URL(old, 'http://console.test');
  return legacyTarget(url.pathname, url.search, url.hash);
};

describe('legacyTarget', () => {
  it.each([
    ['/conta', '/account'],
    ['/dispositivos', '/devices'],
    ['/dispositivos/d1', '/devices/d1'],
    ['/dispositivos/d1/live-response', '/devices/d1/live-response'],
    ['/dispositivos/d1/historia', '/devices/d1/story'],
    ['/atualizacoes', '/updates'],
    ['/conteineres', '/containers'],
    ['/alertas', '/alerts'],
    ['/alertas/excecoes', '/alerts/exceptions'],
    ['/alertas/a1', '/alerts/a1'],
    ['/alertas/a1/historia', '/alerts/a1/story'],
    ['/casos', '/cases'],
    ['/casos/c1', '/cases/c1'],
    ['/casos/c1/evidencia/at1', '/cases/c1/evidence/at1'],
    ['/investigacao', '/investigation'],
    ['/investigacao/data-lake', '/investigation/data-lake'],
    ['/investigacao/live-discover', '/investigation/live-discover'],
    ['/investigacao/live-discover/consulta/hunt%3Aioc_connections_to_ip', '/investigation/live-discover/query/hunt%3Aioc_connections_to_ip'],
    ['/investigacao/live-discover/consulta/hunt:ioc_connections_to_ip', '/investigation/live-discover/query/hunt:ioc_connections_to_ip'],
    ['/investigacao/live-discover/nova', '/investigation/live-discover/new'],
    ['/investigacao/eventos/e1/relacionados', '/investigation/events/e1/related'],
    ['/investigacao/processos', '/devices'],
    ['/reputacao', '/reputation'],
    ['/politicas', '/policies'],
    ['/politicas/p1', '/policies/p1'],
    ['/configuracoes', '/settings'],
    ['/configuracoes/seguranca', '/settings/security'],
    ['/configuracoes/inteligencia', '/settings/intelligence'],
    ['/instalacao', '/install'],
    ['/usuarios', '/users'],
    ['/integracoes', '/integrations'],
    ['/auditoria', '/audit'],
    ['/operacoes/resposta', '/response'],
    ['/operacoes/resposta/acoes/x1', '/response/actions/x1'],
    ['/licenca', '/license'],
    ['/plataforma', '/platform'],
    ['/logs/acoes/x1', '/response/actions/x1'],
    ['/resposta/d1', '/devices/d1/live-response'],
    ['/acoes/x1', '/response/actions/x1'],
  ])('%s → %s', (old, next) => {
    expect(target(old)).toBe(next);
  });

  it('ignores a trailing slash', () => {
    expect(target('/alertas/')).toBe('/alerts');
    expect(target('/dispositivos/d1/')).toBe('/devices/d1');
  });

  it('translates the tab and the graph node of an alert investigation, keeping the node id', () => {
    const t = parse(target('/alertas/38bf8ac8-7dc7-4799-8d38-8c756000affa?aba=investigacao&no=a:trigger:b445552c:8873:869685'));
    expect(t.path).toBe('/alerts/38bf8ac8-7dc7-4799-8d38-8c756000affa');
    expect(t.query).toEqual([
      ['tab', 'investigation'],
      ['node', 'a:trigger:b445552c:8873:869685'],
    ]);
  });

  it('translates the view and the mode of the graph', () => {
    const t = parse(target('/alertas/a1/historia?vista=lista&modo=completo'));
    expect(t.path).toBe('/alerts/a1/story');
    expect(t.query).toEqual([
      ['view', 'list'],
      ['mode', 'full'],
    ]);
  });

  it('keeps the process and the moment of a device tab', () => {
    const t = parse(target('/dispositivos/d1?aba=processos&pid=42&at=2026-11-01T00:00:00Z'));
    expect(t.path).toBe('/devices/d1');
    expect(t.query).toEqual([
      ['tab', 'processes'],
      ['pid', '42'],
      ['at', '2026-11-01T00:00:00Z'],
    ]);
  });

  it('keeps unknown keys, every value it does not know and the hash verbatim', () => {
    const t = target('/alertas?status=&q=powershell%20-enc&det=a1&custom=Investiga%C3%A7%C3%A3o#top');
    expect(t).toBe('/alerts?status=&q=powershell%20-enc&det=a1&custom=Investiga%C3%A7%C3%A3o#top');
  });

  it('keeps repeated keys and user text that happens to be a Portuguese tab name', () => {
    const t = parse(target('/investigacao?aba=eventos&f=a&f=b&text=processos'));
    expect(t.path).toBe('/investigation');
    expect(t.query).toEqual([
      ['tab', 'events'],
      ['f', 'a'],
      ['f', 'b'],
      ['text', 'processos'],
    ]);
  });

  it('translates the section of the admin pages and keeps an old hash', () => {
    expect(parse(target('/licenca?secao=gestao')).query).toEqual([['section', 'management']]);
    expect(parse(target('/configuracoes?secao=integracoes')).query).toEqual([['section', 'integrations']]);
    expect(target('/plataforma#chaves')).toBe('/platform#chaves');
    expect(parse(target('/plataforma?secao=versoes')).query).toEqual([['section', 'versions']]);
  });

  it('translates the case and the response tabs', () => {
    expect(parse(target('/casos/c1?aba=resposta')).query).toEqual([['tab', 'response']]);
    expect(parse(target('/operacoes/resposta?aba=sessoes&device_id=d1')).query).toEqual([
      ['tab', 'sessions'],
      ['device_id', 'd1'],
    ]);
    expect(parse(target('/operacoes/resposta?fila=pending')).query).toEqual([['queue', 'pending']]);
  });

  it('sends the device response tab, an older alias, to its actions history', () => {
    expect(parse(target('/dispositivos/d1?aba=resposta')).query).toEqual([['tab', 'actions']]);
  });

  it('translates the data lake links (catalog, saved search, owner)', () => {
    expect(parse(target('/investigacao/data-lake?catalogo=proc_by_hash&v.hash=ab&run=1')).query).toEqual([
      ['catalog', 'proc_by_hash'],
      ['v.hash', 'ab'],
      ['run', '1'],
    ]);
    expect(parse(target('/investigacao?salva=s1')).query).toEqual([['saved', 's1']]);
    expect(parse(target('/investigacao?aba=salvas&dono=organizacao')).query).toEqual([
      ['tab', 'saved'],
      ['owner', 'tenant'],
    ]);
  });

  it('translates the Live Discover links and filters', () => {
    expect(parse(target('/investigacao/live-discover/consulta/hunt%3Ax?v.ip=1.2.3.4&sistema=linux&execucao=r1')).query).toEqual([
      ['v.ip', '1.2.3.4'],
      ['os', 'linux'],
      ['run', 'r1'],
    ]);
    expect(
      parse(target('/investigacao/live-discover?busca=ssh&origem=minhas&custo=baixo&privilegio=sem-root&fontes=sem&categoria=network'))
        .query,
    ).toEqual([
      ['search', 'ssh'],
      ['origin', 'saved'],
      ['cost', 'low'],
      ['privilege', 'no_root'],
      ['sources', 'none'],
      ['category', 'network'],
    ]);
    expect(parse(target('/investigacao/live-discover?aba=historico&execucao=r1')).query).toEqual([
      ['tab', 'history'],
      ['run', 'r1'],
    ]);
    expect(parse(target('/investigacao/live-discover?consulta=hunt%3Ax')).query).toEqual([['query', 'hunt:x']]);
  });

  it('translates the reputation form prefill and filters', () => {
    expect(parse(target('/reputacao?novo=block&sha256=ab&nome=evil.exe&comentario=Detec%C3%A7%C3%A3o%20a1')).query).toEqual([
      ['new', 'block'],
      ['sha256', 'ab'],
      ['name', 'evil.exe'],
      ['comment', 'Detecção a1'],
    ]);
    expect(parse(target('/reputacao?lista=allow&estado=active')).query).toEqual([
      ['list', 'allow'],
      ['state', 'active'],
    ]);
  });

  it('translates the policies view and the process story of a device', () => {
    expect(parse(target('/politicas?view=grupos')).query).toEqual([['view', 'groups']]);
    expect(parse(target('/dispositivos/d1/historia?guid=g1&alerta=a1&at=2026-11-01T00:00:00Z')).query).toEqual([
      ['guid', 'g1'],
      ['alert', 'a1'],
      ['at', '2026-11-01T00:00:00Z'],
    ]);
  });

  it('sends the former standalone screens to their tab, the address own tab winning', () => {
    const tree = parse(target('/investigacao/processos/d1?pid=42&aba=geral'));
    expect(tree.path).toBe('/devices/d1');
    expect(tree.query).toEqual([
      ['tab', 'processes'],
      ['pid', '42'],
    ]);
    expect(target('/resposta')).toBe('/response?tab=sessions');
    expect(parse(target('/acoes?device_id=d1')).query).toEqual([
      ['tab', 'actions'],
      ['device_id', 'd1'],
    ]);
  });

  it('sends /logs to wherever each of its tabs lives now', () => {
    expect(target('/logs?aba=acoes&device_id=d1')).toBe('/response?tab=actions&device_id=d1');
    expect(target('/logs?aba=sessoes')).toBe('/response?tab=sessions');
    expect(target('/logs?aba=auditoria&actor=ana')).toBe('/audit?actor=ana');
    expect(legacyTarget('/logs', '', '')).toBe('/audit');
    expect(legacyTarget('/logs', '', '', { admin: false })).toBe('/response?tab=actions');
  });

  it('translates the old query of the dashboard, whose path did not change', () => {
    expect(target('/?dias=30')).toBe('/?days=30');
    expect(target('/')).toBeNull();
    expect(target('/?days=30')).toBeNull();
  });

  it('returns null for an address that is not an old one', () => {
    expect(target('/alerts/a1?tab=investigation')).toBeNull();
    expect(target('/devices')).toBeNull();
    expect(target('/nao-existe')).toBeNull();
    expect(target('/alertas/a1/outra-coisa')).toBeNull();
  });
});
