/**
 * The console's former Portuguese addresses (`/alertas/…?aba=investigacao`), translated to the English ones it uses
 * now (`/alerts/…?tab=investigation`). Bookmarks, shared links and links pasted in tickets keep working: the path,
 * the query keys and the fixed vocabularies carried in the URL (tab, section, view…) are translated; every other
 * value (ids, search text, timestamps, graph node ids) and the `#hash` are kept byte for byte.
 *
 * Everything about the old addresses lives here, in one table: the pages only know the new names.
 */

/** Old query key → new key (only keys that were Portuguese words). */
export const LEGACY_KEYS: Readonly<Record<string, string>> = {
  aba: 'tab',
  alerta: 'alert',
  busca: 'search',
  catalogo: 'catalog',
  categoria: 'category',
  comentario: 'comment',
  consulta: 'query',
  custo: 'cost',
  dias: 'days',
  dono: 'owner',
  estado: 'state',
  execucao: 'run',
  fila: 'queue',
  fontes: 'sources',
  lista: 'list',
  modo: 'mode',
  no: 'node',
  nome: 'name',
  novo: 'new',
  origem: 'origin',
  privilegio: 'privilege',
  salva: 'saved',
  secao: 'section',
  sistema: 'os',
  vista: 'view',
};

/** Per (new) key, the fixed vocabulary that was Portuguese: old value → new value. Other values pass verbatim. */
export const LEGACY_VALUES: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  tab: {
    // alert
    resumo: 'summary',
    investigacao: 'investigation',
    // device
    geral: 'overview',
    deteccoes: 'detections',
    eventos: 'events',
    processos: 'processes',
    usuarios: 'users',
    conteineres: 'containers',
    integridade: 'integrity',
    politicas: 'policies',
    acoes: 'actions',
    arquivos: 'files',
    diagnostico: 'diagnostics',
    administracao: 'admin',
    // case
    atividade: 'activity',
    notas: 'notes',
    resposta: 'response',
    // containers
    imagens: 'images',
    // data lake
    catalogo: 'catalog',
    salvas: 'saved',
    // live discover
    consultas: 'queries',
    historico: 'history',
    // response (and the former /logs)
    sessoes: 'sessions',
    auditoria: 'audit',
  },
  section: {
    // settings
    acesso: 'access',
    agentes: 'agents',
    dados: 'data',
    integracoes: 'integrations',
    // license
    'visao-geral': 'overview',
    admissao: 'admission',
    gestao: 'management',
    // platform
    catalogos: 'catalogs',
    versoes: 'versions',
    conteudo: 'content',
    organizacoes: 'organizations',
    chaves: 'keys',
    pacotes: 'packages',
  },
  view: {
    // incident story
    grafo: 'graph',
    lista: 'list',
    // policies
    grupos: 'groups',
    configuracoes: 'settings',
  },
  mode: { completo: 'full', caminho: 'path' },
  // Live Discover catalogue filters
  origin: { catalogo: 'catalog', minhas: 'saved' },
  cost: { baixo: 'low', medio: 'medium', alto: 'high' },
  privilege: { 'sem-root': 'no_root' },
  sources: { sem: 'none' },
  // saved searches of the data lake
  owner: { minhas: 'mine', organizacao: 'tenant' },
};

/** A value that meant something else on one page: the device's old `aba=resposta` was its actions history. */
const PAGE_VALUES: readonly { page: RegExp; key: string; values: Readonly<Record<string, string>> }[] = [
  { page: /^\/devices\/[^/]+$/, key: 'tab', values: { resposta: 'actions' } },
];

interface PathRule {
  /** Old pattern: literal segments, `:name` (one segment) and a trailing `*` (the rest, verbatim). */
  from: string;
  /** New pattern, with the same `:name` and `*`. */
  to: string;
  /** Query the new address always carries (wins over the old query's own keys). */
  query?: Record<string, string>;
}

/** Old path → new path, most specific first. */
const PATHS: readonly PathRule[] = [
  { from: '/conta', to: '/account' },
  { from: '/dispositivos', to: '/devices' },
  { from: '/dispositivos/:id', to: '/devices/:id' },
  { from: '/dispositivos/:id/live-response', to: '/devices/:id/live-response' },
  { from: '/dispositivos/:id/historia', to: '/devices/:id/story' },
  { from: '/atualizacoes', to: '/updates' },
  { from: '/conteineres', to: '/containers' },
  { from: '/alertas', to: '/alerts' },
  { from: '/alertas/excecoes', to: '/alerts/exceptions' },
  { from: '/alertas/:id', to: '/alerts/:id' },
  { from: '/alertas/:id/historia', to: '/alerts/:id/story' },
  { from: '/casos', to: '/cases' },
  { from: '/casos/:id', to: '/cases/:id' },
  { from: '/casos/:id/evidencia/:attachment', to: '/cases/:id/evidence/:attachment' },
  { from: '/investigacao', to: '/investigation' },
  { from: '/investigacao/data-lake', to: '/investigation/data-lake' },
  { from: '/investigacao/live-discover', to: '/investigation/live-discover' },
  { from: '/investigacao/live-discover/nova', to: '/investigation/live-discover/new' },
  { from: '/investigacao/live-discover/consulta/*', to: '/investigation/live-discover/query/*' },
  { from: '/investigacao/eventos/:eventId/relacionados', to: '/investigation/events/:eventId/related' },
  // the process tree was a screen of its own before it became a tab of the device
  { from: '/investigacao/processos', to: '/devices' },
  { from: '/investigacao/processos/:deviceId', to: '/devices/:deviceId', query: { tab: 'processes' } },
  { from: '/reputacao', to: '/reputation' },
  { from: '/politicas', to: '/policies' },
  { from: '/politicas/:id', to: '/policies/:id' },
  { from: '/configuracoes', to: '/settings' },
  { from: '/configuracoes/seguranca', to: '/settings/security' },
  { from: '/configuracoes/inteligencia', to: '/settings/intelligence' },
  { from: '/instalacao', to: '/install' },
  { from: '/usuarios', to: '/users' },
  { from: '/integracoes', to: '/integrations' },
  { from: '/auditoria', to: '/audit' },
  { from: '/operacoes/resposta', to: '/response' },
  { from: '/operacoes/resposta/acoes/:id', to: '/response/actions/:id' },
  { from: '/licenca', to: '/license' },
  { from: '/plataforma', to: '/platform' },
  // earlier homes of "Resposta" and of the audit trail ("Logs e auditoria", standalone actions and sessions)
  { from: '/logs/acoes/:id', to: '/response/actions/:id' },
  { from: '/resposta', to: '/response', query: { tab: 'sessions' } },
  { from: '/resposta/:deviceId', to: '/devices/:deviceId/live-response' },
  { from: '/acoes', to: '/response', query: { tab: 'actions' } },
  { from: '/acoes/:id', to: '/response/actions/:id' },
];

const split = (path: string) => path.split('/').filter(Boolean);

/** The new path for an old one (segments compared as they are in the URL, i.e. still percent-encoded). */
function matchPath(pathname: string): { path: string; query?: Record<string, string> } | null {
  const actual = split(pathname);
  for (const rule of PATHS) {
    const pattern = split(rule.from);
    const splat = pattern[pattern.length - 1] === '*';
    const fixed = splat ? pattern.slice(0, -1) : pattern;
    if (splat ? actual.length < fixed.length : actual.length !== fixed.length) continue;
    const params: Record<string, string> = {};
    const ok = fixed.every((seg, i) => {
      if (seg.startsWith(':')) {
        params[seg.slice(1)] = actual[i];
        return true;
      }
      return seg === actual[i];
    });
    if (!ok) continue;
    const rest = actual.slice(fixed.length).join('/');
    const path = split(rule.to)
      .map((seg) => (seg === '*' ? rest : seg.startsWith(':') ? params[seg.slice(1)] : seg))
      .filter(Boolean)
      .join('/');
    return { path: `/${path}`, query: rule.query };
  }
  return null;
}

function decode(raw: string): string {
  try {
    return decodeURIComponent(raw.replace(/\+/g, ' '));
  } catch {
    return raw;
  }
}

/**
 * The old query translated for the new page: keys and fixed vocabularies renamed, everything else verbatim (each
 * `key=value` pair is rewritten only where a name changes, so ids, text and node ids keep their exact encoding).
 * `own` is the query the new address imposes: its keys win over the same keys of the old query; `drop` lists (new)
 * keys the new page has no use for.
 */
function translateQuery(search: string, page: string, own: Record<string, string> = {}, drop: readonly string[] = []): string {
  const out: string[] = Object.entries(own).map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
  const query = search.startsWith('?') ? search.slice(1) : search;
  for (const pair of query.split('&')) {
    if (!pair) continue;
    const eq = pair.indexOf('=');
    const rawKey = eq < 0 ? pair : pair.slice(0, eq);
    const rawValue = eq < 0 ? null : pair.slice(eq + 1);
    const oldKey = decode(rawKey);
    const key = LEGACY_KEYS[oldKey] ?? oldKey;
    if (key in own || drop.includes(key)) continue;
    const outKey = key === oldKey ? rawKey : encodeURIComponent(key);
    if (rawValue === null) {
      out.push(outKey);
      continue;
    }
    const value = decode(rawValue);
    const pageValues = PAGE_VALUES.find((p) => p.key === key && p.page.test(page))?.values;
    const renamed = pageValues?.[value] ?? LEGACY_VALUES[key]?.[value];
    out.push(`${outKey}=${renamed === undefined ? rawValue : encodeURIComponent(renamed)}`);
  }
  return out.length ? `?${out.join('&')}` : '';
}

/** Whether an address of the root (the dashboard, whose path did not change) still carries an old query key. */
function hasLegacyKey(search: string): boolean {
  return [...new URLSearchParams(search).keys()].some((k) => k in LEGACY_KEYS);
}

/**
 * The new address of an old one, or `null` when it is not an old address. `pathname` and `search` are as in the
 * browser's location (percent-encoded); `hash` (with its `#`) is kept verbatim.
 *
 * `/logs` (the former "Logs e auditoria") opened the audit trail for administrators and the actions for everyone
 * else: `admin` says which (default: administrator).
 */
export function legacyTarget(pathname: string, search: string, hash: string, opts: { admin?: boolean } = {}): string | null {
  const clean = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
  if (clean === '/' || clean === '') {
    return hasLegacyKey(search) ? `/${translateQuery(search, '/')}${hash}` : null;
  }
  if (clean === '/logs') {
    // each of its tabs moved: the audit trail to its own page, the actions and the sessions to "Resposta"
    const tab = new URLSearchParams(search).get('aba');
    const target = tab === 'acoes' ? 'actions' : tab === 'sessoes' ? 'sessions' : tab === 'auditoria' ? 'audit'
      : opts.admin === false ? 'actions' : 'audit';
    return target === 'audit'
      ? `/audit${translateQuery(search, '/audit', {}, ['tab'])}${hash}`
      : `/response${translateQuery(search, '/response', { tab: target })}${hash}`;
  }
  const match = matchPath(clean);
  if (!match) return null;
  return `${match.path}${translateQuery(search, match.path, match.query)}${hash}`;
}
