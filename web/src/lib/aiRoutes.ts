/**
 * Where each part of the AI area lives (contract C7): five destinations, each with one row of tabs. Every link to it
 * goes through `aiHref(place, filters)`, so an address changes in one table; the former addresses are translated by
 * `aiLegacyTarget` with their filters.
 */
const AI = '/ai';
export const AI_INVENTORY = `${AI}/inventario`;
export const AI_SESSIONS = `${AI}/conversas`;
export const AI_RESPONSE = `${AI}/resposta`;
export const AI_POLICIES = `${AI}/politicas`;

/** `[path, tab, secao]`; the first tab of a destination carries no `tab`, and the first view of a tab no `secao`. */
const PLACES = {
  ativos: [AI_INVENTORY],
  mudancas: [AI_INVENTORY, 'mudancas'],
  cadeia: [AI_INVENTORY, 'cadeia'],
  identidades: [AI_INVENTORY, 'identidades'],
  aprovacoes: [AI_RESPONSE],
  contencoes: [AI_RESPONSE, 'contencoes'],
  coordenada: [AI_RESPONSE, 'coordenada'],
  travas: [AI_RESPONSE, 'travas'],
  chamadas: [AI_RESPONSE, 'chamadas'],
  ferramentas: [AI_POLICIES],
  execucao: [AI_POLICIES, 'execucao'],
  excecoes: [AI_POLICIES, 'execucao', 'excecoes'],
  efeito: [AI_POLICIES, 'execucao', 'contencao'],
  navegador: [AI_POLICIES, 'navegador'],
  decisoes: [AI_POLICIES, 'navegador', 'decisoes'],
  rede: [AI_POLICIES, 'navegador', 'rede'],
  distribuicao: [AI_POLICIES, 'navegador', 'distribuicao'],
  captura: [AI_POLICIES, 'captura'],
  cobertura: [AI_POLICIES, 'cobertura'],
  coberturaFerramentas: [AI_POLICIES, 'cobertura', 'ferramentas'],
  coberturaExecucao: [AI_POLICIES, 'cobertura', 'execucao'],
  coberturaNavegador: [AI_POLICIES, 'cobertura', 'navegador'],
  conectores: [AI_POLICIES, 'conectores'],
  saude: [AI_POLICIES, 'saude'],
} as const satisfies Record<string, readonly [string, string?, string?]>;
export type AiPlace = keyof typeof PLACES;

type Filters = Record<string, string | number | null | undefined>;

/** The overview (no place), or a tab of one of the other destinations, with the filters that open the right list. */
export function aiHref(place?: AiPlace, filters: Filters = {}): string {
  const [path, tab, section] = (place ? PLACES[place] : [AI]) as readonly [string, string?, string?];
  const p = new URLSearchParams();
  if (tab) p.set('tab', tab);
  if (section) p.set('secao', section);
  for (const [k, v] of Object.entries(filters)) if (v !== null && v !== undefined && v !== '') p.set(k, String(v));
  const q = p.toString();
  return q ? `${path}?${q}` : path;
}

/** Former page → its former tab → where that is now (`''`: the page without a tab). */
const LEGACY: Record<string, Record<string, AiPlace>> = {
  [AI]: {
    ativos: 'ativos',
    mudancas: 'mudancas',
    cadeia: 'cadeia',
    saude: 'saude',
    contencoes: 'contencoes',
    identidades: 'identidades',
    conectores: 'conectores',
  },
  [`${AI}/ativa`]: {
    '': 'aprovacoes',
    aprovacoes: 'aprovacoes',
    chamadas: 'chamadas',
    cobertura: 'coberturaFerramentas',
    travas: 'travas',
    politica: 'ferramentas',
  },
  [`${AI}/confianca`]: {
    '': 'execucao',
    perfil: 'execucao',
    excecoes: 'excecoes',
    contencao: 'efeito',
    cobertura: 'coberturaExecucao',
  },
  [`${AI}/navegador`]: {
    '': 'coberturaNavegador',
    cobertura: 'coberturaNavegador',
    decisoes: 'decisoes',
    rede: 'rede',
    politica: 'navegador',
    distribuicao: 'distribuicao',
  },
  [AI_SESSIONS]: { privacidade: 'captura' },
};
/** Filters of the former `/ai`, whose first tab was the asset list: a link with one of them still wants that list. */
const ASSET_FILTERS = ['type', 'risk', 'q', 'removed'];

/** The new address of a former AI one, filters and hash kept; `null` when the address is current. */
export function aiLegacyTarget(pathname: string, search: string, hash = ''): string | null {
  const path = pathname.replace(/\/+$/, '');
  const table = Object.hasOwn(LEGACY, path) ? LEGACY[path] : null;
  if (!table) return null;
  const params = new URLSearchParams(search);
  const tab = params.get('tab') ?? '';
  const own = (k: string) => (Object.hasOwn(table, k) ? table[k] : undefined);
  const place = own(tab) ?? own('') ?? (path === AI && ASSET_FILTERS.some((k) => params.has(k)) ? 'ativos' : null);
  if (!place) return null;
  params.delete('tab');
  const base = aiHref(place);
  const rest = params.toString();
  return `${base}${rest ? `${base.includes('?') ? '&' : '?'}${rest}` : ''}${hash}`;
}
