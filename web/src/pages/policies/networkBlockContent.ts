/**
 * Conferências do lado do cliente da política "Bloqueio de rede" (chunk `network_block` v1). O servidor valida de
 * novo com o analisador do agente (que recusa a política inteira se algo estiver inválido); aqui se diz, ao lado do
 * campo, o que nunca será aceito.
 */
import { hostBitsZero, mappedV4, overlaps, parseNet, type ParsedNet } from '../../lib/ipAddress';

type Rec = Record<string, unknown>;

export const NB_ID_RE = /^[A-Za-z0-9._:-]{1,64}$/;
export const NB_MAX_ADDRESS_ENTRIES = 4096;
export const NB_MAX_DOMAIN_ENTRIES = 1024;
export const NB_MAX_REASON = 128;
export const NB_MAX_EXPIRES_AT = 7258118400;
/** Mais larga que isto o agente recusa: /8 no IPv4, /16 no IPv6. */
export const NB_MIN_PREFIX_V4 = 8;
export const NB_MIN_PREFIX_V6 = 16;

/** Redes que o bloqueio nunca pode tocar (conter ou estar contida): o agente as protege. */
const RESERVED: { text: string; net: { version: 4 | 6; bits: bigint; prefix: number } }[] = [
  { text: '0.0.0.0/8', net: { version: 4, bits: 0n, prefix: 8 } },
  { text: '127.0.0.0/8', net: { version: 4, bits: 127n << 24n, prefix: 8 } },
  { text: '169.254.0.0/16', net: { version: 4, bits: (169n << 24n) | (254n << 16n), prefix: 16 } },
  { text: '224.0.0.0/4', net: { version: 4, bits: 224n << 24n, prefix: 4 } },
  { text: '240.0.0.0/4', net: { version: 4, bits: 240n << 24n, prefix: 4 } },
  { text: '::/128', net: { version: 6, bits: 0n, prefix: 128 } },
  { text: '::1/128', net: { version: 6, bits: 1n, prefix: 128 } },
  { text: 'fe80::/10', net: { version: 6, bits: 0xfe80n << 112n, prefix: 10 } },
  { text: 'ff00::/8', net: { version: 6, bits: 0xffn << 120n, prefix: 8 } },
];

function text(rec: Rec, key: string): string {
  const v = rec[key];
  return typeof v === 'string' ? v : v === undefined || v === null ? '' : String(v);
}

function controlChars(value: string): boolean {
  return [...value].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127);
}

/** O IPv4 mapeado (`::ffff:a.b.c.d/n`) conta como IPv4 com prefixo n-96. */
function effective(net: ParsedNet): { version: 4 | 6; bits: bigint; prefix: number } {
  const v4 = mappedV4(net);
  if (v4 !== null && net.prefix >= 96) return { version: 4, bits: v4, prefix: net.prefix - 96 };
  return { version: net.version, bits: net.bits, prefix: net.prefix };
}

/** Problema de um endereço ou rede (CIDR) da lista de bloqueio; null quando serve. */
export function checkBlockAddress(value: string): string | null {
  const raw = value.trim();
  if (!raw) return 'Informe o endereço ou a rede.';
  const net = parseNet(raw);
  if (!net) return `"${raw}" não é um IP nem uma rede (ex.: 203.0.113.7 ou 198.51.100.0/24).`;
  if (!hostBitsZero(net)) return `"${raw}" tem bits de host ligados: use o endereço da rede (ex.: 198.51.100.0/24).`;
  const eff = effective(net);
  const minPrefix = eff.version === 4 ? NB_MIN_PREFIX_V4 : NB_MIN_PREFIX_V6;
  if (eff.prefix < minPrefix) return `Rede ampla demais: o menor prefixo aceito é /${minPrefix} no IPv${eff.version}.`;
  const hit = RESERVED.find((r) => overlaps(eff, r.net));
  if (hit) return `"${raw}" toca a rede protegida ${hit.text}, que nunca é bloqueada.`;
  return null;
}

/** Problema de um domínio (ASCII em minúsculas, 2 ou mais rótulos; internacionais só em punycode). */
export function checkBlockDomain(value: string): string | null {
  const raw = value;
  if (!raw) return 'Informe o domínio.';
  if ([...raw].some((c) => c.charCodeAt(0) > 127)) return 'Domínio internacional só em punycode (xn--…), em ASCII.';
  if (raw.endsWith('.')) return 'Sem ponto no fim do domínio.';
  if (raw.length > 253) return 'Domínio longo demais (máximo de 253 caracteres).';
  if (raw !== raw.toLowerCase()) return 'Use o domínio em letras minúsculas.';
  const labels = raw.split('.');
  if (labels.length < 2) return 'O domínio precisa de ao menos dois rótulos (ex.: exemplo.com).';
  for (const label of labels) {
    if (label.length < 1 || label.length > 63) return 'Cada rótulo do domínio tem de 1 a 63 caracteres.';
    if (!/^[a-z0-9-]+$/.test(label)) return 'Domínio: só letras minúsculas, dígitos e hífen em cada rótulo.';
    if (label.startsWith('-') || label.endsWith('-')) return 'Nenhum rótulo do domínio pode começar ou terminar com hífen.';
  }
  if (/^[0-9]+$/.test(labels[labels.length - 1])) return 'O último rótulo não pode ser só de dígitos (isso seria um IP).';
  return null;
}

export type NetworkBlockKind = 'address' | 'domain';

/** Uma entrada é de domínio quando traz a chave `domain` (mesmo vazia, enquanto se digita). */
export function entryKind(rec: Rec): NetworkBlockKind {
  return 'domain' in rec ? 'domain' : 'address';
}

/** Problemas de uma entrada, na ordem em que o operador os corrige. */
export function checkNetworkBlockEntry(rec: Rec, others: Rec[] = []): string[] {
  const problems: string[] = [];
  const id = text(rec, 'id');
  if (!NB_ID_RE.test(id)) problems.push('ID: 1 a 64 caracteres entre letras, números, ".", "_", ":" e "-".');
  else if (others.some((o) => o.id === id)) problems.push(`ID "${id}" repetido.`);
  const hasAddress = 'address' in rec;
  const hasDomain = 'domain' in rec;
  const direction = rec.direction;
  if (hasAddress === hasDomain) {
    problems.push('Informe só o endereço ou só o domínio (um dos dois).');
  } else if (hasAddress) {
    const problem = checkBlockAddress(text(rec, 'address'));
    if (problem) problems.push(problem);
    if (rec.include_subdomains !== undefined) problems.push('Subdomínios só valem para domínio.');
    if (direction !== undefined && !['in', 'out', 'both'].includes(String(direction))) problems.push('Sentido: entrada, saída ou os dois.');
  } else {
    const problem = checkBlockDomain(text(rec, 'domain'));
    if (problem) problems.push(problem);
    if (rec.include_subdomains !== undefined && typeof rec.include_subdomains !== 'boolean') problems.push('Subdomínios: sim ou não.');
    if (direction !== undefined && direction !== 'out') problems.push('Domínio só vale no sentido de saída.');
  }
  const expires = rec.expires_at;
  if (expires !== undefined && (typeof expires !== 'number' || !Number.isInteger(expires) || expires < 1 || expires > NB_MAX_EXPIRES_AT))
    problems.push('Data de vencimento inválida.');
  const reason = rec.reason;
  if (reason !== undefined) {
    const r = typeof reason === 'string' ? reason : '';
    if (typeof reason !== 'string' || Array.from(r).length < 1 || Array.from(r).length > NB_MAX_REASON || controlChars(r))
      problems.push(`Motivo: 1 a ${NB_MAX_REASON} caracteres, sem caracteres de controle.`);
  }
  return problems;
}

export function countEntries(list: Rec[]): { addresses: number; domains: number } {
  let addresses = 0;
  let domains = 0;
  for (const r of list) {
    if ('domain' in r) domains += 1;
    else addresses += 1;
  }
  return { addresses, domains };
}

/** Problemas dos limites da lista inteira. */
export function checkNetworkBlockLimits(list: Rec[], maxAddresses = NB_MAX_ADDRESS_ENTRIES, maxDomains = NB_MAX_DOMAIN_ENTRIES): string[] {
  const { addresses, domains } = countEntries(list);
  const out: string[] = [];
  if (addresses > maxAddresses) out.push(`No máximo ${maxAddresses} endereços (há ${addresses}).`);
  if (domains > maxDomains) out.push(`No máximo ${maxDomains} domínios (há ${domains}).`);
  return out;
}
