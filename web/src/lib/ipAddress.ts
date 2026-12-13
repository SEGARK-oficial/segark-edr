/**
 * Leitura de endereços IP e redes (CIDR) para as conferências do bloqueio de rede. O servidor e o agente refazem
 * todas as regras; aqui só se evita enviar o que nunca seria aceito.
 */

export interface ParsedIp {
  /** 4 ou 6. */
  version: 4 | 6;
  /** O endereço como inteiro (32 ou 128 bits). */
  bits: bigint;
}

const IPV4_RE = /^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}$/;

function parseV4(text: string): bigint | null {
  if (!IPV4_RE.test(text)) return null;
  return text.split('.').reduce((acc, part) => (acc << 8n) | BigInt(part), 0n);
}

function parseV6(text: string): bigint | null {
  if (!/^[0-9a-fA-F:.]+$/.test(text) || text.split('::').length > 2) return null;
  let head = text;
  let tail: bigint[] = [];
  const dot = text.lastIndexOf(':') >= 0 ? text.slice(text.lastIndexOf(':') + 1) : '';
  if (dot.includes('.')) {
    const v4 = parseV4(dot);
    if (v4 === null) return null;
    tail = [v4 >> 16n, v4 & 0xffffn];
    head = text.slice(0, text.lastIndexOf(':') + 1);
    // "::1.2.3.4" deixa "::" no fim; "a:b:1.2.3.4" deixa "a:b:".
    if (!head.endsWith('::')) head = head.slice(0, -1);
  }
  const compressed = head.includes('::');
  const [left, right = ''] = head.split('::');
  const groups = (s: string) => (s === '' ? [] : s.split(':'));
  const l = groups(left);
  const r = compressed ? groups(right) : [];
  const all = compressed ? [...l, ...r] : l;
  if (!all.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return null;
  const total = all.length + tail.length;
  if (compressed ? total > 7 : total !== 8) return null;
  const toNum = (g: string) => BigInt(`0x${g}`);
  const fill = compressed ? new Array<bigint>(8 - total).fill(0n) : [];
  const words = [...l.map(toNum), ...fill, ...r.map(toNum), ...tail];
  if (words.length !== 8) return null;
  return words.reduce((acc, w) => (acc << 16n) | w, 0n);
}

/** Um endereço IPv4 ou IPv6 em texto, sem prefixo. */
export function parseIp(text: string): ParsedIp | null {
  const v4 = parseV4(text);
  if (v4 !== null) return { version: 4, bits: v4 };
  const v6 = parseV6(text);
  return v6 === null ? null : { version: 6, bits: v6 };
}

/** O IPv4 dentro de um `::ffff:a.b.c.d`, ou null. */
export function mappedV4(ip: ParsedIp): bigint | null {
  if (ip.version !== 6 || ip.bits >> 32n !== 0xffffn) return null;
  return ip.bits & 0xffffffffn;
}

export interface ParsedNet extends ParsedIp {
  /** Comprimento do prefixo (32/128 para um endereço sem barra). */
  prefix: number;
  /** Havia uma barra no texto. */
  hasPrefix: boolean;
}

/** `endereço` ou `endereço/prefixo`; null quando o texto não é um dos dois. */
export function parseNet(text: string): ParsedNet | null {
  const parts = text.trim().split('/');
  if (parts.length > 2) return null;
  const ip = parseIp(parts[0]);
  if (!ip) return null;
  const max = ip.version === 4 ? 32 : 128;
  if (parts.length === 1) return { ...ip, prefix: max, hasPrefix: false };
  if (!/^[0-9]{1,3}$/.test(parts[1]) || Number(parts[1]) > max) return null;
  return { ...ip, prefix: Number(parts[1]), hasPrefix: true };
}

/** Os bits de host (além do prefixo) são todos zero. */
export function hostBitsZero(net: ParsedNet): boolean {
  const total = net.version === 4 ? 32 : 128;
  const hostBits = BigInt(total - net.prefix);
  return (net.bits & ((1n << hostBits) - 1n)) === 0n;
}

/** Duas redes do mesmo tipo se tocam quando uma contém a outra (prefixos alinhados). */
export function overlaps(a: { version: 4 | 6; bits: bigint; prefix: number }, b: { version: 4 | 6; bits: bigint; prefix: number }): boolean {
  if (a.version !== b.version) return false;
  const total = a.version === 4 ? 32 : 128;
  const common = Math.min(a.prefix, b.prefix);
  const shift = BigInt(total - common);
  return a.bits >> shift === b.bits >> shift;
}

/** Forma canônica para detectar repetidos (`::ffff:1.2.3.4` e `1.2.3.4` são o mesmo host). */
export function canonicalIp(ip: ParsedIp): string {
  const v4 = mappedV4(ip);
  return v4 !== null ? `4:${v4}` : `${ip.version}:${ip.bits}`;
}
