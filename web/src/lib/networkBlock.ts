/**
 * Bloqueio de rede (ação da console `NetworkBlock`, estado `networkBlock` do host): os textos, a conferência dos IPs
 * e o corpo do pedido que a página do host, o alerta e o resultado da ação compartilham. O servidor e o agente
 * refazem todas as regras; aqui só se evita enviar o que nunca seria aceito.
 */
import { canonicalIp, mappedV4, overlaps, parseIp, type ParsedIp } from './ipAddress';

export type NetworkBlockOp = 'block' | 'unblock';

export const NETWORK_BLOCK_MAX_IPS = 32;

/** Validade do bloqueio pedido pela console (`ttlSecs`: 60 s a 30 dias; o padrão é 24 horas). */
export const NETWORK_BLOCK_TTL_CHOICES: { value: string; label: string }[] = [
  { value: '3600', label: '1 hora' },
  { value: '14400', label: '4 horas' },
  { value: '86400', label: '24 horas' },
  { value: '604800', label: '7 dias' },
  { value: '2592000', label: '30 dias' },
];
export const NETWORK_BLOCK_DEFAULT_TTL = '86400';

export const NETWORK_BLOCK_MODE_LABEL: Record<string, string> = {
  off: 'Desligado',
  audit: 'Auditoria',
  enforce: 'Imposição',
};

/** Por que o agente recusou um IP (resposta da ação e contadores de pedidos dinâmicos recusados). */
export const NETWORK_BLOCK_REFUSED_LABEL: Record<string, string> = {
  protected: 'Protegido (gerência, never_block, DNS/DHCP ou endereço do próprio host)',
  not_blockable: 'Endereço que não pode ser bloqueado (loopback, multicast, link-local ou não especificado)',
  disabled: 'Bloqueio dinâmico desligado na política',
  full: 'Lista cheia (limite de entradas atingido)',
  rate_limited: 'Limite de pedidos por minuto atingido',
  bad_request: 'Pedido inválido',
  other: 'Outro motivo',
};

export function refusedLabel(reason: string): string {
  return NETWORK_BLOCK_REFUSED_LABEL[reason] ?? reason;
}

/** A lista que o status traz como vetor ou como texto separado por vírgula. */
export function listOf(value: unknown): string[] {
  if (Array.isArray(value)) return value.filter((v) => typeof v === 'string' || typeof v === 'number').map(String).filter(Boolean);
  if (typeof value === 'string') return value.split(',').map((s) => s.trim()).filter(Boolean);
  return [];
}

/** Os IPs de um texto livre (espaço, vírgula, ponto e vírgula ou uma linha por IP). */
export function splitIps(text: string): string[] {
  return text.split(/[\s,;]+/).filter(Boolean);
}

/** Endereços que o agente nunca bloqueia: a console já recusa antes de enviar. */
function blockRefusal(ip: ParsedIp): string | null {
  const v4 = ip.version === 4 ? ip.bits : mappedV4(ip);
  if (v4 !== null) {
    const a = { version: 4 as const, bits: v4 };
    if (overlaps({ ...a, prefix: 32 }, { version: 4, bits: 0n, prefix: 8 })) return 'não especificado';
    if (overlaps({ ...a, prefix: 32 }, { version: 4, bits: 127n << 24n, prefix: 8 })) return 'loopback';
    if (overlaps({ ...a, prefix: 32 }, { version: 4, bits: (169n << 24n) | (254n << 16n), prefix: 16 })) return 'link-local';
    if (overlaps({ ...a, prefix: 32 }, { version: 4, bits: 224n << 24n, prefix: 4 })) return 'multicast';
    if (v4 === 0xffffffffn) return 'broadcast';
    if (overlaps({ ...a, prefix: 32 }, { version: 4, bits: 240n << 24n, prefix: 4 })) return 'reservado (240.0.0.0/4)';
    return null;
  }
  const a = { version: 6 as const, bits: ip.bits, prefix: 128 };
  if (ip.bits === 0n) return 'não especificado';
  if (ip.bits === 1n) return 'loopback';
  if (overlaps(a, { version: 6, bits: 0xfe80n << 112n, prefix: 10 })) return 'link-local';
  if (overlaps(a, { version: 6, bits: 0xffn << 120n, prefix: 8 })) return 'multicast';
  return null;
}

/** Os IPs prontos para o pedido, ou o que corrigir (1 a 32 endereços, sem rede, sem repetidos). */
export function checkNetworkBlockIps(text: string, op: NetworkBlockOp): { ips: string[] } | { error: string } {
  const list = splitIps(text);
  if (list.length === 0) return { error: 'Informe ao menos um endereço IP.' };
  if (list.length > NETWORK_BLOCK_MAX_IPS) return { error: `No máximo ${NETWORK_BLOCK_MAX_IPS} endereços por pedido.` };
  const seen = new Set<string>();
  for (const item of list) {
    if (item.includes('/')) return { error: `"${item}": informe um endereço, não uma rede (sem /prefixo).` };
    const ip = parseIp(item);
    if (!ip) return { error: `"${item}" não é um endereço IPv4 nem IPv6 válido.` };
    const key = canonicalIp(ip);
    if (seen.has(key)) return { error: `O endereço ${item} aparece mais de uma vez.` };
    seen.add(key);
    if (op === 'block') {
      const why = blockRefusal(ip);
      if (why) return { error: `${item} é um endereço ${why}: não pode ser bloqueado.` };
    }
  }
  return { ips: list };
}

/** Corpo `payload` da ação (o motivo da operação vai no `reason` da ação; o servidor o copia para o agente). */
export function buildNetworkBlockPayload(op: NetworkBlockOp, ips: string[], ttl: string): Record<string, unknown> {
  return op === 'block' ? { op, ips, ttlSecs: Number(ttl) } : { op, ips };
}

/** O estado `networkBlock` que o agente relatou, no que a console precisa para liberar o botão. */
export interface NetworkBlockGate {
  state?: unknown;
  mode?: unknown;
  consoleActions?: unknown;
}

/**
 * Por que a console não oferece a operação neste host (null: pode oferecer). O servidor aplica a mesma regra
 * (409 `network_block_unavailable`).
 */
export function networkBlockUnavailable(status: NetworkBlockGate | null | undefined, op: NetworkBlockOp): string | null {
  if (!status) return 'O agente deste host não relatou o bloqueio de rede.';
  if (!listOf(status.consoleActions).includes(op)) return 'O agente deste host ainda não executa o bloqueio pela console.';
  if (status.state === 'off' || status.mode === 'off') return 'A política de bloqueio de rede está desligada neste host.';
  if (status.state === 'unavailable') return 'O bloqueio de rede está indisponível neste host agora.';
  if (status.mode !== 'audit' && status.mode !== 'enforce') return 'A política de bloqueio de rede está desligada neste host.';
  return null;
}
