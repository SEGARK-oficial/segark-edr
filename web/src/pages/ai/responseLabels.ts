import type { Tone } from '../../components/ui';
import type { IdentityAction, LayerName, LayerState, OrderState } from '../../api/aiResponse';

/** Rótulos da resposta coordenada (fase 3C), num lugar só para a lista, a ordem e os testes. */

export const RESPONSE_STEPS = ['Preparar', 'Autorizar', 'Executar', 'Confirmar', 'Recuperar'] as const;

export const ORDER_STATE_LABEL: Record<OrderState, string> = {
  preparing: 'Simulando',
  prepare_failed: 'Simulação falhou',
  awaiting_approval: 'Aguardando autorização',
  approved: 'Autorizada',
  approval_expired: 'Autorização vencida',
  order_expired: 'Ordem vencida',
  cancelled: 'Cancelada',
  pending: 'Pendente',
  confirmed: 'Confirmada em todas as camadas',
  partial: 'Parcial',
  failed: 'Falhou',
  expired: 'Não chegou',
};

export const ORDER_STATE_TONE: Record<OrderState, Tone> = {
  preparing: 'pending',
  prepare_failed: 'danger',
  awaiting_approval: 'warning',
  approved: 'info',
  approval_expired: 'warning',
  order_expired: 'neutral',
  cancelled: 'neutral',
  pending: 'pending',
  confirmed: 'success',
  partial: 'warning',
  failed: 'danger',
  expired: 'warning',
};

export const LAYER_STATE_LABEL: Record<LayerState, string> = {
  not_started: 'Não iniciada',
  pending: 'Pendente',
  confirmed: 'Confirmada',
  partial: 'Parcial',
  failed: 'Falhou',
  expired: 'Não chegou',
  unsupported: 'Sem suporte',
};

export const LAYER_STATE_TONE: Record<LayerState, Tone> = {
  not_started: 'neutral',
  pending: 'pending',
  confirmed: 'success',
  partial: 'warning',
  failed: 'danger',
  expired: 'warning',
  unsupported: 'neutral',
};

export const LAYER_LABEL: Record<LayerName, string> = {
  gateway: 'Gateway MCP',
  endpoint: 'Endpoint',
  identity: 'Identidade e SaaS',
};

export const LAYER_ORDER: LayerName[] = ['gateway', 'endpoint', 'identity'];

export const IDENTITY_ACTION_LABEL: Record<IdentityAction, string> = {
  disable_identity: 'Suspender a identidade',
  revoke_delegated_grant: 'Revogar uma permissão delegada',
  remove_app_role_assignment: 'Remover uma permissão de aplicativo',
  enable_identity: 'Reabilitar a identidade',
};

export const GATEWAY_SCOPE_LABEL: Record<string, string> = {
  ai_instance: 'Só a instância do agente',
  ai_session: 'Só a sessão',
  host: 'O host inteiro (escalada)',
};

export const ACTION_LABEL: Record<string, string> = {
  lock: 'travar o gateway',
  unlock: 'destravar o gateway',
  kill_ai_instance: 'encerrar a instância',
  ...Object.fromEntries(Object.entries(IDENTITY_ACTION_LABEL).map(([k, v]) => [k, v.charAt(0).toLowerCase() + v.slice(1)])),
};

/** Códigos de recusa e de falta de suporte em texto para o analista. */
export const CODE_TEXT: Record<string, string> = {
  ai_lock_agent_too_old: 'o agente do host não anuncia a trava do gateway',
  agent_too_old: 'o agente do host não anuncia este recurso: atualize o agente',
  agent_unavailable: 'o agente do host está indisponível',
  unsupported_os: 'recurso só do agente Linux nesta versão',
  inactive: 'o dispositivo não está ativo',
  ai_containment_agent_too_old: 'o agente do host não anuncia a contenção de instância',
  ai_containment_invalid_instance: 'a instância da detecção não nomeia um processo deste host',
  response_not_enabled: 'a resposta de identidade está desligada nesta instalação',
  response_provider_unverified: 'o provedor real ainda não foi verificado: só o simulado executa',
  simulated_not_allowed: 'o provedor simulado não executa em produção',
  unsupported_provider: 'este provedor não tem resposta de identidade',
  connector_unavailable: 'o conector foi removido ou desligado',
  not_dedicated: 'identidade de terceiro ou gerenciada: revogue a concessão específica',
  target_changed: 'o alvo mudou no provedor depois da preparação; nada foi escrito',
  order_signature_invalid: 'a autorização da ordem não confere',
  confirmation_window: 'o provedor aceitou, mas a releitura não mostrou o efeito em 24 h',
};

export function codeText(code: string | null | undefined, fallback?: string | null): string {
  if (!code) return fallback ?? '';
  return CODE_TEXT[code] ?? fallback ?? code;
}

/** Etapa atual (0–4) da ordem, ou -1 cancelada. */
export function responseStepOf(state: OrderState): number {
  switch (state) {
    case 'preparing':
    case 'prepare_failed':
      return 0;
    case 'awaiting_approval':
    case 'approval_expired':
    case 'order_expired':
      return 1;
    case 'approved':
      return 2;
    case 'pending':
    case 'confirmed':
      return 3;
    case 'partial':
    case 'failed':
    case 'expired':
      return 4;
    case 'cancelled':
      return -1;
  }
}

/** Milissegundos em texto curto ("1,2 s", "850 ms"). */
export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toLocaleString('pt-BR', { maximumFractionDigits: 1 })} s`;
}

/** ISO 8601 de duração ("PT90M", "PT24H") em texto. */
export function formatDuration(iso: string | null | undefined): string {
  if (!iso) return '—';
  const m = /^PT(?:(\d+)H)?(?:(\d+)M)?$/.exec(iso);
  if (!m) return iso;
  const h = Number(m[1] ?? 0);
  const min = Number(m[2] ?? 0);
  if (h && !min) return `${h} h`;
  if (!h) return `${min} min`;
  return `${h} h ${min} min`;
}
