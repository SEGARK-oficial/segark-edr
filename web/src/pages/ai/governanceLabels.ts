import type { Tone } from '../../components/ui';
import type { ApprovalState, Decision, Delivery, DeliveryState, Effective, ForwardState, GovMode, LockScope, LockState, Route } from '../../api/aiGovernance';

/** Textos da governança ativa de IA (fase 3A; contrato do agente `docs/contratos/governanca-ativa.md`). */

export const MODE_LABEL: Record<GovMode, string> = { off: 'Desligada', audit: 'Auditoria', enforce: 'Aplicação' };
export const MODE_NOTE: Record<GovMode, string> = {
  off: 'Nada é decidido: toda chamada segue.',
  audit: 'As regras não bloqueiam nem retêm: o que seria negado ou retido é registrado como “seria”.',
  enforce: 'As decisões valem: negar bloqueia e reter espera aprovação.',
};

/** Classe de risco que o agente usa sem o serviço de decisão: só leitura é baixo. */
export const RISK_LABEL = { low: 'leitura', high: 'demais ações' } as const;

export const DECISION_LABEL: Record<Decision, string> = { allow: 'Permitir', audit: 'Auditar', ask: 'Pedir aprovação', deny: 'Negar' };

export const EFFECTIVE_LABEL: Record<Effective, string> = {
  allow: 'Permitida',
  audit: 'Auditada',
  ask: 'Retida para aprovação',
  deny: 'Negada',
  would_ask: 'Seria retida (auditoria)',
  would_deny: 'Seria negada (auditoria)',
  invalidated: 'Aprovações invalidadas',
};
export const EFFECTIVE_TONE: Partial<Record<string, Tone>> = {
  deny: 'danger',
  ask: 'warning',
  would_deny: 'pending',
  would_ask: 'pending',
  invalidated: 'warning',
};

export const REASON_LABEL: Record<string, string> = {
  rule: 'regra da política',
  locked: 'trava do gateway de ferramentas',
  governance_off: 'política desligada',
  server_version_mismatch: 'versão do servidor fora da lista fixada',
  unknown_default: 'padrão para o que a política não cobre',
  args_too_large: 'argumentos grandes demais para decidir',
  pending_approval: 'sem aprovação no prazo',
  params_changed: 'parâmetros diferentes dos aprovados',
  replay: 'aprovação já usada',
  expired: 'aprovação ou pendência vencida',
  wrong_scope: 'aprovação de outro escopo',
  tool_identity_changed: 'a identidade da ferramenta mudou',
  policy_changed: 'a política mudou desde a aprovação',
  refused_by_approver: 'recusada por um operador',
  four_eyes_required: 'faltou o segundo aprovador',
  binding_hash_mismatch: 'a aprovação não corresponde a esta chamada',
  invalid_approval: 'aprovação malformada',
  saturated: 'agente sobrecarregado: valeu a regra de contingência',
};

export function reasonText(reason: string): string {
  return REASON_LABEL[reason] ?? reason;
}

export const FORWARD_LABEL: Record<ForwardState, string> = {
  refused: 'Não encaminhada',
  pending: 'Retida',
  released: 'Liberada ao cliente',
  forwarded: 'Encaminhada',
  completed: 'Concluída no servidor',
  failed: 'Falhou no servidor',
  unknown: 'Sem desfecho conhecido',
  audited: 'Seguiu e foi registrada',
  invalidated: 'Identidade mudou',
};
export const FORWARD_NOTE: Partial<Record<ForwardState, string>> = {
  released: 'Liberada ao cliente de IA; o que ele fez depois não é observado.',
  unknown: 'O gateway encaminhou, mas não sabe se o servidor executou (conexão caiu ou prazo estourou).',
  invalidated: 'Não é uma chamada: a identidade da ferramenta mudou e o agente invalidou as aprovações e as pendências dela.',
};
export const FORWARD_TONE: Partial<Record<string, Tone>> = { failed: 'danger', unknown: 'warning', pending: 'warning', invalidated: 'warning' };

export const CHANNEL_LABEL: Record<string, string> = { hook: 'No cliente de IA', mcp_gateway: 'No gateway MCP' };
/** Os pontos de decisão que o agente anuncia. */
export const ANNOUNCED_LABEL: Record<string, string> = { hook_claude_code: 'Claude Code', hook_codex: 'Codex', mcp_stdio: 'servidores MCP locais' };
export const CLIENT_LABEL: Record<string, string> = { claude_code: 'Claude Code', codex: 'Codex' };

export const ACTION_CLASS_LABEL: Record<string, string> = {
  read: 'leitura',
  write: 'escrita',
  execute: 'execução',
  network: 'rede',
  destructive: 'destrutiva',
  unknown: 'desconhecida',
};

/** O que a chamada faz, pelo verbo da classe da ação (a ferramenta e o servidor vêm depois). */
export const ACTION_TITLE: Record<string, string> = {
  read: 'Ler dados com',
  write: 'Gravar dados com',
  execute: 'Executar código com',
  network: 'Acessar a rede com',
  destructive: 'Apagar ou sobrescrever dados com',
};
export const VIA_LABEL: Record<string, string> = { hook: 'no próprio cliente', mcp_gateway: 'pelo gateway MCP' };

export const APPROVAL_STATE_LABEL: Record<ApprovalState, string> = {
  awaiting_second: 'Falta o segundo aprovador',
  sending: 'Enviando ao host',
  stored: 'Guardada no host',
  consumed: 'Usada pela chamada',
  denied: 'Recusada',
  refused_by_host: 'Recusada pelo host',
  expired: 'Vencida',
  not_delivered: 'Não chegou ao host',
  failed: 'Falhou',
  invalidated: 'Invalidada',
};
export const APPROVAL_STATE_TONE: Record<ApprovalState, Tone> = {
  awaiting_second: 'warning',
  sending: 'pending',
  stored: 'info',
  consumed: 'success',
  denied: 'neutral',
  refused_by_host: 'danger',
  expired: 'neutral',
  not_delivered: 'warning',
  failed: 'danger',
  invalidated: 'warning',
};

export const SCOPE_LABEL: Record<LockScope, string> = { ai_instance: 'Instância de IA', ai_session: 'Sessão de IA', host: 'Host inteiro' };

export const LOCK_STATE_LABEL: Record<LockState, string> = {
  locking: 'Travando',
  lock_failed: 'Trava não aplicada',
  active: 'Travada',
  unlock_requested: 'Liberação pedida',
  unlocking: 'Liberando',
  released: 'Liberada',
  unlock_failed: 'Liberação falhou',
};
export const LOCK_STATE_TONE: Record<LockState, Tone> = {
  locking: 'pending',
  lock_failed: 'danger',
  active: 'critical',
  unlock_requested: 'warning',
  unlocking: 'pending',
  released: 'neutral',
  unlock_failed: 'danger',
};

/** Rotas da cobertura: “sem mediação” não é bloqueio nem permissão, é ausência de mediação. */
export const ROUTE_LABEL: Record<Route, string> = {
  mediated: 'Mediado pelo gateway',
  unmediated: 'Sem mediação',
  hook_managed: 'Verificado no cliente',
  hook_absent: 'Cliente sem verificação',
};
export const ROUTE_TONE: Partial<Record<Route, Tone>> = { mediated: 'success', hook_managed: 'success', unmediated: 'warning', hook_absent: 'warning' };

/** O estado real da entrega por host: no manifesto, assinado, aplicado pelo agente. */
export const DELIVERY_STATE_LABEL: Record<DeliveryState, string> = {
  no_policy: 'Nada salvo ainda',
  not_announced: 'Não enviada: o agente não conhece a política',
  failed: 'Assinatura recusada',
  outdated: 'Aguardando recompilação',
  signing: 'Aguardando o assinador',
  waiting_agent: 'Assinada, aguardando o agente',
  applied: 'Aplicada pelo agente',
};

export const DELIVERY_STATE_TONE: Partial<Record<DeliveryState, Tone>> = {
  failed: 'danger',
  outdated: 'pending',
  signing: 'pending',
  waiting_agent: 'pending',
  applied: 'success',
};

export const DELIVERY_TEXT = {
  applies: 'Recebe as regras de ferramenta',
  not_applicable: 'Sem regras de ferramenta: o agente deste host não as aplica',
  absent: 'A política não tem regras de ferramenta',
} as const;

/** O que o host recebe da política: as regras de ferramenta, o perfil de execução e o que ficou de fora. */
export function deliveryText(d: Pick<Delivery, 'delivers' | 'governance' | 'exec_trust' | 'dropped_rules' | 'conversation_only'>): string {
  if (d.conversation_only) return 'Recebe só a política de captura: nenhuma regra é aplicada neste host';
  const parts = [d.governance ? DELIVERY_TEXT[d.governance] : 'Recebe só as regras de execução'];
  if (d.exec_trust === 'applies') parts.push('recebe o perfil de execução');
  if (d.exec_trust === 'not_applicable') parts.push('sem o perfil de execução: o agente deste host não o aplica');
  const dropped = d.dropped_rules?.length ?? 0;
  if (dropped) parts.push(`${dropped} ${dropped === 1 ? 'regra de execução fica' : 'regras de execução ficam'} de fora`);
  return parts.join(' · ');
}

/** `12 min` / `1 h` para validades em segundos. */
export function duration(seconds: number): string {
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  if (seconds >= 60) return `${Math.round(seconds / 60)} min`;
  return `${seconds} s`;
}

export function short(hash: string | null | undefined, n = 12): string {
  return hash ? (hash.length > n ? `${hash.slice(0, n)}…` : hash) : '';
}
