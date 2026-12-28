import type { Tone } from '../../components/ui';
import type { AppControlNative, ApprovalState, Decision, Delivery, DeliveryState, Effective, ForwardState, GovMode, LockScope, LockState, Route } from '../../api/aiGovernance';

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

/** Reações a risco: o que liga, o que cada escolha faz e as travas automáticas. */
export const RISK_TITLE = {
  injection: 'Texto com sinal de injeção',
  tool_change: 'Definição de ferramenta que mudou',
  auto_lock: 'Trava automática da sessão',
} as const;
export const RISK_ACTION_LABEL: Record<'off' | 'audit' | 'ask' | 'deny', string> = { off: 'Desligado', audit: 'Auditar', ask: 'Pedir aprovação', deny: 'Negar' };
export const AUTO_LOCK_LABEL: Record<GovMode, string> = { off: 'Desligada', audit: 'Auditar', enforce: 'Travar' };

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
  injection_risk: 'texto com sinal de injeção chegou ao agente há pouco',
  tool_changed: 'a definição da ferramenta mudou e falta aprovar a nova',
  auto_locked: 'trava automática por risco',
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
  expired: 'Acabou no prazo',
};
export const LOCK_STATE_TONE: Record<LockState, Tone> = {
  locking: 'pending',
  lock_failed: 'danger',
  active: 'critical',
  unlock_requested: 'warning',
  unlocking: 'pending',
  released: 'neutral',
  unlock_failed: 'danger',
  expired: 'neutral',
};

/** O que a chamada fez para o agente travar a sessão sozinho. */
export const AUTO_LOCK_CAUSE: Record<string, string> = {
  credential: 'tocou uma credencial depois de um sinal de injeção',
  external_send: 'mandou dado para fora depois de um sinal de injeção',
};

/** Rotas da cobertura: “sem mediação” não é bloqueio nem permissão, é ausência de mediação. */
export const ROUTE_LABEL: Record<Route, string> = {
  mediated: 'Mediado pelo gateway',
  unmediated: 'Sem mediação',
  hook_managed: 'Verificado no cliente',
  hook_absent: 'Cliente sem verificação',
  bypass_mode: 'Rodando sem pedir permissão',
  hook_removed: 'Gancho retirado',
  drift: 'Configuração alterada',
};
/** O que o sinal de contorno quer dizer para quem investiga. */
export const ROUTE_NOTE: Partial<Record<Route, string>> = {
  bypass_mode: 'O cliente foi iniciado no modo que pula as permissões.',
  hook_removed: 'O gancho saiu da configuração gerenciada: as chamadas deste cliente não passam pelas regras.',
  drift: 'Outra chave da configuração gerenciada foi mudada no host.',
};
export const ROUTE_TONE: Partial<Record<Route, Tone>> = { mediated: 'success', hook_managed: 'success', unmediated: 'warning', hook_absent: 'warning', bypass_mode: 'danger', hook_removed: 'danger', drift: 'warning' };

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

/** O controle de aplicativos do próprio Windows. Só `enforced` é bloqueio firme. */
export const NATIVE_PHASE: Record<NonNullable<AppControlNative['phase']>, string> = {
  off: 'desligado',
  audit: 'só registrando, nada é bloqueado',
  confirm: 'em teste: já nega, e volta sozinho se o host não confirmar que está bem',
  enforced: 'bloqueando',
  removing: 'sendo retirado',
};
export const NATIVE_HOLD: Record<string, string> = {
  smart_app_control: 'o Smart App Control do Windows está ligado',
  smart_app_control_evaluation: 'o Smart App Control do Windows está em avaliação',
  s_mode: 'o Windows está em modo S',
  windows_se: 'esta é a edição Windows SE',
  foreign_policy_unknown: 'há outra política de controle de aplicativos que o agente não conseguiu ler',
  foreign_audit_with_script_enforcement: 'outra política de controle de aplicativos impede o teste seguro',
  too_many_policies: 'o Windows já tem políticas demais',
  rollback_not_armed: 'a volta automática não pôde ser preparada',
  mechanism_error: 'o mecanismo do Windows falhou',
  reboot_before_confirm: 'o host reiniciou antes de confirmar que estava bem',
  unhealthy: 'o host não confirmou que estava bem',
  not_loaded: 'o Windows não carregou a política',
  enforce_rejected: 'o Windows recusou passar a bloquear',
  rolled_back: 'a política foi desfeita',
  protected_component: 'a política atingiria um componente protegido',
};
export const NATIVE_SKIP: Record<string, string> = {
  protected_component: 'componente protegido do sistema ou do agente',
  allow_exception: 'coberto por uma exceção que permite',
  observed_allowed: 'arquivo que a política também permite',
  path_not_expressible: 'caminho que o Windows não sabe expressar',
  ambiguous_name: 'nome que também é de outro programa',
  command_line_only: 'depende da linha de comando',
  signer_not_expressible: 'assinante que o Windows não sabe expressar',
  file_not_hashable: 'arquivo que não pôde ser lido',
  too_many_files: 'arquivos demais',
  monitor_not_enforceable: 'só monitora, não bloqueia',
  selector_not_expressible: 'critério que o Windows não sabe expressar',
  hash_not_seen: 'arquivo ainda não visto neste host',
  signer_not_seen: 'assinante ainda não visto neste host',
  overridden_or_combined: 'combinado com outra regra',
  no_executable_denied: 'nenhum executável a negar',
  unknown_default: 'bloqueio do que é desconhecido',
  profile_not_expressible: 'perfil que o Windows não sabe expressar',
  other: 'outros motivos',
};
export const nativePhase = (n: AppControlNative): string => (n.phase ? NATIVE_PHASE[n.phase] : 'estado não informado');
const skippedItems = (n: AppControlNative) => (n.skipped ?? []).reduce((sum, s) => sum + s.items, 0);
export function nativeText(n: AppControlNative): string {
  const left = skippedItems(n);
  return [
    `regras de aplicativos pelo Windows: ${nativePhase(n)}`,
    left ? `${left} ${left === 1 ? 'item não aplicado' : 'itens não aplicados'} pelo Windows` : null,
    n.hold ? `parado porque ${NATIVE_HOLD[n.hold] ?? n.hold}` : null,
  ]
    .filter(Boolean)
    .join(' · ');
}

/** O que o host recebe da política: as regras de ferramenta, o perfil de execução e o que ficou de fora. */
export function deliveryText(d: Pick<Delivery, 'delivers' | 'governance' | 'exec_trust' | 'dropped_rules' | 'conversation_only' | 'risk' | 'app_control_native'>): string {
  if (d.conversation_only) return 'Recebe só a política de captura: nenhuma regra é aplicada neste host';
  const parts = [d.governance ? DELIVERY_TEXT[d.governance] : 'Recebe só as regras de execução'];
  if (d.risk === 'not_applicable' && d.governance === 'applies') parts.push('sem as reações a risco: atualize o agente deste host');
  if (d.app_control_native) parts.push(nativeText(d.app_control_native));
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
