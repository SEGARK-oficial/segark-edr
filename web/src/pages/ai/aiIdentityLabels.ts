import type {
  ApprovalStatus,
  ConditionStatus,
  ConnectorKind,
  EvidenceConfidence,
  HealthStatus,
  OwnerKind,
  PathStatus,
  ResourceStatus,
  StateCode,
  SubjectKind,
} from '../../api/aiIdentity';
import type { IconName } from '../../components/icons';
import type { Tone } from '../../components/ui';

/** Vocabulário da identidade e SaaS dos agentes de IA (fase 3B) na console, num lugar só: abas, detalhe e testes. */

export const KIND_LABEL: Record<SubjectKind, string> = { agent: 'Agente', principal: 'Identidade' };
export const KIND_PLURAL: Record<SubjectKind, string> = { agent: 'Agentes', principal: 'Identidades' };

export const CONNECTOR_KIND_LABEL: Record<ConnectorKind, string> = { entra_id: 'Entra ID', copilot_studio: 'Copilot Studio' };
export const connectorKindLabel = (kind: string) => CONNECTOR_KIND_LABEL[kind as ConnectorKind] ?? kind;

/** O filtro `state` da lista e o tile que o abre (mesmo predicado). */
export const STATE_CODES: StateCode[] = ['unapproved', 'orphan', 'excessive', 'dormant', 'coverage_insufficient', 'removed'];

export const STATE_TILE: Record<StateCode, string> = {
  unapproved: 'Não aprovados ou em análise',
  orphan: 'Órfãos',
  excessive: 'Com permissão excessiva',
  dormant: 'Dormentes',
  coverage_insufficient: 'Com cobertura insuficiente',
  removed: 'Removidos no provedor',
};

/** Só o que pede atenção ganha cor no tile (o rótulo diz o mesmo sem a cor). */
export const STATE_TILE_TONE: Partial<Record<StateCode, Tone>> = { excessive: 'danger', orphan: 'warning', unapproved: 'warning' };

const DETAIL_LABEL: Record<string, string> = {
  // unapproved
  unknown: 'Não aprovada',
  in_review: 'Em análise',
  prohibited: 'Proibida',
  // orphan
  no_owner: 'sem responsável cadastrado',
  owners_inactive: 'responsáveis inativos',
  // dormant
  never_used: 'nunca usado',
  previously_active: 'parado depois de uso',
  no_use_in_window: 'sem uso na janela',
};

/**
 * How one state shows in a row or in the detail: a badge only for what calls for action (orphan, excessive permission,
 * not approved or prohibited); dormant and insufficient coverage as icon and text; the rest as plain text.
 */
export function statePresentation(code: StateCode, detail: string | null): { text: string; sub?: string; tone?: Tone; icon?: IconName } {
  switch (code) {
    case 'unapproved':
      if (detail === 'in_review') return { text: 'Em análise' };
      if (detail === 'prohibited') return { text: 'Proibida', tone: 'danger' };
      return { text: 'Não aprovada', tone: 'warning' };
    case 'orphan':
      return { text: 'Órfão', sub: detail ? DETAIL_LABEL[detail] : undefined, tone: 'danger' };
    case 'excessive':
      return { text: 'Permissão excessiva', tone: 'danger' };
    case 'dormant':
      return { text: 'Dormente', sub: detail ? DETAIL_LABEL[detail] : undefined, icon: 'clock' };
    case 'coverage_insufficient':
      return { text: 'Cobertura insuficiente', icon: 'warning' };
    case 'removed':
      return { text: 'Removido no provedor', icon: 'minus' };
  }
}

export const HEALTH_LABEL: Record<HealthStatus, string> = {
  ok: 'Em dia',
  degraded: 'Degradado',
  no_permission: 'Sem permissão',
  delayed: 'Atrasado',
  never: 'Aguardando a primeira sincronização',
};

export const HEALTH_ICON: Record<HealthStatus, IconName> = {
  ok: 'success',
  degraded: 'warning',
  no_permission: 'lock',
  delayed: 'clock',
  never: 'info',
};

/** The colour class of the health text (the icon and the words carry the meaning too). */
export const HEALTH_CLASS: Record<HealthStatus, string> = {
  ok: 'aiid-ok',
  degraded: 'aiid-warn',
  no_permission: 'aiid-bad',
  delayed: 'aiid-warn',
  never: 'aiid-neutral',
};

export const RESOURCE_STATUS_LABEL: Record<ResourceStatus, string> = {
  complete: 'Completa',
  partial: 'Parcial',
  forbidden: 'Sem permissão',
  throttled: 'Limitada pelo provedor',
  error: 'Falhou',
  skipped: 'Desligada na configuração',
  never: 'Nunca lida',
};

/** The status of a source (usage, owners, evidence), in words. */
export const SOURCE_STATUS_LABEL: Record<string, string> = {
  complete: 'lida por inteiro',
  partial: 'leitura parcial',
  forbidden: 'sem permissão',
  throttled: 'limitada pelo provedor',
  error: 'falhou',
  missing: 'não configurada',
  never: 'nunca lida',
  skipped: 'desligada na configuração',
};
export const sourceStatusLabel = (status: string | undefined | null) => (status ? SOURCE_STATUS_LABEL[status] ?? status : 'não informada');

export const CONFIDENCE_LABEL: Record<EvidenceConfidence, string> = {
  confirmed: 'confirmada (leitura completa)',
  reported: 'declarada pela configuração',
  unknown: 'desconhecida (fonte incompleta)',
};

export const PATH_STATUS_LABEL: Record<PathStatus, string> = {
  reachable: 'Alcançável',
  conditional: 'Em nome de usuário',
  unknown: 'Desconhecida',
  not_reachable: 'Não alcançável',
};

export const PATH_STATUS_ICON: Record<PathStatus, IconName> = {
  reachable: 'target',
  conditional: 'user',
  unknown: 'help',
  not_reachable: 'minus',
};

export const CONDITION_LABEL: Record<ConditionStatus, string> = {
  satisfied: 'Satisfeita',
  unsatisfied: 'Não satisfeita',
  unknown: 'Desconhecida',
};

export const CONDITION_ICON: Record<ConditionStatus, IconName> = { satisfied: 'success', unsatisfied: 'error', unknown: 'help' };

export const APPROVAL_LABEL: Record<ApprovalStatus, string> = {
  in_review: 'Em análise',
  approved: 'Aprovada',
  prohibited: 'Proibida',
};

export const OWNER_KIND_LABEL: Record<OwnerKind, string> = {
  user: 'pessoa',
  group: 'equipe',
  sponsor: 'patrocinador',
  service_principal: 'identidade de serviço',
  application: 'aplicativo',
  unknown: 'tipo não informado',
};

export function ownerState(active: boolean | null): string {
  return active === true ? 'ativo' : active === false ? 'inativo' : 'estado desconhecido';
}

export const INHERITED_AUTH_LABEL: Record<'maker' | 'user' | 'unknown', string> = {
  maker: 'Credencial do autor',
  user: 'Credencial do usuário',
  unknown: 'Credencial não informada',
};

export const GRANT_LABEL: Record<'app_role' | 'delegated', string> = {
  app_role: 'Permissão de aplicativo',
  delegated: 'Permissão delegada',
};

export const CONSENT_LABEL: Record<string, string> = {
  AllPrincipals: 'consentida para todos os usuários',
  Principal: 'consentida por um usuário',
};

export const BASIS_LABEL: Record<string, string> = {
  analyst_confirmed: 'Confirmado por analista',
  exact_identifier: 'Identificador exato nas duas fontes',
  run_as_confirmed: 'Confirmado por analista',
  app_id: 'App ID informado pela fonte',
};

/** The facts of the detail, in this order; the others go after, by their key. */
export const FACT_LABEL: Record<string, string> = {
  principal_type: 'Tipo no provedor',
  app_id: 'App ID',
  enabled: 'Conta habilitada',
  environment: 'Ambiente',
  schema_name: 'Nome de esquema',
  state: 'Estado no provedor',
  auth_mode: 'Autenticação',
  created_at: 'Criado no provedor',
  published_at: 'Publicado em',
  modified_at: 'Alterado no provedor',
  first_seen_at: 'Visto pela primeira vez',
  last_seen_at: 'Visto pela última vez',
  removed_at: 'Removido em',
};

export const DATE_FACTS = new Set(['created_at', 'published_at', 'modified_at', 'first_seen_at', 'last_seen_at', 'removed_at']);
export const MONO_FACTS = new Set(['app_id', 'schema_name']);

export const ABSENCE_OF_USE = 'A ausência de uso não prova ausência de permissão.';
export const LINK_RULE = 'Vínculo confirmado por analista; nunca por nome parecido.';
