import type { Applicability, ExceptionState, ExecMatch, Profile, ProposalStatus, Proposed, SubjectKind } from '../../api/execTrust';
import type { Tone } from '../../components/ui';

/** Rótulos do perfil de execução (fase 4B; contrato do agente `confianca-exec.md`). */

export const PROFILE_LABEL: Record<Profile, string> = {
  standard: 'Padrão',
  learning: 'Aprendizado',
  strict: 'Estrito',
};

export const PROFILE_NOTE: Record<Profile, string> = {
  standard: 'Decide pelas regras e pelos padrões por categoria.',
  learning: 'Avalia como o estrito, mas só registra o que bloquearia e aprende o que roda.',
  strict: 'Bloqueia o que não veio de regra, exceção, base confiável ou instalador confiável.',
};

export const KIND_LABEL: Record<SubjectKind, string> = {
  exec: 'Executável',
  script: 'Script',
  inline: 'Código em linha',
};

export const PROPOSED_LABEL: Record<Proposed, string> = {
  none: 'Nenhuma: já confiável',
  sha256: 'Permitir pelo SHA-256',
  script_sha256: 'Permitir pelo SHA-256 do script',
  path: 'Permitir pelo caminho (fraca)',
  inline: 'Sem regra possível',
};

export const PROPOSAL_STATUS_LABEL: Record<ProposalStatus, string> = {
  pending: 'Aguardando aprovação',
  published: 'Publicada',
  rejected: 'Recusada',
  superseded: 'Superada',
};

export const PROPOSAL_STATUS_TONE: Record<ProposalStatus, Tone> = {
  pending: 'pending',
  published: 'success',
  rejected: 'neutral',
  superseded: 'neutral',
};

export const EXCEPTION_STATE_LABEL: Record<ExceptionState, string> = {
  pending: 'Aguardando aprovação',
  active: 'Vigente',
  expired: 'Vencida',
  rejected: 'Recusada',
  cancelled: 'Cancelada',
  revoked: 'Revogada',
};

export const EXCEPTION_STATE_TONE: Record<ExceptionState, Tone> = {
  pending: 'pending',
  active: 'success',
  expired: 'neutral',
  rejected: 'neutral',
  cancelled: 'neutral',
  revoked: 'warning',
};

export const APPLICABILITY_LABEL: Record<Applicability, string> = {
  applies: 'Recebe',
  not_applicable: 'O agente não aplica',
  absent: 'A política não tem',
};

export const MATCH_LABEL: Record<keyof ExecMatch, string> = {
  sha256: 'SHA-256',
  script_sha256: 'SHA-256 do script',
  path: 'Caminho',
  path_prefix: 'Diretório',
  app_id: 'Aplicativo',
  package: 'Pacote',
  category: 'Categoria',
  provenance: 'Procedência',
};

export function provenanceLabel(value: string): string {
  if (value === 'trusted_base') return 'Base confiável';
  if (value.startsWith('installer:')) return `Instalador ${value.slice('installer:'.length)}`;
  if (value === 'installer') return 'Instalador';
  return 'Sem procedência';
}

/** `sha256 a1b2c3…` / `caminho /opt/x`: o seletor mais forte primeiro, valores longos encurtados. */
export function matchText(m: ExecMatch): string {
  return (Object.keys(MATCH_LABEL) as (keyof ExecMatch)[])
    .filter((k) => m[k])
    .map((k) => {
      const v = m[k] as string;
      const shown = k === 'sha256' || k === 'script_sha256' ? `${v.slice(0, 12)}…` : k === 'provenance' ? provenanceLabel(v) : v;
      return `${MATCH_LABEL[k]} ${shown}`;
    })
    .join(' · ');
}
