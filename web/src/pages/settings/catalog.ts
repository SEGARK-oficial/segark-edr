import type { SettingValue, TenantSetting, TenantSettingKey } from '../../api/settings';
import type { Scope } from '../../components/ScopeBadge';

export interface TenantSettingMeta {
  key: TenantSettingKey;
  title: string;
  /** Plain language: what it does and what happens when it is weaker. */
  description: string;
  /** Why the recommended value. */
  why: string;
  scope: Scope;
  format: (value: SettingValue) => string;
  /** What weakening it exposes (the confirmation dialog). */
  risk: string;
}

const MFA_LABEL: Record<string, string> = {
  viewer: 'Todos os usuários',
  analyst: 'Analistas, respondedores e administradores',
  responder: 'Respondedores e administradores',
  admin: 'Somente administradores',
};

function minutes(v: SettingValue): string {
  const n = Number(v);
  if (!n) return 'Sem limite';
  return n % 60 === 0 ? `${n / 60} h` : `${n} min`;
}

export const TENANT_SETTINGS: TenantSettingMeta[] = [
  {
    key: 'mfa_min_role',
    title: 'Segundo fator (MFA) obrigatório',
    description:
      'Quem precisa de um aplicativo autenticador além da senha para entrar no console. Quem ainda não cadastrou é ' +
      'guiado no próximo login; o acesso só é liberado depois do cadastro.',
    why: 'Uma senha vazada não basta para entrar: o console dá acesso a dados de todos os hosts e a ações de resposta.',
    scope: 'console',
    format: (v) => (v === null ? 'Opcional para todos' : (MFA_LABEL[String(v)] ?? String(v))),
    risk: 'Contas sem MFA podem ser tomadas só com a senha (phishing, vazamento, senha reutilizada).',
  },
  {
    key: 'session_idle_minutes',
    title: 'Encerrar a sessão sem uso',
    description:
      'Depois deste tempo sem usar o console, a sessão termina e é preciso entrar de novo. O console renova o acesso ' +
      'a cada 15 minutos de uso, então a sessão termina entre 15 minutos e o limite após o último uso.',
    why: 'Um navegador esquecido aberto não fica com acesso ao console.',
    scope: 'console',
    format: minutes,
    risk: 'Um computador esquecido aberto continua com acesso ao console até a duração máxima da sessão.',
  },
  {
    key: 'session_max_hours',
    title: 'Duração máxima da sessão',
    description:
      'Mesmo em uso, a sessão termina este tempo depois do login. O servidor nunca passa do teto da instalação.',
    why: 'Limita por quanto tempo um token roubado do navegador continua valendo.',
    scope: 'console',
    format: (v) => `${Number(v)} h`,
    risk: 'Um token de sessão roubado continua válido por mais tempo.',
  },
  {
    key: 'enrollment_token_max_days',
    title: 'Validade máxima dos tokens de instalação',
    description:
      'Nenhum token de registro de agentes novo vale mais do que isto (inclui o token do “Instalar com um clique”, ' +
      'que é renovado sozinho). Tokens já criados mantêm a validade que têm.',
    why: 'Um token vazado num script ou repositório deixa de registrar hosts falsos na sua organização.',
    scope: 'agents',
    format: (v) => `${Number(v)} dias`,
    risk: 'Um token vazado continua registrando hosts na sua organização por mais tempo.',
  },
];

export const SETTING_META: Record<TenantSettingKey, TenantSettingMeta> = Object.fromEntries(
  TENANT_SETTINGS.map((m) => [m.key, m]),
) as Record<TenantSettingKey, TenantSettingMeta>;

/** `value` protects less than the recommended value (choices are ordered from the most protective). */
export function isWeaker(setting: Pick<TenantSetting, 'choices' | 'recommended'>, value: SettingValue): boolean {
  const at = setting.choices.indexOf(value);
  return at < 0 || at > setting.choices.indexOf(setting.recommended);
}
