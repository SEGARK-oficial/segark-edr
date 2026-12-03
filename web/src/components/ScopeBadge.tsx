import { Icon, type IconName } from './icons';

/** Where a setting takes effect: shown as "Aplica-se a: …" next to it (settings hub and settings pages). */
export type Scope = 'organization' | 'console' | 'agents' | 'linux' | 'windows' | 'platform' | 'account';

export const SCOPE_LABEL: Record<Scope, string> = {
  organization: 'toda a organização',
  console: 'console (todos os usuários)',
  agents: 'agentes Linux e Windows',
  linux: 'agentes Linux',
  windows: 'agentes Windows',
  platform: 'toda a instalação (todas as organizações)',
  account: 'somente a sua conta',
};

const SCOPE_ICON: Record<Scope, IconName> = {
  organization: 'building',
  console: 'users',
  agents: 'devices',
  linux: 'devices',
  windows: 'devices',
  platform: 'platform',
  account: 'user',
};

export function ScopeBadge({ scope }: { scope: Scope }) {
  return (
    <span className={`scope-badge scope-${scope}`}>
      <Icon name={SCOPE_ICON[scope]} size={12} />
      <span>
        Aplica-se a: <strong>{SCOPE_LABEL[scope]}</strong>
      </span>
    </span>
  );
}
