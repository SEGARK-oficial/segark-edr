import type {
  DeviceCounts,
  DeviceType,
  PolicySummary,
  PolicyTarget,
  PolicyType,
  Requirement,
  TargetType,
} from '../../api/policies';
import { POLICY_TYPES } from '../../api/policies';
import type { Tone } from '../../components/ui';
import { shortId } from '../../lib/format';

export const POLICY_TYPE_LABEL: Record<PolicyType, string> = {
  threat_protection: 'Proteção contra ameaças',
  data_collection: 'Coleta de dados e investigação',
  exclusions: 'Exclusões',
  isolation: 'Isolamento',
  file_integrity: 'Integridade de arquivos (FIM)',
};

export const POLICY_TYPE_HINT: Record<PolicyType, string> = {
  threat_protection:
    'Varredura em tempo real, proteção contra ransomware, reputação na nuvem, PUA, autoproteção e atualização do agente.',
  data_collection: 'Telemetria enviada ao Data Lake e consultas agendadas.',
  exclusions: 'Caminhos, hashes e processos que o agente não examina ou não coleta.',
  isolation: 'Redes que continuam acessíveis com o dispositivo isolado.',
  file_integrity: 'Servidores Windows: arquivos, pastas e chaves do registro monitorados.',
};

/** Policy types that exist for a device type (file integrity: servers only). */
export function typesFor(deviceType: DeviceType): PolicyType[] {
  return POLICY_TYPES.filter((t) => deviceType === 'server' || t !== 'file_integrity');
}

/** A policy's device type; answers from before the server/workstation split are the servers'. */
export function deviceTypeOf(p: Pick<PolicySummary, 'device_type'>): DeviceType {
  return p.device_type ?? 'server';
}

export function countsOf(p: PolicySummary): DeviceCounts {
  return p.devices ?? { total: p.device_count, linux: p.device_count, windows: 0 };
}

export const ALL_DEVICES_LABEL: Record<DeviceType, string> = {
  server: 'Todos os servidores',
  workstation: 'Todas as estações de trabalho',
};

export const REQUIREMENT_FALLBACK: Record<Requirement, string> = {
  sensor: 'Sensor eBPF',
  onaccess: 'Serviço on-access',
  av: 'Motor antivírus',
};

export const TARGET_TYPE_LABEL: Record<TargetType, string> = {
  all: 'Todos os dispositivos',
  device: 'Dispositivo',
  group: 'Grupo',
  tag: 'Tag',
};

export function targetText(t: PolicyTarget): string {
  switch (t.type) {
    case 'all':
      return t.label ?? 'Todos os dispositivos';
    case 'device':
      return `Dispositivo ${t.label ?? shortId(t.value)}`;
    case 'group':
      return `Grupo "${t.value}"`;
    case 'tag':
      return `Tag ${t.value}`;
    default:
      return t.value;
  }
}

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** "2 grupos, 1 dispositivo" (list column); the base policy: every device of its type. */
export function targetsSummary(p: PolicySummary): string {
  if (p.is_base) return `${ALL_DEVICES_LABEL[deviceTypeOf(p)]} (fixo)`;
  if (p.targets.length === 0) return 'Nenhum alvo';
  if (p.targets.some((t) => t.type === 'all')) return ALL_DEVICES_LABEL[deviceTypeOf(p)];
  if (p.targets.length <= 2) return p.targets.map(targetText).join('; ');
  const groups = p.targets.filter((t) => t.type === 'group').length;
  const devices = p.targets.filter((t) => t.type === 'device').length;
  const tags = p.targets.filter((t) => t.type === 'tag').length;
  return [
    groups ? plural(groups, 'grupo', 'grupos') : '',
    devices ? plural(devices, 'dispositivo', 'dispositivos') : '',
    tags ? plural(tags, 'tag', 'tags') : '',
  ]
    .filter(Boolean)
    .join(', ');
}

export function policyStatus(p: PolicySummary): { text: string; tone: Tone } {
  if (p.archived) return { text: 'Arquivada', tone: 'neutral' };
  if (!p.enabled) return { text: 'Desativada', tone: 'neutral' };
  if (p.pending_approval !== null) return { text: 'Aguardando aprovação', tone: 'pending' };
  if (p.published_version !== null && !p.is_base && p.targets.length === 0)
    return { text: 'Sem alvos', tone: 'warning' };
  if (p.published_version === null) return { text: 'Rascunho sem publicação', tone: 'warning' };
  return { text: 'Ativa', tone: 'success' };
}

export const COST_LABEL: Record<string, string> = { low: 'Custo baixo', medium: 'Custo médio', high: 'Custo alto' };
export const COST_TONE: Record<string, Tone> = { low: 'success', medium: 'warning', high: 'danger' };
export const PRIVILEGE_LABEL: Record<string, string> = {
  none: 'Sem root',
  root_optional: 'Mais dados com root',
  root_required: 'Exige root',
};
export const DIRECTION_LABEL: Record<string, string> = { inbound: 'Entrada', outbound: 'Saída', both: 'Ambas' };
