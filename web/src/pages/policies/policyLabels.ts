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
  device_control: 'Controle de dispositivos',
  firewall: 'Firewall do host',
  disk_encryption: 'Criptografia de disco',
  network_block: 'Bloqueio de rede',
};

/** Tab labels of the policy lists: short, the full name is the page and editor title. */
export const POLICY_TYPE_SHORT: Record<PolicyType, string> = {
  threat_protection: 'Proteção contra ameaças',
  data_collection: 'Coleta de dados',
  exclusions: 'Exclusões',
  isolation: 'Isolamento',
  file_integrity: 'Integridade (FIM)',
  device_control: 'USB e periféricos',
  firewall: 'Firewall',
  disk_encryption: 'Criptografia',
  network_block: 'Bloqueio de rede',
};

/** One line under the type tabs: what the policy decides. */
export const POLICY_TYPE_HINT: Record<PolicyType, string> = {
  threat_protection: 'Antimalware, ransomware, reputação na nuvem, autoproteção e atualização do agente.',
  data_collection: 'Telemetria enviada ao data lake e consultas agendadas.',
  exclusions: 'O que o agente deixa de examinar ou de coletar.',
  isolation: 'Destinos que continuam acessíveis com o host isolado.',
  file_integrity: 'Arquivos, pastas e chaves do registro monitorados no Windows Server.',
  device_control: 'Acesso a USB, mídias, celulares e Bluetooth, com exceções por dispositivo.',
  firewall: 'Regras de entrada e saída do host.',
  disk_encryption: 'BitLocker no Windows e verificação do LUKS no Linux.',
  network_block: 'IPs, redes e domínios com os quais o host não pode se comunicar.',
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

/** device_control categories (agent contract controle-dispositivos §1 and §1.1). */
export const DEVICE_CATEGORY_LABEL: Record<string, string> = {
  removable_storage: 'Armazenamento removível (pendrive, disco USB, cartão SD)',
  optical: 'Mídia óptica e disquete',
  portable_devices: 'Celulares e câmeras (MTP/PTP)',
  bluetooth: 'Rádio Bluetooth',
  wireless_network: 'Adaptadores de rede removíveis (Wi-Fi USB, modem)',
  bluetooth_file_transfer: 'Transferência de arquivos por Bluetooth',
  usb_other: 'Outros dispositivos USB',
  printer: 'Impressoras USB',
  imaging: 'Scanners e webcams',
  encrypted_removable_storage: 'Armazenamento removível criptografado',
};

/** Categories of the v1 schema; the others exist only in the v2 (agents that announce it). */
export const DEVICE_CATEGORIES_V1 = ['removable_storage', 'optical', 'portable_devices', 'bluetooth', 'wireless_network'];
export const DEVICE_CATEGORIES_V2 = ['bluetooth_file_transfer', 'usb_other', 'printer', 'imaging', 'encrypted_removable_storage'];
/** Categories that store files: the only ones with the read-only level. */
export const READ_ONLY_CATEGORIES = ['removable_storage', 'optical', 'portable_devices', 'encrypted_removable_storage'];

export const DEVICE_ACCESS_LABEL: Record<string, string> = {
  allow: 'Liberar',
  read_only: 'Somente leitura',
  block: 'Bloquear',
};

export const FIREWALL_DIRECTION_LABEL: Record<string, string> = { in: 'Entrada', out: 'Saída' };
export const FIREWALL_ACTION_LABEL: Record<string, string> = { allow: 'Permitir', block: 'Bloquear' };
export const FIREWALL_PROTOCOL_LABEL: Record<string, string> = { any: 'Qualquer', tcp: 'TCP', udp: 'UDP', icmp: 'ICMP' };

export const MESSAGE_LANGUAGE_LABEL: Record<string, string> = { 'pt-BR': 'Português (Brasil)', en: 'Inglês', es: 'Espanhol' };
