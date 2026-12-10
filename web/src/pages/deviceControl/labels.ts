import type { Peripheral, PeripheralResult } from '../../api/fleetControls';
import type { Tone } from '../../components/ui';

/** Short category names for tables (the policy editor keeps the long ones, with examples). */
export const CATEGORY_SHORT: Record<string, string> = {
  removable_storage: 'Armazenamento removível',
  optical: 'Mídia óptica',
  portable_devices: 'Celular ou câmera',
  bluetooth: 'Bluetooth',
  wireless_network: 'Rede sem fio USB',
  bluetooth_file_transfer: 'Transferência Bluetooth',
  usb_other: 'Outro USB',
  printer: 'Impressora',
  imaging: 'Scanner ou webcam',
  encrypted_removable_storage: 'Armazenamento criptografado',
};

export function categoryName(category: string | null | undefined): string {
  return category ? (CATEGORY_SHORT[category] ?? category) : 'Categoria não informada';
}

export const RESULT: Record<PeripheralResult, [string, Tone]> = {
  blocked: ['Bloqueado', 'danger'],
  requested: ['Pediu liberação', 'warning'],
  read_only: ['Somente leitura', 'info'],
  audit: ['Seria bloqueado (auditoria)', 'neutral'],
  // The policy asked to block (enforce) and the agent could not: the device stayed usable.
  not_enforced: ['Não imposto', 'warning'],
  allowed: ['Liberado', 'success'],
};

/** A result for display; an arrival without a decision (Windows `connected`) reads as "Conectado". */
export function resultOf(result: PeripheralResult | '' | null | undefined): [string, Tone] | null {
  if (result === null || result === undefined) return null;
  return result ? RESULT[result] : ['Conectado', 'neutral'];
}

/** Why the agent could not enforce (Linux `reason`; Windows reports the layer that failed). */
export const NOT_ENFORCED_REASON: Record<string, string> = {
  system_disk: 'é o disco do sistema',
  enforce_failed: 'a imposição falhou',
  no_interface_authorization: 'o kernel não permite bloquear a interface',
  not_enforceable: 'categoria sem imposição neste sistema',
  already_mounted: 'já estava montado',
  failed: 'a imposição falhou',
  owned_full: 'o dispositivo está em uso',
  protected_uplink: 'é a conexão de rede do host',
  unsupported: 'sem suporte neste sistema',
};

/** "0951:1666 · série 001A", or the instance id. */
export function peripheralId(p: Pick<Peripheral, 'vid' | 'pid' | 'serial' | 'instance_id'>): string {
  if (p.vid) return [`${p.vid}:${p.pid ?? '*'}`, p.serial ? `série ${p.serial}` : ''].filter(Boolean).join(' · ');
  return p.instance_id ?? '—';
}
