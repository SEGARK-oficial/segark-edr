import { api, saveBlob, seg } from './client';

/** Maintenance authorization tokens (agent contract §15): `sensor-installer uninstall --token <file>`. */

export type MaintenancePurpose = 'uninstall' | 'maintenance';
/** `downloaded`: handed out once and erased from the platform (audit B2). */
export type MaintenanceTokenState = 'queued' | 'signed' | 'downloaded' | 'failed' | 'expired';

export interface MaintenanceToken {
  id: string;
  device_id: string;
  device_hostname: string | null;
  purpose: MaintenancePurpose;
  reason: string;
  state: MaintenanceTokenState;
  error: string | null;
  not_before: string;
  not_after: string;
  requested_by: string | null;
  created_at: string;
  signed_at: string | null;
  downloaded_at?: string | null;
  key_id: string | null;
}

export interface MaintenanceTokenCreate {
  purpose: MaintenancePurpose;
  reason: string;
  validity_hours: number;
  /** A fresh TOTP code: the login's second factor is not enough to mint an uninstall authorization. */
  mfa_code: string;
}

export const MAINTENANCE_STATE_LABEL: Record<MaintenanceTokenState, string> = {
  queued: 'Aguardando assinatura',
  signed: 'Pronto para baixar',
  downloaded: 'Baixado (não fica guardado)',
  failed: 'Recusado pelo assinador',
  expired: 'Vencido',
};

export const maintenanceApi = {
  list: (deviceId: string, signal?: AbortSignal) =>
    api.get<{ items: MaintenanceToken[] }>(`/api/devices/${seg(deviceId)}/maintenance-tokens`, undefined, signal),
  issue: (deviceId: string, body: MaintenanceTokenCreate) =>
    api.post<MaintenanceToken>(`/api/devices/${seg(deviceId)}/maintenance-tokens`, body),
  async download(token: MaintenanceToken): Promise<void> {
    const { blob, filename } = await api.download(`/api/maintenance-tokens/${seg(token.id)}/download`);
    saveBlob(blob, filename ?? `maintenance-${token.id}.json`);
  },
};
