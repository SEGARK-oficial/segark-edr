import { api, seg } from './client';
import type { ItemsList } from './types';

/**
 * Automatic updates with Ed25519 in two layers (docs/features/updates.md): the per-architecture catalogs the
 * platform signs, the AV content packs imported from the agent's releases, each device's `<update>` report and
 * the platform's signing keys (public data only).
 */

export type UpdateState = 'outdated' | 'current' | 'ahead' | 'unknown';

/** A device's update status (`<update>` of its computerStatus, agent contract §8.6). */
export interface DeviceUpdate {
  state: UpdateState;
  /** agentVersion: the signed manifest version of the installed payload. */
  installed_version: string | null;
  /** The version the release selection resolves to for the device's architecture. */
  target_version: string | null;
  pending_version: string | null;
  /** ok | no_change | failed:<code> */
  last_result: string | null;
  /** Detail only. */
  content_sequence?: number | null;
  content?: Record<string, number>;
  last_check_at?: string | null;
  last_error?: string | null;
  last_error_at?: string | null;
  reported_at?: string | null;
  /**
   * Onda 4: the device's `update` health check (codes such as `update_never_checked`, `update_failing`). A bad
   * check makes `state` "outdated" whatever the version says: the host is not getting updates.
   */
  health?: { state: 'ok' | 'warning' | 'bad' | 'unknown' | 'off'; codes: string[] };
  /** Detail only, from agents with the Onda 4 attributes (null otherwise). */
  last_success_at?: string | null;
  fail_streak?: number | null;
  install_fail_streak?: number | null;
  product_mode?: 'auto' | 'scheduled' | 'paused' | null;
  /** Detail only (contract §8.6, Onda 4): why the last run deferred the product; null = it did not. */
  product_deferred?: 'window' | 'paused' | 'scheduled' | null;
  /** Detail only: the last "Atualizar agora" as the agent saw it; null = none (or an older agent). */
  update_now?: 'pending' | 'done' | 'coalesced' | 'paused' | 'expired' | null;
  /** Detail only (contract §16): the device's release ring and where it comes from. */
  ring?: string | null;
  ring_source?: 'device' | 'group' | 'default' | null;
  /** Detail only: the ring whose catalog the agent last read (null: the ring-less URL, or an older agent). */
  reported_ring?: string | null;
  /** Audit M3: the ring whose catalog the agent really reads (an agent before §16 reads the default ring's). */
  effective_ring?: string | null;
  /** Detail only, Linux with a `behavior-rules` pack stored: what the ring offers against the agent's scale. */
  behavior_rules?: BehaviorRulesDelivery;
}

/**
 * The `behavior-rules` content channel for one host: the scale its agent announces (`<policy behaviorRulesAbi>`,
 * absent = 1), the pack its ring's catalog offers and, when a newer pack is held back by the scale, that pack and
 * whose scale holds it (`agent`: this host's; `ring`: another host of the ring).
 */
export interface BehaviorRulesDelivery {
  ring: string;
  abi: number;
  offered: { sequence: number; min_engine: number } | null;
  held: { sequence: number; min_engine: number; reason: 'agent' | 'ring' } | null;
}

/** The health gate that holds a release back from the next ring (contract §16). */
export interface RingGate {
  source: string;
  candidate: { id: string; version: string };
  soak_hours: number;
  elapsed_hours: number;
  /** Platform-wide counts: null for a tenant administrator (audit M2). */
  hosts: number | null;
  healthy: number | null;
  healthy_pct: number | null;
  required_pct: number;
  /** Fewer hosts than this holds the release (audit M2; 0 = an empty ring passes on time alone). */
  min_hosts?: number;
  rolled_back: number | null;
  auto: boolean;
  passed: boolean;
  blockers: string[];
}

export interface RingDowngradeRequest {
  hours: number | null;
  reason: string | null;
  requested_by: string | null;
  requested_at: string | null;
  /** While pending: when the request lapses. */
  expires_at: string | null;
  approved_by: string | null;
}

/** Reason and fresh TOTP code of a downgrade or a forced promotion (audit M1). */
export interface StepUp {
  reason: string;
  mfa_code: string;
}

export interface RingArch {
  arch: string;
  release: { id: string; version: string; channel: string } | null;
  since: string | null;
  pinned: boolean;
  /** Contract §8.8: until then the ring's agents may install the pinned release below their version. */
  downgrade_until: string | null;
  /** Audit M1: the downgrade asked with the pin; it waits for another platform administrator (four eyes). */
  downgrade_request?: RingDowngradeRequest | null;
  gate: RingGate | null;
  notes: string[];
}

export interface ReleaseRing {
  name: string;
  position: number;
  is_default: boolean;
  soak_hours: number;
  min_healthy_pct: number;
  min_hosts?: number;
  auto_progress: boolean;
  description: string | null;
  /** Active devices of the caller's tenant in this ring. */
  devices: number;
  /** Of those, the ones whose agent really reads this ring's catalog (audit M3). */
  devices_following?: number;
  arches: RingArch[];
}

export interface ReleaseRings {
  default: string;
  max_downgrade_hours: number;
  items: ReleaseRing[];
  /** The caller's tenant's group assignments. */
  groups: { group: string; ring: string }[];
}

export interface RingInput {
  name?: string;
  position?: number | null;
  is_default?: boolean;
  soak_hours?: number;
  min_healthy_pct?: number;
  min_hosts?: number;
  auto_progress?: boolean;
  description?: string | null;
}

export const ringsApi = {
  list: (signal?: AbortSignal) => api.get<ReleaseRings>('/api/updates/rings', undefined, signal),
  create: (body: RingInput) => api.post<ReleaseRings>('/api/updates/rings', body),
  update: (name: string, body: RingInput) => api.request<ReleaseRings>('PATCH', `/api/updates/rings/${seg(name)}`, { body }),
  remove: (name: string) => api.request<ReleaseRings>('DELETE', `/api/updates/rings/${seg(name)}`),
  promote: (name: string, arch: string, force?: StepUp) =>
    api.post<ReleaseRings>(
      `/api/updates/rings/${seg(name)}/${seg(arch)}/promote`,
      force ? { force: true, ...force } : { force: false },
    ),
  /** With `downgrade`, the pin also asks for the downgrade authorisation (another administrator approves it). */
  pin: (name: string, arch: string, releaseId: string, downgrade: ({ hours: number } & StepUp) | null) =>
    api.request<ReleaseRings>('PUT', `/api/updates/rings/${seg(name)}/${seg(arch)}/pin`, {
      body: downgrade
        ? { release_id: releaseId, downgrade_hours: downgrade.hours, reason: downgrade.reason, mfa_code: downgrade.mfa_code }
        : { release_id: releaseId, downgrade_hours: null },
    }),
  approveDowngrade: (name: string, arch: string, mfaCode: string) =>
    api.post<ReleaseRings>(`/api/updates/rings/${seg(name)}/${seg(arch)}/downgrade/approve`, { mfa_code: mfaCode }),
  cancelDowngrade: (name: string, arch: string) =>
    api.request<ReleaseRings>('DELETE', `/api/updates/rings/${seg(name)}/${seg(arch)}/downgrade`),
  unpin: (name: string, arch: string) =>
    api.request<ReleaseRings>('DELETE', `/api/updates/rings/${seg(name)}/${seg(arch)}/pin`),
  setGroup: (group: string, ring: string | null) =>
    api.request<ReleaseRings>('PUT', '/api/updates/rings/groups', { body: { group, ring } }),
  setDevices: (deviceIds: string[], ring: string | null) =>
    api.request<{ ring: string | null; updated: number }>('PUT', '/api/updates/rings/devices', {
      body: { device_ids: deviceIds, ring },
    }),
};

export const RING_BLOCKER_LABEL: Record<string, string> = {
  soaking: 'em observação',
  too_few_hosts: 'hosts de menos no anel anterior',
  unhealthy: 'saúde abaixo do mínimo',
  rolled_back: 'instalação revertida no anel anterior',
};

export const RING_NOTE_LABEL: Record<string, string> = {
  awaiting_promotion: 'pronto para promover (progressão manual)',
  gate_blocked: 'progressão bloqueada',
  empty_ring: 'anel anterior sem hosts (só o tempo conta)',
  pinned_missing: 'versão fixada não existe mais',
  awaiting_base: 'anel novo, sem versão: recebe a do anel anterior quando ele passar no portão',
};

export const RING_SOURCE_LABEL: Record<string, string> = {
  device: 'do dispositivo',
  group: 'do grupo',
  default: 'padrão',
};

/** "≥ 95 % saudáveis por 24 h, automática" */
export function ringGateText(ring: ReleaseRing): string {
  const hosts = ring.min_hosts ? `, mín. ${ring.min_hosts} host(s)` : ', sem mínimo de hosts';
  return `≥ ${ring.min_healthy_pct} % saudáveis por ${ring.soak_hours} h${hosts}, ${ring.auto_progress ? 'automática' : 'manual'}`;
}

/** Why a release has not moved into this ring yet. */
export function gateText(gate: RingGate): string {
  const parts = [
    `${gate.candidate.version} no anel ${gate.source} há ${gate.elapsed_hours} h de ${gate.soak_hours} h`,
    gate.hosts === null
      ? `exige ${gate.required_pct} % dos hosts saudáveis` // tenant view: counts span every tenant (audit M2)
      : gate.hosts
        ? `${gate.healthy}/${gate.hosts} hosts saudáveis (${gate.healthy_pct ?? 0} %, exige ${gate.required_pct} %)`
        : 'anel anterior sem hosts',
  ];
  if (gate.rolled_back) parts.push(`${gate.rolled_back} com instalação revertida`);
  const blockers = gate.blockers.map((b) => RING_BLOCKER_LABEL[b] ?? b);
  return `${parts.join('; ')}${blockers.length ? ` — ${blockers.join(', ')}` : ' — portão aprovado'}`;
}

/** `productDeferred` of the `<update>` element: why the last run left the product (agent version) alone. */
export const PRODUCT_DEFERRED_LABEL: Record<string, string> = {
  window: 'janela local do host (updater.json)',
  paused: 'pausado pela política',
  scheduled: 'fora da agenda da política',
};

/** `updateNow` of the `<update>` element: the last "Atualizar agora" (UpdateNow), as the agent reports it. */
export const UPDATE_NOW_STATE_LABEL: Record<string, string> = {
  pending: 'pendente',
  done: 'concluído',
  coalesced: 'concluído (junto com a verificação recente)',
  paused: 'pausado pela política',
  expired: 'expirado',
};

/** The "Atualizar agora" line: a pending request held by the host's local window reads "adiado (janela)". */
export function updateNowText(update: DeviceUpdate): string | null {
  if (!update.update_now) return null;
  if (update.update_now === 'pending' && update.product_deferred === 'window') return 'adiado (janela)';
  return UPDATE_NOW_STATE_LABEL[update.update_now] ?? update.update_now;
}

/** The policy's product schedule (chunk `updating`, agent contract §11) as the agent applied it. */
export const PRODUCT_MODE_LABEL: Record<string, string> = {
  auto: 'Automática (toda verificação)',
  scheduled: 'Agendada pela política',
  paused: 'Pausada pela política',
};

/** The update check reads "never checked" (the F12 field defect), shown in red. */
export function neverChecked(update: DeviceUpdate | null | undefined): boolean {
  return Boolean(update?.health?.codes.includes('update_never_checked'));
}

export interface CatalogPackage {
  name: string;
  kind: 'agent_payload' | 'av_content' | string;
  version: string;
  sequence?: number;
  arch?: string;
  channel?: string;
  min_version?: string;
  path: string;
  sha256: string;
  size: number;
}

export interface AgentCatalog {
  id: string;
  status: 'pending' | 'signed' | 'failed' | string;
  sha256: string;
  iat: number | null;
  exp: number | null;
  kid: string | null;
  error: string | null;
  created_at: string | null;
  signed_at: string | null;
  packages: CatalogPackage[];
}

export interface ContentPack {
  id: string;
  channel: string;
  sequence: number;
  version: string;
  min_engine: number;
  sha256: string;
  size: number;
  release_version: string;
  source: string;
  source_ref: string | null;
  imported_at: string | null;
  withdrawn_at: string | null;
  /** Listed by some architecture's catalog for its channel. */
  offered: boolean;
}

export interface PlatformKey {
  /** install_provision (optional): signs the Windows provision documents (contract C2). */
  purpose: 'action' | 'policy' | 'update' | 'install_provision';
  purpose_text: string;
  role: 'current' | 'reserve' | 'unknown';
  key_id: string;
  public_key_hex: string;
  /** SHA-256 of the 32-byte public key. */
  fingerprint: string;
  /** From the key id written by gen-keys (a date), or null. */
  created_at: string | null;
  location: string;
}

export interface KeyAcknowledgement {
  acknowledged_at: string | null;
  acknowledged_by: string | null;
  key_set: string;
}

export interface PlatformKeys {
  source: 'signer-keys.json' | 'keyrings' | null;
  exported_at: string | null;
  keys: PlatformKey[];
  problems: string[];
  key_set: string | null;
  /** An administrator confirmed the offline backup for THIS set of keys. */
  backup_confirmed: boolean;
  acknowledgement: KeyAcknowledgement | null;
  last_acknowledgement: KeyAcknowledgement | null;
}

export const agentUpdatesApi = {
  catalogs: (signal?: AbortSignal) =>
    api.get<ItemsList<{ arch: string; ring?: string; default?: boolean; catalog: AgentCatalog | null }>>(
      '/api/updates/agent-catalogs',
      undefined,
      signal,
    ),
  contentPacks: (signal?: AbortSignal) => api.get<ItemsList<ContentPack>>('/api/updates/content-packs', undefined, signal),
  /** The catalogs stop listing it (the next-highest pack of its channel takes its place) and its file is deleted. */
  withdrawContentPack: (id: string) => api.post<ContentPack>(`/api/updates/content-packs/${seg(id)}/withdraw`),
  keys: (signal?: AbortSignal) => api.get<PlatformKeys>('/api/platform/keys', undefined, signal),
  acknowledgeBackup: () =>
    api.post<PlatformKeys>('/api/platform/keys/backup-ack', { env_offline: true, dr_backup: true }),
};

/** "Atualizar agora" (agent contract §11): shared by the bulk bar and the device's update card. */
export const UPDATE_NOW_HELP =
  'O agente confere agora o conteúdo antimalware e, nos modos automático e agendado, a versão do agente, em vez de ' +
  'esperar a verificação da hora. Pedidos repetidos em menos de 5 minutos são agrupados. O resultado aparece em ' +
  '“Última verificação”; agentes anteriores à Onda 4 recusam a ação.';

export const UPDATE_STATE_LABEL: Record<UpdateState, string> = {
  outdated: 'Desatualizado',
  current: 'Na versão selecionada',
  ahead: 'À frente da selecionada',
  unknown: 'Desconhecido',
};

export const PURPOSE_LABEL: Record<string, string> = {
  action: 'Ações remotas',
  policy: 'Políticas',
  update: 'Catálogo de atualização',
  install_provision: 'Provisionamento Windows',
};

export const ROLE_LABEL: Record<string, string> = { current: 'Em uso', reserve: 'Reserva', unknown: 'Desconhecida' };

/** `ok`, `no_change` or `failed:<code>` (contract §8.7) in words; unknown codes are shown as they came. */
export const UPDATE_ERROR_LABEL: Record<string, string> = {
  catalog_signature: 'assinatura do catálogo inválida',
  catalog_replay: 'catálogo reapresentado (Date antigo)',
  catalog_expired: 'catálogo expirado (o assinador parou de reassinar)',
  catalog_not_yet_valid: 'catálogo ainda não válido (relógio do host)',
  catalog_invalid: 'catálogo fora do contrato',
  catalog_unavailable: 'catálogo indisponível para a arquitetura',
  tls: 'TLS: pin ou cadeia não confiável',
  network: 'rede: nenhum caminho até a plataforma',
  no_anchors: 'pacote SDD3 sem âncoras configuradas',
  sha256_mismatch: 'bytes baixados diferentes do catálogo',
  sdd3_verify: 'assinatura SDD3 inválida',
  rollback_blocked: 'sequência SDD3 abaixo do piso',
  promote_signature: 'pacote do agente não confere com a chave de release fixada',
  promote_downgrade: 'versão menor que a instalada (recusada sem autorização de downgrade)',
  promote_known_bad: 'pacote já marcado como ruim',
  promote_rolled_back: 'instalado, mas revertido (migração ou health-check)',
  promote_failed: 'falha do promote',
  content_rejected: 'conteúdo AV recusado pelo host',
  post_install_restore: 'gancho pós-instalação falhou (restauração também)',
  post_install_check: 'gancho pós-instalação falhou (versão anterior restaurada)',
  size_limit: 'pacote acima dos limites do host',
  download: 'download falhou',
  io: 'falha de E/S no host',
};

export function updateResultText(result: string | null | undefined): string {
  if (!result) return 'nunca verificou';
  if (result === 'ok') return 'ok (algo foi instalado)';
  if (result === 'no_change') return 'nada a mudar';
  const code = result.startsWith('failed:') ? result.slice('failed:'.length) : result;
  return `falhou: ${UPDATE_ERROR_LABEL[code] ?? code}`;
}


export interface VendorRevocation {
  id: string;
  fingerprint: string;
  reason: string;
  created_at: string;
  created_by: string;
  /** False only for a revocation from before the signed authorization, not yet authorized by an operator: not delivered. */
  authorized: boolean;
}
/** Operator consent the API asks for (409): a key the platform does not know, or the last known root. */
export type RevocationAcknowledge = 'unknown_key' | 'last_known_root';
export const vendorRevocationsApi = {
  list: (signal?: AbortSignal) => api.get<{ items: VendorRevocation[]; limit: number }>('/api/updates/vendor-revocations', undefined, signal),
  revoke: (fingerprint: string, reason: string, mfaCode: string, acknowledge: RevocationAcknowledge[] = []) =>
    api.post<VendorRevocation & { created: boolean; policies_queued: number }>('/api/updates/vendor-revocations', {
      fingerprint,
      reason,
      mfa_code: mfaCode,
      ...(acknowledge.length ? { acknowledge } : {}),
    }),
};
