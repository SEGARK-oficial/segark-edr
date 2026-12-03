import { api, seg } from './client';
import type { ItemsList } from './types';

/** Thin installer: agent releases, readiness, install links (docs/features/installer.md). */

/** The Linux sensor's architectures (unchanged). */
export type AgentArch = 'x86_64' | 'aarch64';
/** Windows agent (contract C1): its release target. */
export const WINDOWS_TARGET = 'windows-x86_64';
/** A release target: a Linux architecture or the Windows agent (the `arch` field of releases and selections). */
export type ReleaseTarget = AgentArch | typeof WINDOWS_TARGET;
export type AgentOs = 'linux' | 'windows';

export interface AgentRelease {
  id: string;
  version: string;
  arch: ReleaseTarget;
  /** Same as `arch` (the release target) and its platform. */
  target?: ReleaseTarget;
  os?: AgentOs;
  /** Windows: the release's MSI (contract C2), null until imported or uploaded. */
  msi_sha256?: string | null;
  msi_size?: number | null;
  msi_name?: string | null;
  drivers?: string[];
  sha256: string;
  size: number;
  manifest_sha256: string;
  installer_sha256: string;
  release_key: string;
  mode: 'supervisor' | 'systemd' | 'none' | string;
  /** The AV engine ABI the payload runs (release.json `engine_abi`), which filters the content its catalog offers; null = not published. */
  engine_abi?: number | null;
  files: number;
  units: string[];
  binaries: string[];
  configs: string[];
  uploaded_at: string | null;
  withdrawn_at: string | null;
  /** Some ring's catalog offers it (kept for older API answers; prefer `rings`). */
  active: boolean;
  /**
   * Three facts the console never merges into one "em uso" (docs/features/agent-releases.md). `selected`: the
   * selection of its target resolves to it (what the first ring follows). `rings`: the rings whose catalog offers it
   * now. `installed`: the hosts that report running it.
   */
  selected?: boolean;
  rings?: string[];
  installed?: ReleaseInstalled;
  channel: ReleaseChannel;
  /** upload: sent through the console; github / index: imported from the agent's CI. */
  source: ReleaseSource | string;
  /** "owner/repo@tag" or the release.json URL. */
  source_ref: string | null;
  /** release.json `published_at`, signed by the vendor (imports only). */
  published_at: string | null;
  /** Candidate for the selection (uploads are promoted at once). */
  promoted: boolean;
  promoted_at: string | null;
}

/** Adoption of one release: `hosts` report it, of the `of` active hosts of its target (`reporting` report any version). */
export interface ReleaseInstalled {
  hosts: number;
  of: number;
  reporting: number;
  /** The newest status among the hosts that report it. */
  last_reported_at: string | null;
}

/** One target of an install plan: the release the ring offers for it, or why there is none. */
export interface PlannedTarget {
  target: ReleaseTarget;
  release: { id: string; version: string; channel: ReleaseChannel; sha256: string; size: number } | null;
  pinned: boolean;
  reason: 'pinned_missing' | 'awaiting_base' | 'no_release' | string | null;
}

/**
 * What a host installs and then follows (backend `release_rings.install_plan`): its ring and, per target, the release
 * that ring's update catalog offers. The same answer feeds the script, the MSI, the preview and the catalog.
 */
export interface InstallPlan {
  ring: string;
  is_default: boolean;
  /** How the ring was chosen: the device's own, its group's, or the default. */
  source: 'device' | 'group' | 'default' | string;
  targets: PlannedTarget[];
}

export const PLAN_REASON_LABEL: Record<string, string> = {
  pinned_missing: 'o anel está fixado em uma versão que não existe mais',
  awaiting_base: 'anel novo, aguardando o anel anterior passar no portão (promova uma versão para ele)',
  no_release: 'nenhuma versão utilizável (nada selecionado, ou a versão foi retirada sem outra abaixo)',
};

export type ReleaseChannel = 'stable' | 'beta';
export type ReleaseSource = 'upload' | 'github' | 'index';
export type SelectionMode = 'latest' | 'n_minus_1' | 'pinned';

/** Which release install scripts use for one architecture (GET/PUT /api/agent-releases/selection). */
export interface ReleaseSelection {
  arch: ReleaseTarget;
  os?: AgentOs;
  channel: ReleaseChannel;
  mode: SelectionMode;
  release_id: string | null;
  auto_promote: boolean;
  /** false: no row yet, these are the defaults. */
  configured: boolean;
  updated_at: string | null;
  active_release: { id: string; version: string; channel: ReleaseChannel; source: string } | null;
  notes: string[];
}

export interface ReleaseSelectionInput {
  arch: ReleaseTarget;
  channel: ReleaseChannel;
  mode: SelectionMode;
  release_id: string | null;
  auto_promote: boolean;
}

export interface SyncRejection {
  release: string;
  asset: string;
  reason: string;
  known?: string;
  /** rejected: refused by verification (remembered); failed: transient, retried on the next run. */
  kind?: 'rejected' | 'failed';
}

/** GET /api/agent-releases: every release stored, withdrawn ones included, and how many imported ones are kept. */
export type AgentReleaseList = ItemsList<AgentRelease> & { keep?: number };

/** The release importer (release-sync service), GET /api/agent-releases/sync. Never carries the token. */
export interface ReleaseSyncStatus {
  configured: boolean;
  source?: 'github' | 'index' | null;
  source_name?: string | null;
  interval_s?: number | null;
  service_seen_at?: string | null;
  service_running: boolean;
  running?: boolean;
  requested_at?: string | null;
  next_run_at?: string | null;
  last_started_at?: string | null;
  last_finished_at?: string | null;
  last_outcome?: 'ok' | 'partial' | 'error' | 'not_configured' | string | null;
  last_error?: string | null;
  counts?: Partial<Record<'imported' | 'skipped' | 'ignored' | 'failed' | 'rejected' | 'pruned' | 'restored' | 'outside_window', number>>;
  rejections?: SyncRejection[];
  /** Imported releases kept per arch, channel and source. */
  keep?: number;
  /** Configuration warnings of the service (e.g. OPENEDR_AGENT_RELEASE_INDEX_TOKEN ignored for the SEGARK dist). */
  warnings?: string[];
}

export type GapSeverity = 'blocking' | 'warning' | 'info';

export interface InstallGap {
  code: string;
  severity: GapSeverity;
  message: string;
  /** Architecture the note is about (e.g. a payload that does not ship antimalware). */
  arch?: string;
  /** `antimalware_enabled`: the initial content of the active payloads (`7000`; empty without content). */
  content?: string;
}

export interface InstallStatus {
  ready: boolean;
  gateway_url: string | null;
  pins: number;
  management_cidrs: string[];
  update_anchors: boolean;
  /** How installed hosts update themselves: the Ed25519 catalog of their architecture. */
  auto_update?: {
    mode: 'ed25519' | string;
    catalogs: { arch: AgentArch | string; status: string | null; exp: number | null; packages: number }[];
  };
  releases: { arch: AgentArch; version: string; mode: string; channel?: ReleaseChannel; source?: string }[];
  release_keys: number;
  gaps: InstallGap[];
  /** The install plan of the group asked for (none: the default ring). `releases` above are its Linux releases. */
  plan?: InstallPlan;
  /** The Windows side (contracts C1/C2): the plan's release, its MSI, the install-provision key. */
  windows?: WindowsInstallStatus;
}

export interface ProvisionKey {
  role: 'current' | 'reserve' | string;
  /** Contract C2: the first 16 hex of SHA-256 of the public key. */
  key_id: string;
  public_key_hex: string;
}

export interface WindowsInstallStatus {
  target: typeof WINDOWS_TARGET;
  site_ready: boolean;
  release: {
    id: string;
    version: string;
    channel: ReleaseChannel;
    source: string;
    sha256: string;
    size: number;
    msi: boolean;
    msi_name: string | null;
    msi_sha256: string | null;
    msi_size: number | null;
  } | null;
  selection_notes: string[];
  install_provision_key: {
    configured: boolean;
    current: ProvisionKey | null;
    reserve: ProvisionKey[];
    /** Current then reserve public keys, comma separated: the agent CI's OPENEDR_INSTALL_PROVISION_PUBLIC_KEYS. */
    ci_value: string | null;
    problems: string[];
  };
  /** Selected release with an MSI, the site configured and the signer's install-provision key exported. */
  ready: boolean;
  gaps: InstallGap[];
}

export type InstallLinkStatus =
  | 'active'
  | 'expired'
  | 'revoked'
  | 'exhausted'
  | 'token_revoked'
  | 'token_expired'
  | 'token_exhausted'
  | 'tenant_disabled';

export interface InstallLink {
  id: string;
  name: string;
  enrollment_token_id: string;
  enrollment_token_name: string | null;
  enrollment_token_prefix: string | null;
  created_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  max_uses: number | null;
  uses: number;
  last_used_at: string | null;
  last_used_ip: string | null;
  status: InstallLinkStatus | string;
}

/** Returned once by POST /api/install-links: the secret URL and the commands are never shown again. */
export interface InstallLinkCreated extends InstallLink {
  url: string;
  commands: { curl: string; wget: string };
  /** Contract C2: the same secret is the MSI's OPENEDR_TOKEN. */
  windows?: { msiexec: string; powershell: string; msi: string; msi_available: boolean };
  /** What the link installs now (resolved again at each use) and the group of its token. */
  plan?: InstallPlan;
  group?: string | null;
  note: string;
}

export interface InstallLinkInput {
  enrollment_token_id: string;
  name: string;
  expires_in_hours: number;
  max_uses?: number;
}

export const installApi = {
  /** `group`: the install plan of that group's ring (none: the default ring). */
  status: (signal?: AbortSignal, group?: string | null) =>
    api.get<InstallStatus>('/api/install/status', group ? { group } : undefined, signal),
  /** The script a host would receive, with a placeholder instead of the single-use credential. */
  preview: async (group?: string | null): Promise<string> =>
    (await api.raw('GET', '/api/install/preview', group ? { query: { group } } : undefined)).text(),
  releases: (signal?: AbortSignal) => api.get<AgentReleaseList>('/api/agent-releases', undefined, signal),
  uploadRelease: (form: FormData) => api.request<AgentRelease>('POST', '/api/agent-releases', { form }),
  withdrawRelease: (id: string) => api.post<AgentRelease>(`/api/agent-releases/${seg(id)}/withdraw`),
  /** Makes an imported release a candidate; `stable` also moves a beta build to the stable channel. */
  promoteRelease: (id: string, channel?: ReleaseChannel) =>
    api.post<AgentRelease>(`/api/agent-releases/${seg(id)}/promote`, channel ? { channel } : {}),
  selection: (signal?: AbortSignal) =>
    api.get<ItemsList<ReleaseSelection>>('/api/agent-releases/selection', undefined, signal),
  putSelection: (body: ReleaseSelectionInput) =>
    api.request<ReleaseSelection>('PUT', '/api/agent-releases/selection', { body }),
  syncStatus: (signal?: AbortSignal) => api.get<ReleaseSyncStatus>('/api/agent-releases/sync', undefined, signal),
  syncNow: () => api.post<ReleaseSyncStatus>('/api/agent-releases/sync'),
  /** The MSI of the selected windows-x86_64 release (generic: no credential inside; audited). */
  /** The MSI of the release that `group`'s ring installs (none: the default ring). */
  windowsMsi: (group?: string | null) =>
    api.download('/api/agent-releases/windows-msi', group ? { group } : undefined),
  /** Platform administrators: the MSI of a Windows release that was not imported from the CI. */
  uploadMsi: (releaseId: string, form: FormData) =>
    api.request<AgentRelease>('POST', `/api/agent-releases/${seg(releaseId)}/msi`, { form }),
  /** The full installer of an active link: both signed payloads inside; counts one use of the link. */
  fullInstaller: (linkId: string) => api.download(`/api/install-links/${seg(linkId)}/full-installer`),
  links: (signal?: AbortSignal) => api.get<ItemsList<InstallLink>>('/api/install-links', undefined, signal),
  createLink: (body: InstallLinkInput) => api.post<InstallLinkCreated>('/api/install-links', body),
  revokeLink: (id: string) => api.post<InstallLink>(`/api/install-links/${seg(id)}/revoke`),
};

export const LINK_STATUS_LABEL: Record<string, string> = {
  active: 'Válido',
  expired: 'Expirado',
  revoked: 'Revogado',
  exhausted: 'Esgotado',
  token_revoked: 'Token revogado',
  token_expired: 'Token expirado',
  token_exhausted: 'Token esgotado',
  tenant_disabled: 'Tenant desativado',
};

export const GAP_LABEL: Record<string, string | ((g: InstallGap) => string)> = {
  site_not_configured:
    'A plataforma não tem o endereço público do gateway, os pins SPKI, a CA do site ou os chaveiros configurados.',
  no_release:
    'Nenhuma versão do agente foi enviada ou promovida: envie o pacote assinado abaixo, ou promova uma versão importada do CI.',
  no_release_key:
    'Nenhuma chave pública de release configurada (OPENEDR_AGENT_RELEASE_PUBLIC_KEYS): não é possível enviar versões.',
  ed25519_updates:
    'Atualização automática: catálogo Ed25519 por arquitetura (pacote do agente e conteúdo AV), assinado com a chave de atualização desta plataforma; cada pacote é conferido no host com as chaves do fornecedor. Não precisa de âncoras SDD3.',
  agent_catalog_failed:
    'O assinador recusou o catálogo de atualização de uma arquitetura: os hosts dela não recebem atualizações até a correção (detalhes em Plataforma › Atualizações).',
  sdd3_without_anchors:
    'Há pacotes SDD3 publicados (/sus/catalog.json) sem âncoras de confiança SDD3 (OPENEDR_UPDATE_TRUST_ANCHORS_PATH): os hosts não conseguem verificá-los.',
  isolation_resolved_on_host:
    'Os endereços de gerência do isolamento (management_cidrs) são resolvidos em cada host a partir do nome do gateway.',
  no_sensor_rules:
    'O pacote não traz etc/rules.yaml: o sensor eBPF é instalado desligado, a menos que o host já tenha /etc/sensor-spl/rules.yaml.',
  no_antimalware_config: (g) =>
    g.arch
      ? `O pacote ${g.arch} não traz av-engine.json e av-content-keys.json: o antimalware é instalado desligado nos hosts ${g.arch}, a menos que já os tenham em /etc/sensor-spl-av.`
      : 'av-engine.json e av-content-keys.json não são entregues: o antimalware é instalado desligado, a menos que o host já os tenha em /etc/sensor-spl-av.',
  antimalware_enabled: (g) =>
    `Antimalware ativado na instalação (${g.content ? `conteúdo ${g.content}` : 'sem conteúdo inicial'}).`,
  release_pinned_withdrawn:
    'A versão fixada de uma arquitetura foi retirada: os instaladores voltaram para a versão anterior a ela.',
  release_pinned_missing: 'A versão fixada de uma arquitetura não existe mais: nenhuma versão é oferecida para ela.',
  release_n_minus_1_unavailable:
    'Modo N-1 sem versão anterior no canal ainda: os instaladores usam a única versão disponível.',
  release_awaiting_promotion: 'Há uma versão mais nova importada do CI aguardando promoção.',
  no_windows_release:
    'Nenhuma versão do agente Windows (windows-x86_64): envie o pacote assinado, ou promova uma versão importada do CI.',
  no_windows_msi:
    'A versão Windows selecionada ainda não tem o MSI (OpenEDRAgent-<versão>-windows-x86_64.msi): ele vem do CI do agente ou é enviado abaixo.',
  install_provision_key_not_configured:
    'O assinador não tem a chave de provisionamento (OPENEDR_SIGNER_INSTALL_PROVISION_KEY): os hosts Windows não conseguem buscar o documento de instalação.',
};

const RING_GAP = /^the (\S+) ring .*: (\S+) hosts of this group/;

/** The Portuguese text of a readiness note (falls back to the server's English message). */
export function gapLabel(g: InstallGap): string {
  if (g.code.startsWith('ring_')) {
    // "the <ring> ring <why>: <target> hosts of this group cannot be installed or updated"
    const [, ring, target] = RING_GAP.exec(g.message) ?? [];
    const why = PLAN_REASON_LABEL[g.code.slice('ring_'.length)];
    if (ring && target && why) return `Anel ${ring}, ${target}: ${why}. Hosts deste grupo não podem ser instalados nem atualizados.`;
  }
  const label = GAP_LABEL[g.code];
  if (typeof label === 'function') return label(g);
  return label ?? g.message;
}

export const CHANNEL_LABEL: Record<string, string> = { stable: 'Estável', beta: 'Beta' };

export const SOURCE_LABEL: Record<string, string> = {
  upload: 'Envio manual',
  github: 'CI (GitHub)',
  index: 'CI (índice HTTPS)',
};

export const MODE_LABEL: Record<SelectionMode, string> = {
  latest: 'Mais recente',
  n_minus_1: 'Anterior (N-1)',
  pinned: 'Versão fixada',
};

export const SELECTION_NOTE_LABEL: Record<string, string> = {
  pinned_withdrawn: 'a versão fixada foi retirada; usando a anterior a ela',
  pinned_missing: 'a versão fixada não existe mais',
  n_minus_1_unavailable: 'sem versão anterior no canal; usando a única disponível',
  awaiting_promotion: 'há versão mais nova aguardando promoção',
};

export const SYNC_OUTCOME: Record<string, { tone: 'success' | 'warning' | 'danger' | 'neutral'; label: string }> = {
  ok: { tone: 'success', label: 'Concluída' },
  partial: { tone: 'warning', label: 'Concluída com recusas' },
  error: { tone: 'danger', label: 'Falhou' },
  not_configured: { tone: 'neutral', label: 'Sem origem configurada' },
};
