import type {
  ActionState,
  AlertStatus,
  DeviceState,
  IsolationState,
  PolicyVersionState,
  PresenceReason,
  Role,
  Severity,
} from '../api/types';

export function label<K extends string>(map: Record<K, string>, key: string | null | undefined): string {
  if (key === null || key === undefined || key === '') return '—';
  return Object.prototype.hasOwnProperty.call(map, key) ? (map as Record<string, string>)[key] : key;
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'informational', 'unknown'];
export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Crítica',
  high: 'Alta',
  medium: 'Média',
  low: 'Baixa',
  informational: 'Informativa',
  unknown: 'Desconhecida',
};

export const ALERT_STATUSES: AlertStatus[] = ['new', 'in_progress', 'resolved', 'false_positive'];
export const OPEN_STATUSES: AlertStatus[] = ['new', 'in_progress'];
export const CLOSING_STATUSES: AlertStatus[] = ['resolved', 'false_positive'];
export const ALERT_STATUS_LABEL: Record<AlertStatus, string> = {
  new: 'Novo',
  in_progress: 'Em andamento',
  resolved: 'Resolvido',
  false_positive: 'Falso positivo',
};

export const ALERT_SOURCE_LABEL: Record<string, string> = {
  detection: 'Detecção',
  av: 'Antivírus',
  platform: 'Plataforma',
  /** Host-control policies (docs/features/politicas-de-controle.md §4). */
  policy: 'Política de controle',
};

/** Alert categories (`category` of GET /api/alerts). */
export const ALERT_CATEGORIES = ['agent_tamper', 'device_control', 'disk_encryption', 'firewall', 'network_block'] as const;
export const ALERT_CATEGORY_LABEL: Record<string, string> = {
  agent_tamper: 'Adulteração do agente',
  device_control: 'Controle de dispositivos',
  disk_encryption: 'Criptografia de disco',
  firewall: 'Firewall',
  network_block: 'Bloqueio de rede',
};

/** Events of the host-control policies (`action` / `event_type` of the device_control and disk_encryption feeds). */
export const POLICY_EVENT_LABEL: Record<string, string> = {
  access_requested: 'Pedido de liberação do usuário',
  blocked: 'Dispositivo bloqueado',
  read_only: 'Dispositivo em somente leitura',
  write_denied: 'Escrita negada',
  would_block: 'Seria bloqueado (auditoria)',
  would_read_only: 'Ficaria em somente leitura (auditoria)',
  connected: 'Dispositivo conectado',
  allowed_by_exception: 'Liberado por exceção',
  decryption_started: 'Descriptografia iniciada',
  protection_disabled: 'Proteção desligada',
  protector_removed_externally: 'Protetor removido fora do agente',
  unknown_recovery_password: 'Senha de recuperação desconhecida criada',
  escrow_missing_on_platform: 'Senha de recuperação não guardada na plataforma',
  encryption_blocked_by_boot_config: 'Criptografia segurada pela configuração de boot (BCD)',
  // firewall (from the device status: platform alerts `firewall.<event>`)
  error: 'Política de firewall com erro',
  stale: 'Política de firewall sem atualização',
  conflicts: 'Conflito com regras locais do firewall',
};

/**
 * Why the Windows agent holds the system volume (`reason`/`blocked` of a `<volume>`, agent contract
 * criptografia-disco.md §3.3.1): the boot configuration (BCD) does not prove that the boot survives BitLocker.
 */
export const DISK_BOOT_REASON_LABEL: Record<string, string> = {
  boot_config_locate: 'Entrada de boot por busca (locate): rode bcdboot C:\\Windows e o agente arma no próximo ciclo',
  boot_config_unknown: 'Configuração de boot não confirmada: o agente não armou por segurança',
};

/** The system volume's `boot_config_*` reason, if any (the agent only holds the system volume for it). */
export function diskBootReason(v: { kind?: string | null; reason?: string | null; blocked?: string | null }): string | null {
  if (v.kind !== 'os') return null;
  for (const r of [v.reason, v.blocked]) if (typeof r === 'string' && r.startsWith('boot_config_')) return r;
  return null;
}

/** `authorized` of an anti-tamper alert (SENSOR-STOPPING, SENSOR-TAMPER-*). */
export const AUTHORIZED_LABEL: Record<string, string> = {
  true: 'Autorizada',
  false: 'não autorizada',
};

/** Agent contract §18.2: on what the host based the authorization (`authorized_by`). */
export const AUTHORIZED_BY_LABEL: Record<string, string> = {
  token: 'Token de manutenção da console',
  installer: 'Instalador local (o root do host pode forjar)',
  none: 'Nenhuma',
};
export const AUTHORIZATION_KIND_LABEL: Record<string, string> = {
  maintenance: 'Manutenção',
  update: 'Atualização',
  uninstall: 'Desinstalação',
  repair: 'Reparo',
  install: 'Instalação',
  promote: 'Promoção de versão',
};
/** What the platform found for an authorized stop (`authorization_check`). */
export const AUTHORIZATION_CHECK_LABEL: Record<string, string> = {
  platform_token: 'Confere com uma janela de manutenção emitida pela console',
  platform_update: 'Confere com uma atualização publicada pela plataforma',
  unverified: 'Autorizada localmente (não verificável pela plataforma)',
};
/** The device's Ed25519 signature of the alert (`device_signature`, §18.6). */
export const DEVICE_SIGNATURE_LABEL: Record<string, string> = {
  verified: 'Assinatura do dispositivo verificada',
  invalid: 'Assinatura inválida (alerta alterado ou forjado)',
  key_mismatch: 'Assinada por outra chave que não a registrada',
  no_registered_key: 'Dispositivo sem chave registrada: não verificável',
  absent: 'Sem assinatura do dispositivo',
};
export const TAMPER_CATEGORY_LABEL: Record<string, string> = {
  stop: 'Parada de serviço',
  unit: 'Unit do systemd',
  file: 'Arquivos do agente',
  bpf: 'Programas eBPF',
  inject: 'Injeção / depuração',
  preload: 'Pré-carregamento de biblioteca',
  netblock: 'Bloqueio de rede',
  freeze: 'Congelamento',
  clock: 'Relógio do sistema',
  stopping: 'Componente parando',
};

/** SENSOR-SILENCED: the device class the threshold came from, the episode state and its outcome. */
export const DEVICE_KIND_LABEL: Record<string, string> = {
  server: 'Servidor',
  workstation: 'Estação de trabalho / notebook',
};
export const SILENCE_STATE_LABEL: Record<string, string> = {
  silenced: 'Silenciado (sem contato)',
  returned: 'Voltou a falar (aguardando o que o agente registrou)',
  closed: 'Encerrado',
};
export const SILENCE_OUTCOME_LABEL: Record<string, string> = {
  returned_clean: 'Voltou sem relatar adulteração',
  tamper_reported: 'Voltou e relatou adulteração do agente',
  device_removed: 'Dispositivo retirado durante o silêncio',
};
/** The boot_id check of a host shutdown (summary.shutdown_check of SENSOR-SILENCED, openedr/silence.py). */
export const SHUTDOWN_CHECK_LABEL: Record<string, string> = {
  rebooted: 'Confirmado: o host reiniciou (boot_id mudou)',
  forged: 'Forjado: o host não reiniciou (mesmo boot_id)',
  unverified: 'Não confirmado (sem boot_id para comparar)',
  device_removed: 'Dispositivo retirado antes da conferência',
};

/**
 * The rule's confidence, kept apart from the severity: only shadow observations and L2/W2 alerts carry one
 * (`summary.behavior.confidence`); every other detection has none ("não informada").
 */
export const CONFIDENCE_LABEL: Record<string, string> = { low: 'Baixa', medium: 'Média', high: 'Alta' };

export function confidenceText(value: string | null | undefined): string {
  return value && Object.prototype.hasOwnProperty.call(CONFIDENCE_LABEL, value) ? CONFIDENCE_LABEL[value] : 'não informada';
}

// ------------------------------------------------------------------ detection origin and reputation (W3.7)

/** Windows mandatory integrity level (contract §8). */
export const INTEGRITY_LABEL: Record<string, string> = {
  untrusted: 'Não confiável',
  low: 'Baixa',
  medium: 'Média',
  high: 'Alta',
  system: 'Sistema',
  protected: 'Protegida',
};

/** `threat_source` of the detections feed (contract §7.6). */
export const THREAT_SOURCES = ['vdl', 'rules', 'hash', 'ml', 'reputation', 'blocklist', 'behavioral'] as const;
export const THREAT_SOURCE_LABEL: Record<string, string> = {
  vdl: 'Assinatura (VDL)',
  rules: 'Regra',
  hash: 'Hash',
  ml: 'Aprendizado de máquina',
  reputation: 'Reputação na nuvem',
  blocklist: 'Bloqueado pelo administrador',
  behavioral: 'Regra comportamental',
};
export const THREAT_TYPE_LABEL: Record<string, string> = { malware: 'Malware', pua: 'PUA' };
export const REPUTATION_ORIGIN_LABEL: Record<string, string> = { policy: 'Política local', cloud: 'Nuvem', none: 'Nenhuma' };
export const SCAN_TYPE_LABEL: Record<string, string> = {
  on_access: 'No acesso',
  on_access_exec: 'Na execução',
  scheduled: 'Agendada',
  on_demand: 'Sob demanda',
  rescan: 'Revarredura da quarentena',
  amsi: 'AMSI (script)',
  memory: 'Memória de processo',
  boot: 'Setor de boot',
};
/** Score bands of the contract (§7.3). */
export const SCORE_BAND_LABEL: Record<string, string> = {
  allowed: 'Permitido',
  trusted: 'Confiável',
  silent: 'Conhecido: detecção silenciosa',
  unclassified: 'Não classificado',
  pua: 'PUA',
  malware: 'Malware',
  unknown: 'Desconhecido',
};
export const VERDICT_SOURCE_LABEL: Record<string, string> = {
  hash_list: 'Lista do administrador',
  intel_feed: 'Pacote global SEGARK',
  fleet: 'Detecções da frota',
  intel: 'Inteligência global SEGARK',
  none: 'Sem opinião',
};
export const VERDICT_STATUS_LABEL: Record<string, string> = { known: 'Conhecido', clean: 'Limpo', unknown: 'Desconhecido' };
export const VERDICT_CATEGORY_LABEL: Record<string, string> = {
  malware: 'Malware',
  pua: 'PUA',
  clean: 'Limpo',
  unknown: 'Desconhecido',
};
export const HASH_LIST_LABEL: Record<string, string> = { block: 'Bloqueio', allow: 'Permissão' };
/** `av_events` `silent_detection` results (W3.7): what the cloud did to an engine detection on the agent. */
export const BLINDED_RESULT_LABEL: Record<string, string> = { silent: 'Silenciada', voided: 'Anulada pela nuvem' };
/** Why a detection was only reported, without kill, block or quarantine (W3.7 `detect_only`). */
export const DETECT_ONLY_LABEL: Record<string, string> = {
  system_path: 'Somente detecção (caminho de sistema, veredito só da nuvem)',
  circuit_open: 'Somente detecção (disjuntor de reputação aberto, veredito só da nuvem)',
};
export const HASH_STATE_LABEL: Record<string, string> = {
  active: 'Ativo',
  pending_approval: 'Aguardando aprovação',
  rejected: 'Rejeitado',
  removed: 'Removido',
};

export const ACTION_STATES: ActionState[] = [
  'requested',
  'queued',
  'delivered',
  'accepted',
  'succeeded',
  'failed',
  'rejected',
  'expired',
  'cancelled',
];
export const ACTION_STATE_LABEL: Record<ActionState, string> = {
  requested: 'Aguardando aprovação',
  queued: 'Na fila',
  delivered: 'Entregue ao agente',
  accepted: 'Aceita pelo agente',
  succeeded: 'Concluída',
  failed: 'Falhou',
  rejected: 'Rejeitada pelo agente',
  expired: 'Expirada',
  cancelled: 'Cancelada',
};
export const TERMINAL_ACTION_STATES: ActionState[] = ['succeeded', 'failed', 'rejected', 'expired', 'cancelled'];

export const DEVICE_STATES: DeviceState[] = ['active', 'blocked', 'deregistered', 'revoked', 'superseded'];
export const DEVICE_STATE_LABEL: Record<DeviceState, string> = {
  active: 'Ativo',
  blocked: 'Bloqueado',
  deregistered: 'Desregistrado',
  revoked: 'Revogado',
  superseded: 'Substituído',
};

/** Contract §10.3: why Live Response is not available for a device right now. */
export const PRESENCE_REASON_LABEL: Record<PresenceReason, string> = {
  superseded: 'substituído: o host se registrou de novo e este registro não recebe mais nada',
  removed: 'removido: o agente foi desinstalado (desregistrado)',
  revoked: 'revogado por um operador',
  blocked: 'bloqueado por um operador',
  never_polled: 'offline: o agente ainda não buscou comandos',
  offline: 'offline: o agente não busca comandos há mais de 5 minutos',
};

/** The sentence the console shows when the device cannot take a Live Response session. */
export function presenceText(reason: PresenceReason | string | null | undefined): string {
  return `O dispositivo está ${label(PRESENCE_REASON_LABEL, reason ?? 'offline')}.`;
}

export const ISOLATION_LABEL: Record<IsolationState, string> = {
  not_isolated: 'Não isolado',
  isolation_pending: 'Isolamento pendente',
  isolated: 'Isolado',
  release_pending: 'Liberação pendente',
  unknown: 'Desconhecido',
};

/** Isolamento de um contêiner: como a contenção sobrevive ao agente (contrato `container_isolation::Persistence`). */
export const CONTAINER_PERSISTENCE_LABEL: Record<string, string> = {
  pinned: 'fixado no kernel (sobrevive ao reinício do agente)',
  legacy: 'anexo antigo',
  memory: 'em memória (reaplicado no reinício)',
};

/** Quem pediu o isolamento do contêiner. */
export const CONTAINER_SOURCE_LABEL: Record<string, string> = { console: 'console', policy: 'política' };

/** Por que o último isolamento do contêiner terminou. */
export const CONTAINER_ENDED_LABEL: Record<string, string> = {
  expired: 'prazo vencido',
  container_gone: 'o contêiner terminou',
  released: 'liberado pelo operador',
};

/** `action` de `container_events`: ciclo de vida e a linha do tempo do isolamento. */
export const CONTAINER_EVENT_LABEL: Record<string, string> = {
  start: 'Iniciado',
  seen: 'Visto em execução',
  stop: 'Parado',
  isolated: 'Isolado',
  released: 'Liberado pelo operador',
  isolation_expired: 'Isolamento expirou',
  isolation_container_gone: 'Terminou isolado',
};

/** O runtime do contêiner (coluna `runtime` de `container_events`, ou o status do isolamento). */
export const CONTAINER_RUNTIME_LABEL: Record<string, string> = {
  docker: 'Docker',
  containerd: 'containerd',
  'cri-o': 'CRI-O',
  podman: 'Podman',
  cri: 'CRI',
  lxc: 'LXC',
  'systemd-nspawn': 'systemd-nspawn',
};

/** O filtro de isolamento do inventário de contêineres (`GET /api/containers?state=`). */
export const CONTAINER_STATE_FILTER_LABEL: Record<string, string> = {
  isolated: 'Isolado',
  pending: 'Aguardando o agente',
  not_isolated: 'Não isolado',
};

export const ROLES: Role[] = ['viewer', 'analyst', 'responder', 'admin'];
export const ROLE_LABEL: Record<Role, string> = {
  viewer: 'Leitor (viewer)',
  analyst: 'Analista (analyst)',
  responder: 'Respondedor (responder)',
  admin: 'Administrador (admin)',
};

export const POLICY_KIND_LABEL: Record<string, string> = {
  threat_protection: 'Proteção contra ameaças',
  exclusions: 'Exclusões',
  isolation: 'Isolamento',
  feature_flags: 'Recursos do agente (feature_flags)',
  data_collection: 'Coleta de dados e investigação',
  antimalware: 'Antimalware (antimalware)',
  allowlists: 'Listas de permissão (allowlists)',
  isolation_exceptions: 'Exceções de isolamento (isolation_exceptions)',
  av_reputation: 'Reputação na nuvem (av_reputation)',
  av_blocklist: 'Bloqueio por hash (av_blocklist)',
  updating: 'Atualização do agente (updating)',
};

export const VERSION_STATE_LABEL: Record<PolicyVersionState, string> = {
  draft: 'Rascunho',
  pending_approval: 'Aguardando aprovação',
  published: 'Publicada',
  superseded: 'Substituída',
  rejected: 'Rejeitada',
};

export const SCOPE_LABEL: Record<string, string> = { tenant: 'Tenant inteiro', group: 'Grupo', device: 'Dispositivo' };

export function actionLabel(appId: string, kind: string, payload?: Record<string, unknown> | null): string {
  const key = `${appId}/${kind}`;
  switch (key) {
    case 'ISOLATION/Isolation':
      if (payload && typeof payload.enabled === 'boolean') return payload.enabled ? 'Isolar host' : 'Liberar isolamento';
      return 'Isolamento de rede';
    case 'ISOLATION/ContainerIsolation':
      if (payload && typeof payload.enabled === 'boolean') return payload.enabled ? 'Isolar contêiner' : 'Liberar contêiner';
      return 'Isolamento de contêiner';
    case 'ISOLATION/NetworkBlock':
      if (payload && payload.op === 'block') return 'Bloquear IP';
      if (payload && payload.op === 'unblock') return 'Desbloquear IP';
      return 'Bloqueio de IP';
    case 'LiveQuery/LiveQuery':
      return 'LiveQuery (SQL)';
    case 'AV/ScanNow':
      return 'Varredura antivírus';
    case 'AV/ThreatClear':
      return 'Limpar ameaças';
    case 'AV/QuarantineRestore':
      return 'Restaurar da quarentena';
    case 'AV/QuarantineDelete':
      return 'Excluir da quarentena';
    case 'AV/RansomwareRollback':
      return 'Refazer rollback (ransomware)';
    case 'AV/RansomwareRelease':
      return 'Liberar detecção de ransomware';
    case 'CORE/RunCommands':
      return 'Executar comandos';
    case 'CORE/Cancel':
      return 'Cancelar ação no agente';
    case 'CORE/UpdateNow':
      return 'Atualizar agora';
    case 'CORE/KillProcess': {
      const dry = payload?.dryRun === true ? ' (simulação)' : '';
      return `${payload?.tree === true ? 'Encerrar árvore de processos' : 'Encerrar processo'}${dry}`;
    }
    case 'CORE/DeleteFile':
      return `Apagar arquivo${payload?.dryRun === true ? ' (simulação)' : ''}`;
    case 'CORE/UploadFile':
      return 'Coletar arquivo';
    case 'CORE/UploadFolder':
      return 'Coletar pasta';
    case 'CORE/UploadSafestoreFile':
      return 'Exportar item da quarentena';
    case 'CORE/CollectDiagnostics':
      return 'Coletar diagnóstico do agente';
    case 'CORE/DownloadFile':
      return 'Entregar arquivo ao host';
    default:
      return key;
  }
}

/** Telemetry feeds as the overview names them (the investigation tools keep the technical name). */
export const FEED_LABEL: Record<string, string> = {
  process_events: 'Processos',
  file_events: 'Arquivos',
  network_connections: 'Conexões de rede',
  dns_events: 'Consultas DNS',
  detections: 'Detecções',
  av_events: 'Antimalware',
  priv_authentication_events: 'Autenticação privilegiada',
  action_result: 'Resultados de ações',
  scheduled_query: 'Consultas agendadas',
};

/** What the agent reports as the result of an action (`action_result.status`). */
export const RESULT_STATUS_LABEL: Record<string, string> = {
  success: 'Sucesso',
  succeeded: 'Sucesso',
  failed: 'Falhou',
  failure: 'Falhou',
  rejected: 'Recusada pelo agente',
  skipped: 'Não executada',
  partial: 'Parcial',
  timeout: 'Tempo esgotado',
};

/** What each step kind of a behavior chain is, in words (the chain of a detection, the AI instance graph). */
export const BEHAVIOR_STEP_LABEL: Record<string, string> = {
  process_start: 'Processo iniciado',
  process_exit: 'Processo encerrado',
  image_load: 'Biblioteca carregada',
  driver_load: 'Driver/módulo carregado',
  file_create: 'Arquivo criado',
  file_write: 'Arquivo escrito',
  file_read: 'Arquivo lido',
  file_rename: 'Arquivo renomeado',
  file_delete: 'Arquivo apagado',
  file_chmod: 'Permissão alterada',
  net_connect: 'Conexão de rede',
  net_listen: 'Porta aberta',
  net_accept: 'Conexão aceita',
  dns_query: 'Consulta DNS',
  registry_create: 'Chave criada',
  registry_set: 'Valor gravado',
  registry_delete: 'Chave apagada',
  process_access: 'Acesso a processo',
  memory_write: 'Escrita na memória de outro processo',
  remote_thread: 'Thread remota',
  fd_redirect: 'Descritor redirecionado',
  auth: 'Autenticação',
  script: 'Script',
  signal: 'Sinal de outro motor',
  process_fork: 'Processo criado por fork',
  os_event: 'Evento do sistema',
  mount: 'Montagem',
  file_setattr: 'Dono ou data de arquivo alterados',
};
