import type { CheckState, HealthCheck, HealthState, HealthSummary } from '../api/console';
import { capabilities, relevantChecks, type DeviceOs } from '../lib/deviceOs';
import { formatBytes, formatNumber } from '../lib/format';
import { Badge, Mono, Time } from './ui';
import './health.css';

export const HEALTH_STATES: HealthState[] = ['good', 'warning', 'bad', 'unknown'];

export const HEALTH_LABEL: Record<HealthState, string> = {
  good: 'Saudável',
  warning: 'Atenção',
  bad: 'Ruim',
  unknown: 'Desconhecida',
};

const CHECK_STATE_LABEL: Record<CheckState, string> = {
  ok: 'OK',
  warning: 'Atenção',
  bad: 'Ruim',
  unknown: 'Desconhecido',
  off: 'Desligado',
};

export const CHECK_LABEL: Record<string, string> = {
  presence: 'Conexão',
  status: 'Status do agente',
  sensor: 'Sensor eBPF',
  log_sources: 'Fontes de log',
  datafeed: 'Envio de telemetria',
  policy: 'Política',
  update: 'Atualização',
  av_content: 'Conteúdo antimalware (canais)',
  responder: 'Serviço de resposta (root)',
  integrity: 'Integridade do agente',
  services: 'Serviços do agente',
  self_heal: 'Autorreparo do agente',
  anti_tamper: 'Proteção contra adulteração',
  tls_pins: 'Pinos TLS do backend',
  crashes: 'Falhas do agente (pânicos)',
  clock: 'Relógio do host',
  windows_runtime: 'Componentes e coleta do Windows',
  isolation: 'Isolamento de rede (imposição)',
  fim: 'Integridade de arquivos (FIM)',
};

/** The check's name on the device's platform: the mechanism of that system, never the other's. */
export function checkLabel(check: Pick<HealthCheck, 'key' | 'metrics'>, os?: DeviceOs): string {
  if (os) {
    const caps = capabilities(os);
    if (check.key === 'sensor') return caps.sensorCheck;
    if (check.key === 'anti_tamper') {
      return os === 'linux' && check.metrics?.antiTamperMechanism === 'fanotify' ? 'Autoproteção (fanotify)' : caps.selfProtection;
    }
    if (os === 'windows' && check.key === 'responder') return 'Serviço de resposta';
    if (os === 'windows' && check.key === 'services') return 'Serviços do agente (SCM)';
  }
  return CHECK_LABEL[check.key] ?? check.key;
}

/** The backend sends codes; the words live here (docs/features/console.md, "Health model"). */
export const HEALTH_REASON: Record<string, string> = {
  online: 'Online',
  offline: 'Sem contato recente (offline)',
  offline_long: 'Sem contato há mais de 24 horas',
  silenced: 'Sensor silenciado: parou de falar com a plataforma além do limite (veja o alerta SENSOR-SILENCED)',
  never_seen: 'Nunca se conectou',
  not_active: 'Registro não ativo: saúde não avaliada',
  status_recent: 'Status recente',
  status_missing: 'O agente ainda não enviou status',
  status_stale: 'Status desatualizado (mais de 2 horas)',
  sensor_connected: 'Sensor conectado',
  sensor_off: 'Sensor eBPF desligado: sem telemetria de kernel',
  sensor_not_applicable: 'Não se aplica a este sistema (o agente Windows não tem sensor eBPF)',
  sensor_degraded: 'Sensor eBPF em modo degradado: instalado sem ele (--allow-degraded) porque o kernel não tem o mínimo',
  sensor_disconnected: 'Sensor eBPF desconectado',
  sensor_never_connected: 'Sensor eBPF nunca se conectou ao agente',
  sensor_state_unknown: 'Estado do sensor desconhecido',
  sensor_no_programs: 'Nenhum programa eBPF anexado',
  sensor_data_lost: 'O sensor perdeu ou descartou eventos desde o status anterior',
  sensor_alerts_dropped: 'O sensor descartou alertas desde o status anterior (veja o alerta SENSOR-ALERTS-DROPPED)',
  sensor_events_dropped: 'O sensor descartou eventos de telemetria desde o status anterior',
  sensor_alert_backlog: 'Alertas acumulados no host aguardando envio',
  sensor_engine_dropped: 'Eventos não chegaram ao motor de detecção desde o status anterior',
  sensor_process_events_lost: 'Criação ou saída de processos perdida desde o status anterior: a árvore pode ter lacunas',
  sensor_origin_limited: 'O sensor limitou na origem os eventos de um processo ou contêiner ruidoso',
  sensor_telemetry_cut: 'Linhas de telemetria cortadas pelo teto das tabelas ou recusadas pelo agente',
  sensor_loss_unrecorded: 'Perda contada sem o registro de quando aconteceu',
  log_sources_ok: 'Fontes de log ativas',
  log_sources_off: 'Nenhuma fonte de log configurada',
  log_sources_inactive: 'Há fontes de log com falha (inexistentes nesta distribuição e desligadas não contam)',
  log_sources_dropped: 'Linhas de log descartadas',
  datafeed_ok: 'Envio normal',
  datafeed_unreported: 'Não informado pelo agente',
  datafeed_disabled: 'Envio de telemetria desligado: só alertas chegam',
  datafeed_quota_exceeded: 'Cota diária esgotada: só alertas seguem até a virada do dia (UTC)',
  datafeed_dropped: 'Linhas de telemetria descartadas no host',
  datafeed_pruned: 'Linhas antigas podadas do diário local antes de entrar na fila de envio',
  datafeed_backlog: 'Fila de envio acumulada no host',
  datafeed_queue_lost: 'Lotes de telemetria perdidos na fila do host (cota de disco, validade ou corrupção) sem chegar ao servidor',
  policy_applied: 'Política aplicada',
  policy_error: 'Erro ao aplicar a política',
  policy_none_applied: 'Nenhuma política aplicada ainda',
  policy_not_enforced: 'Política recebida e verificada, mas não imposta neste sistema',
  policy_unreported: 'Não informada pelo agente',
  // Onda 4 (agent contract §8.6): the reference's thresholds
  update_ok: 'Verificações de atualização em dia',
  update_unreported: 'Não informada pelo agente',
  update_first_check_pending: 'Aguardando a primeira verificação de atualização',
  update_never_checked: 'Nunca verificou atualizações (mais de 2 h depois do registro)',
  update_never_succeeded: 'Nunca conseguiu ler o catálogo de atualização (registrado há mais de 72 h)',
  update_stale: 'Sem ler o catálogo de atualização há mais de 72 horas',
  update_failures: 'Verificações de atualização com falha',
  update_failing: '4 ou mais verificações de atualização seguidas com falha',
  update_install_failing: 'A instalação da nova versão do agente falhou 3 vezes seguidas',
  // Conteúdo antimalware (K3): canais de feeds que a plataforma publica e o host não instalou
  av_content_ok: 'Canais de conteúdo antimalware instalados',
  av_content_unreported: 'Não informado pelo agente',
  av_feeds_missing:
    'Feeds abertos publicados pela plataforma não estão instalados: o motor roda só com as regras autorais (veja a atualização)',
  av_model_missing:
    'O modelo de ML de PE (model-pe) que o catálogo do anel oferece não está instalado (o scanner declara ABI 4 ou mais)',
  // Agent contract §13.3: the root service sensor-responder runs the response actions
  responder_connected: 'Serviço de resposta conectado: as ações de resposta rodam como root (sensor-responder)',
  responder_unavailable: 'Responder indisponível: as ações de resposta vão falhar neste host',
  responder_binding_mismatch:
    'Vínculo do responder diverge da identidade do agente: rode sensor-responder rebind como root (ou reinstale)',
  responder_in_process: 'Ações de resposta sem privilégio de root (responder não habilitado)',
  responder_unreported: 'Não informado pelo agente',
  responder_state_unknown: 'Estado do serviço de resposta desconhecido',
  // Agent contract §14: hourly integrity against the signed manifest (W4.1a) and the services' restarts (W4.1b)
  integrity_ok: 'Arquivos do agente conferem com o manifesto assinado',
  integrity_deviated: 'Arquivos do agente diferem do manifesto assinado (veja o alerta SENSOR-TAMPER-INTEGRITY)',
  integrity_manifest_error: 'Manifesto assinado ou chave de release ausente ou inválido: a integridade não pode ser conferida',
  integrity_error: 'A verificação de integridade falhou neste host',
  integrity_stale: 'Integridade não conferida há mais de 3 horas (sensor-verify.timer parado?)',
  integrity_pending: 'Aguardando a primeira verificação de integridade',
  integrity_unreported: 'Não informada pelo agente',
  integrity_state_unknown: 'Estado da integridade desconhecido',
  // Audit B4 (Onda 4 round 2)
  integrity_unknown_too_long: 'Sem resultado de integridade com o sensor no ar há mais de 3 horas (verificação parada ou arquivo ilegível)',
  integrity_missing: 'O agente parou de informar a integridade depois de já tê-la informado (autoproteção desligada?)',
  integrity_unknown_manifest: 'O manifesto assinado deste host não é de nenhuma versão publicada nesta plataforma',
  // Agent K5 (docs/contratos/autorreparo-autoprotecao.md): self-heal from the retained signed payload and the
  // kernel anti-tamper of the agent's files and processes
  self_heal_ok: 'Autorreparo ligado; nenhum reparo nas últimas 24 horas',
  self_heal_disabled: 'Autorreparo desligado (política, configuração local ou modo package)',
  self_heal_failed: 'O autorreparo falhou ou não pôde rodar (veja o alerta SENSOR-SELF-HEAL-FAILED)',
  self_heal_recent: 'O agente foi reparado (ou tentou se reparar) nas últimas 24 horas: houve adulteração',
  self_heal_blocked: 'Arquivos do agente adulterados e o autorreparo não rodou (vetado ou acima do teto de 24 horas)',
  self_heal_unreported: 'Não informado por esta versão do agente',
  self_heal_state_unknown: 'Resultado do autorreparo desconhecido',
  anti_tamper_active: 'Proteção ativa no kernel',
  anti_tamper_detect_only: 'Sem mecanismo de bloqueio neste kernel: só detecção (modo auditoria)',
  anti_tamper_unavailable: 'Bloqueio pedido pela política, mas o kernel não tem BPF-LSM nem fanotify: só detecção',
  anti_tamper_error: 'A proteção contra adulteração falhou ao carregar',
  anti_tamper_off: 'Proteção contra adulteração desligada',
  anti_tamper_unreported: 'Não informado por esta versão do agente',
  anti_tamper_state_unknown: 'Estado da proteção contra adulteração desconhecido',
  services_ok: 'Serviços estáveis',
  services_unreported: 'Não informado pelo agente',
  sensor_restart_loop: 'O sensor reiniciou 3 vezes ou mais na última hora (laço de reinício)',
  // Agent contract §17.4: the backend SPKI pins the agent accepts (informational)
  tls_pins_config: 'Pinos da instalação (agentd.json)',
  tls_pins_policy: 'Pinos atualizados pela política',
  tls_pins_rotating: 'Rotação em andamento: o pino antigo ainda é aceito até o handshake com o novo',
  tls_pins_unreported: 'Não informado pelo agente',
  // Agent crash reporting (docs/contratos/crash-reporting.md): panics of earlier runs, reported by the next one
  crash_new: 'O agente entrou em pânico e reiniciou (registro novo desde o status anterior, nas últimas 24 horas)',
  crashes_recorded: 'Há pânicos antigos registrados no host; nenhum novo nas últimas 24 horas',
  no_crashes: 'Nenhum pânico registrado',
  crashes_unreported: 'Não informado por esta versão do agente',
  // The host clock against the platform's, measured on each status (docs/features/windows-agent.md §5a)
  clock_ok: 'Relógio do host acertado com o do servidor',
  clock_behind: 'Relógio do host atrasado: ações assinadas serão recusadas',
  clock_ahead: 'Relógio do host adiantado: ações assinadas que chegarem perto do fim da validade serão recusadas',
  clock_ahead_refused: 'Relógio do host adiantado: ações assinadas serão recusadas',
  clock_unreported: 'Ainda não medido (aguardando o próximo status do agente)',
  windows_runtime_unreported: 'Não informado por esta versão do agente',
  windows_runtime_invalid: 'Diagnóstico do Windows ausente ou incompatível',
  windows_runtime_ok: 'Componentes e coleta em funcionamento (avaliação de runtime)',
  windows_runtime_degraded: 'Coleta ou proteção do Windows em modo degradado; para ver o componente afetado, rode sensor-health.exe como administrador no host (em %ProgramFiles%\\sensor-spl)',
  windows_runtime_failed: 'Falha em componentes, coleta ou diagnóstico do Windows',
  // Windows <isolation> (device_health.isolation_check): the confirmed request against the enforcement
  isolation_unreported: 'Não informado por esta versão do agente',
  isolation_off: 'Sem isolamento pedido',
  isolation_enforced: 'Isolamento imposto pelo agente',
  isolation_degraded: 'Isolamento imposto, mas uma camada falhou (a outra segura)',
  isolation_not_enforced: 'Isolamento pedido, mas o agente NÃO o impõe',
  isolation_release_pending: 'Liberação pedida, mas uma camada ainda bloqueia a rede',
  isolation_mismatch: 'O estado de isolamento do agente diverge do confirmado pela plataforma',
  // Windows Server FIM (agent crate 24, <fim>)
  fim_unreported: 'Não informado por esta versão do agente',
  fim_not_applicable: 'Não se aplica: o FIM só roda em servidores Windows',
  fim_disabled: 'Desligado pela política (ou sem política de integridade)',
  fim_starting: 'Iniciando: linha de base e fontes sendo preparadas',
  fim_active: 'Monitorando arquivos e registro',
  fim_degraded: 'Uma fonte do FIM falhou; as demais continuam (veja o último erro na aba Integridade)',
  fim_upload_backlog: 'Muitas mudanças de integridade aguardando envio no host',
  fim_error: 'O FIM não está monitorando (falha nas fontes ou no banco local)',
  fim_product_type_unknown: 'O agente não conseguiu ler o tipo do Windows (servidor ou estação): o FIM não sabe se deve rodar',
  fim_policy_not_applied: 'Servidor com política de FIM ligada, mas o agente informa FIM desligado, não aplicável ou não informa',
  no_data: 'Sem dados',
};

/** Agent contract §14.2 `<sensorMode reasons>`: the installer's preflight checks that failed. */
export const SENSOR_MODE_REASON: Record<string, string> = {
  kernel_ebpf: 'kernel sem o mínimo do eBPF (4.18 com BPF_SYSCALL/BPF_EVENTS)',
  kernel_btf: 'kernel sem BTF utilizável',
  lockdown: 'lockdown em confidentiality',
};

export function sensorModeReasons(reasons: unknown): string {
  if (!Array.isArray(reasons) || reasons.length === 0) return 'motivo não informado';
  return reasons.map((r) => SENSOR_MODE_REASON[String(r)] ?? String(r)).join(', ');
}

/** The same codes in the Windows agent's words (no systemd, sensor-responder, sensor-verify.timer or BPF-LSM). */
const WINDOWS_REASON: Record<string, string> = {
  sensor_not_applicable: 'Não se aplica: o agente Windows coleta pelo ETW, sem sensor eBPF',
  responder_connected: 'Serviço de resposta conectado',
  responder_in_process: 'Ações de resposta sem o serviço privilegiado',
  integrity_stale: 'Integridade não conferida há mais de 3 horas (verificação periódica parada?)',
  integrity_unknown_too_long: 'Sem resultado de integridade com o agente no ar há mais de 3 horas',
  self_heal_disabled: 'Autorreparo desligado (política ou configuração local)',
  anti_tamper_active: 'Autoproteção ativa (driver)',
  anti_tamper_detect_only: 'Sem o driver de autoproteção: só detecção (modo auditoria)',
  anti_tamper_unavailable: 'Bloqueio pedido pela política, mas o driver de autoproteção não está disponível: só detecção',
  sensor_restart_loop: 'O agente reiniciou 3 vezes ou mais na última hora (laço de reinício)',
};

export function reasonText(code: string, os?: DeviceOs): string {
  if (os === 'windows' && WINDOWS_REASON[code]) return WINDOWS_REASON[code];
  return HEALTH_REASON[code] ?? code;
}

/** The clock codes with the measured difference (the check's `clockSkewSeconds`: host minus platform, in s). */
export function clockText(code: string, skew: unknown, limit: unknown): string | null {
  if (typeof skew !== 'number') return null;
  const tolerance = typeof limit === 'number' ? limit : 120;
  const n = formatNumber(Math.abs(skew));
  if (code === 'clock_behind') return `Relógio do host atrasado ${n} s: ações assinadas serão recusadas`;
  if (code === 'clock_ahead_refused') return `Relógio do host adiantado ${n} s: ações assinadas serão recusadas`;
  if (code === 'clock_ahead')
    return (
      `Relógio do host adiantado ${n} s: ações assinadas que chegarem com menos de ` +
      `${formatNumber(Math.abs(skew) - tolerance)} s de validade serão recusadas`
    );
  return null;
}

function codeText(check: HealthCheck, code: string, os?: DeviceOs): string {
  if (code === 'sensor_degraded') return `Sensor em modo degradado: ${sensorModeReasons(check.metrics?.sensorModeReasons)}`;
  if (check.key === 'clock') {
    const text = clockText(code, check.metrics?.clockSkewSeconds, check.metrics?.clockSkewLimitSeconds);
    if (text) return text;
  }
  return reasonText(code, os);
}

export function HealthBadge({
  health,
  compact,
  os,
}: {
  health: HealthSummary | null | undefined;
  compact?: boolean;
  os?: DeviceOs;
}) {
  const state: HealthState = health?.state ?? 'unknown';
  const reasons = (health?.reasons ?? []).map((c) => reasonText(c, os));
  return (
    <span className={`health health-${state}`} title={reasons.join('\n') || undefined}>
      <span className="health-dot" aria-hidden="true" />
      {HEALTH_LABEL[state]}
      {!compact && reasons.length > 0 ? <span className="health-reason">{reasons[0]}</span> : null}
    </span>
  );
}

const METRIC_LABEL: Record<string, string> = {
  last_seen_at: 'Visto por último',
  silenced_since: 'Silenciado desde',
  silenced_kind: 'Tipo de dispositivo',
  seconds_since: 'Segundos sem contato',
  device_state: 'Estado do registro',
  last_status_at: 'Último status',
  agent_time: 'Hora informada pelo agente',
  state: 'Estado do sensor',
  programsLoaded: 'Programas carregados',
  programsAttached: 'Programas anexados',
  lostSamples: 'Amostras perdidas',
  decodeErrors: 'Erros de decodificação',
  rulesLoaded: 'Regras carregadas',
  uptimeSeconds: 'Tempo ligado (s)',
  alertsReceived: 'Alertas recebidos',
  alertsPendingInJournal: 'Alertas aguardando envio',
  exportDropped: 'Descartes na exportação (soma, desde o início do sensor)',
  alertsDropped: 'Alertas descartados (desde o início do sensor)',
  alertsDroppedHigh: 'Alertas HIGH/CRITICAL descartados (desde o início do sensor)',
  eventsDroppedRate: 'Eventos descartados pelo teto por segundo',
  eventsDroppedQueue: 'Eventos descartados com a fila cheia',
  eventsDroppedDisconnected: 'Eventos descartados com o agente fora',
  windowAlertsDropped: 'Alertas descartados desde o status anterior',
  windowAlertsDroppedHigh: 'Alertas HIGH/CRITICAL descartados desde o status anterior',
  windowEventsDropped: 'Eventos descartados desde o status anterior',
  windowExportDropped: 'Descartes na exportação desde o status anterior',
  windowLostSamples: 'Amostras perdidas desde o status anterior',
  windowEngineDropped: 'Eventos que não chegaram ao motor desde o status anterior',
  windowProcessLost: 'Eventos de processo perdidos desde o status anterior',
  windowOriginLimited: 'Eventos limitados na origem desde o status anterior',
  windowTelemetryCut: 'Linhas cortadas ou recusadas desde o status anterior',
  windowGapsEvicted: 'Perdas sem registro de quando desde o status anterior',
  windowSince: 'Status anterior',
  sensorRestarted: 'Sensor reiniciou desde o status anterior',
  sources: 'Fontes',
  active: 'Ativas',
  missing: 'Inexistentes nesta distribuição',
  disabled: 'Desligadas',
  inactive: 'Com falha',
  linesRead: 'Linhas lidas',
  eventsEmitted: 'Eventos gerados',
  dropped: 'Descartadas',
  windowDropped: 'Linhas descartadas desde o status anterior',
  parseErrors: 'Erros de leitura',
  enabled: 'Ligado',
  dailyLimitBytes: 'Cota diária',
  telemetryLimitBytes: 'Cota de telemetria',
  usedBytes: 'Usado hoje',
  dailyDataLimitExceeded: 'Cota esgotada',
  pendingBatches: 'Lotes pendentes',
  bufferedRows: 'Linhas em buffer',
  droppedRows: 'Linhas descartadas',
  rowsLostPruned: 'Linhas podadas do diário local',
  queueLostBatches: 'Lotes perdidos na fila',
  queueLostItems: 'Itens perdidos na fila',
  queueDropsTtl: 'Lotes vencidos (validade)',
  queueDropsQuota: 'Lotes descartados (cota de disco)',
  queueDropsCorrupt: 'Lotes ilegíveis (corrompidos)',
  queueDropsTooLarge: 'Itens grandes demais',
  revApplied: 'Revisão aplicada',
  revAvailable: 'Revisão disponível',
  lastCheck: 'Última verificação',
  rollbacks: 'Rollbacks',
  hasError: 'Erro na aplicação',
  lastResult: 'Resultado',
  lastSuccess: 'Última leitura do catálogo',
  failStreak: 'Verificações seguidas com falha',
  installFailStreak: 'Instalações seguidas com falha',
  productMode: 'Atualização da versão',
  responderMode: 'Onde as ações de resposta rodam',
  responderState: 'Última conversa com o serviço',
  integrityState: 'Resultado',
  checkedAt: 'Última verificação de integridade',
  deviations: 'Arquivos divergentes',
  manifestVersion: 'Versão do manifesto assinado',
  integrityError: 'Erro',
  selfHealEnabled: 'Autorreparo ligado',
  selfHealResult: 'Última decisão do autorreparo',
  selfHealLast: 'Última tentativa de reparo',
  selfHealCount24h: 'Tentativas nas últimas 24 horas',
  selfHealMax24h: 'Máximo em 24 horas',
  antiTamperMode: 'Modo',
  antiTamperMechanism: 'Mecanismo',
  antiTamperState: 'Estado',
  antiTamperDenied24h: 'Operações negadas nas últimas 24 horas',
  antiTamperAudited24h: 'Operações registradas (auditoria) nas últimas 24 horas',
  sensorRestarts: 'Reinícios do sensor na última hora',
  sensorPlannedRestarts: 'Reinícios planejados na última hora (informativo: sensores de conteúdo pedidos pela política)',
  lastSensorDown: 'Última queda do sensor',
  lastDownReason: 'Motivo da última queda',
  tlsPinsSource: 'Origem dos pinos',
  tlsPinsActive: 'Pinos aceitos',
  tlsPinsRetiring: 'Pinos para sair',
  tlsPinsPolicyRev: 'Revisão da política',
  clockSkewSeconds: 'Diferença do relógio do host (s; positivo = adiantado, negativo = atrasado)',
  clockSkewLimitSeconds: 'Tolerância do agente para ações assinadas (s)',
  agentClockSkewSeconds: 'Diferença medida pelo próprio agente (s; informativa, não decide)',
  enforcedKinds: 'Tipos impostos pelo agente',
  storedKinds: 'Tipos verificados e guardados',
  notEnforcedKinds: 'Tipos não impostos neste sistema',
  coverage: 'Escopo da avaliação',
  sensorModeReasons: 'Motivos do modo degradado',
  sensorModeSince: 'Em modo degradado desde',
  crashCount: 'Pânicos registrados no host (os 20 mais novos)',
  lastCrashAt: 'Último pânico',
  crashComponent: 'Binário',
  crashVersion: 'Versão',
  crashLocation: 'Local no código',
  newCrashAt: 'Pânico novo visto pela plataforma em',
  runtimeCheckedAt: 'Último diagnóstico no host',
  // Windows <isolation> (device_health.isolation_check)
  isolationState: 'Estado informado pelo agente',
  isolationRequested: 'Pedido pelo agente',
  isolationEnforced: 'Imposto',
  isolationBackend: 'Camada que impõe',
  isolationLayer: 'Camada principal escolhida',
  isolationWfpUser: 'Filtros WFP do agente',
  isolationDegraded: 'Degradado',
  isolationWfp: 'Driver WFP',
  isolationExpiresAt: 'Liberação automática em',
  isolationLeaseExpiresAt: 'Concessão do WFP vence em',
  isolationLastChange: 'Última mudança',
  isolationError: 'Erro',
  isolationPlatformState: 'Estado confirmado pela plataforma',
  isolationSeq: 'Sequência do agente',
  isolationPolicyRejected: 'Exceções da política recusadas',
  isolationMismatchReports: 'Status seguidos com divergência',
  // Windows Server FIM (device_health.fim_check)
  fimState: 'Estado do FIM',
  fimSources: 'Fontes',
  fimLastEventAt: 'Última mudança registrada',
  fimLastError: 'Último erro',
  fimVolumes: 'Volumes',
  fimFileRules: 'Regras de arquivo',
  fimRegistryRules: 'Regras de registro',
  fimRegistryWatches: 'Chaves observadas',
  fimRecorded: 'Mudanças gravadas',
  fimUploaded: 'Mudanças enviadas',
  fimPending: 'Mudanças aguardando envio',
  fimSuppressed: 'Mudanças suprimidas',
  fimDropped: 'Mudanças descartadas',
  fimRescans: 'Reconferências',
};

const TLS_PINS_SOURCE_LABEL: Record<string, string> = {
  config: 'Instalação (agentd.json)',
  policy: 'Política',
};

const INTEGRITY_STATE_LABEL: Record<string, string> = {
  ok: 'Íntegro',
  deviated: 'Divergente',
  error: 'Erro na verificação',
  unknown: 'Ainda não verificado',
};

/** Agent K5 §1.2: the decision of the root sensor-repair. */
export const SELF_HEAL_RESULT_LABEL: Record<string, string> = {
  none: 'Nenhuma ainda',
  not_needed: 'Sem desvio: nada a reparar',
  healed: 'Reparado',
  failed: 'Reparo falhou',
  payload_invalid: 'Pacote retido inválido',
  no_payload: 'Sem pacote retido',
  interrupted: 'Reparo interrompido',
  vetoed_package: 'Vetado (atualização pelo gerenciador de pacotes)',
  vetoed_local: 'Vetado pela configuração local',
  vetoed_policy: 'Vetado pela política',
  rate_limited: 'Acima do teto de 24 horas',
};

const ANTI_TAMPER_LABEL: Record<string, string> = {
  off: 'Desligada',
  audit: 'Auditoria (só alerta)',
  enforce: 'Bloqueio',
  bpf_lsm: 'BPF-LSM',
  fanotify: 'fanotify (só escrita)',
  none: 'Nenhum',
  active: 'Ativa',
  unavailable: 'Indisponível',
  error: 'Erro',
};

/** Why the Windows agent's service went down, as the Service Control Manager says. */
const WINDOWS_DOWN_REASON_LABEL: Record<string, string> = {
  stopped: 'Parado (Gerenciador de Serviços)',
  'start-limit-hit': 'O Gerenciador de Serviços desistiu de reiniciar',
};

/** Agent contract §14.4: why the sensor went down, as the agent read it from systemd. */
export const DOWN_REASON_LABEL: Record<string, string> = {
  stopped: 'Parado (systemctl stop)',
  killed: 'Morto por sinal',
  failed: 'Falhou',
  'start-limit-hit': 'O systemd desistiu de reiniciar',
  unresponsive: 'Travado (sem resposta)',
  reexec_failed: 'O reinício planejado não voltou (re-exec falhou)',
  exec_failed: 'Não conseguiu executar o binário do sensor',
  spawn_failed: 'O systemd não conseguiu iniciar o sensor',
  unknown: 'Desconhecido',
};

/** Windows ``<isolation backend>`` (the same words as the device's isolation banner). */
const ISOLATION_BACKEND_TEXT: Record<string, string> = {
  'wfp+com': 'driver WFP + Firewall do Windows',
  wfp: 'driver WFP',
  'wfpu+com': 'filtros WFP do agente + Firewall do Windows',
  wfpu: 'filtros WFP do agente',
  com: 'Firewall do Windows',
  none: 'nenhuma camada',
};

/** Windows ``<isolation layer>``: the strongest layer the agent selected (kernel driver first, then its own
 * user-mode WFP filters, then the Windows Firewall alone). */
const ISOLATION_LAYER_TEXT: Record<string, string> = {
  kernel: 'driver de kernel (WFP)',
  'wfp-user': 'filtros WFP em modo usuário (sem driver)',
  firewall: 'Firewall do Windows',
  none: 'nenhuma',
};

/** Windows ``<isolation wfpUser>``: the state of the agent's user-mode WFP filters. */
const ISOLATION_WFP_USER_TEXT: Record<string, string> = {
  enforced: 'Aplicados',
  kernel_active: 'Não usados: o driver de kernel está ativo',
  wfpu_unavailable: 'Indisponíveis (serviço BFE parado ou acesso negado)',
  wfpu_failed: 'Falharam ao aplicar',
  idle: 'Sem isolamento em curso',
};

const RESPONDER_MODE_LABEL: Record<string, string> = {
  responder: 'sensor-responder (root)',
  in_process: 'No agente, sem root (in_process)',
};

const RESPONDER_STATE_LABEL: Record<string, string> = {
  connected: 'Conectado',
  unavailable: 'Indisponível',
  binding_mismatch: 'Vínculo divergente da identidade do agente',
};

function metricValue(key: string, value: unknown, os?: DeviceOs) {
  if (value === null || value === undefined || value === '') return <span className="muted">—</span>;
  if (typeof value === 'boolean') return value ? 'Sim' : 'Não';
  if (key === 'sensorModeReasons') return sensorModeReasons(value);
  if (Array.isArray(value)) return value.length ? value.join(', ') : <span className="muted">nenhum</span>;
  if (key.endsWith('_at') || key === 'silenced_since' || key === 'agent_time' || key === 'windowSince') return <Time value={value as string} />;
  if (key === 'silenced_kind') return value === 'server' ? 'Servidor' : value === 'workstation' ? 'Estação de trabalho' : String(value);
  if (
    [
      'lastCheck',
      'lastSuccess',
      'checkedAt',
      'lastSensorDown',
      'runtimeCheckedAt',
      'lastCrashAt',
      'newCrashAt',
      'sensorModeSince',
      'selfHealLast',
      'isolationExpiresAt',
      'isolationLeaseExpiresAt',
      'fimLastEventAt',
    ].includes(key) &&
    typeof value === 'number'
  )
    return <Time value={value} />;
  if (key.endsWith('Bytes') && typeof value === 'number') return formatBytes(value);
  if (typeof value === 'number') return formatNumber(value);
  if (key.startsWith('rev') || key === 'tlsPinsPolicyRev') return <Mono>{String(value)}</Mono>;
  if (key === 'tlsPinsSource') return TLS_PINS_SOURCE_LABEL[String(value)] ?? String(value);
  if (key === 'responderMode') return RESPONDER_MODE_LABEL[String(value)] ?? String(value);
  if (key === 'responderState') return RESPONDER_STATE_LABEL[String(value)] ?? String(value);
  if (key === 'integrityState') return INTEGRITY_STATE_LABEL[String(value)] ?? String(value);
  if (key === 'lastDownReason')
    return (os === 'windows' ? WINDOWS_DOWN_REASON_LABEL[String(value)] : undefined) ?? DOWN_REASON_LABEL[String(value)] ?? String(value);
  if (key === 'isolationBackend') return ISOLATION_BACKEND_TEXT[String(value)] ?? String(value);
  if (key === 'isolationLayer') return ISOLATION_LAYER_TEXT[String(value)] ?? String(value);
  if (key === 'isolationWfpUser') return ISOLATION_WFP_USER_TEXT[String(value)] ?? String(value);
  if (key === 'selfHealEnabled') return value === 'true' ? 'Sim' : value === 'false' ? 'Não' : String(value);
  if (key === 'selfHealResult') return SELF_HEAL_RESULT_LABEL[String(value)] ?? String(value);
  if (['antiTamperMode', 'antiTamperMechanism', 'antiTamperState'].includes(key))
    return ANTI_TAMPER_LABEL[String(value)] ?? String(value);
  if (['manifestVersion', 'crashVersion', 'crashLocation'].includes(key)) return <Mono>{String(value)}</Mono>;
  return String(value);
}

function CheckRow({ check, os, foldMetrics }: { check: HealthCheck; os?: DeviceOs; foldMetrics: boolean }) {
  const metrics = Object.entries(check.metrics ?? {});
  // One line per check; what the agent reported (metrics) folds away unless the check needs attention.
  const attention = check.state === 'warning' || check.state === 'bad';
  return (
    <li className={`check-row check-${check.state}`}>
      <div className="check-head">
        <span className="health-dot" aria-hidden="true" />
        <strong>{checkLabel(check, os)}</strong>
        <span className="check-state">{CHECK_STATE_LABEL[check.state] ?? check.state}</span>
      </div>
      <ul className="check-codes">
        {check.codes.map((c) => (
          <li key={c}>{codeText(check, c, os)}</li>
        ))}
      </ul>
      {metrics.length > 0 ? (
        <details className="check-more" open={!foldMetrics && attention}>
          <summary>Métricas do agente</summary>
          <dl className="check-metrics">
            {metrics.map(([k, v]) => (
              <div key={k}>
                <dt>{METRIC_LABEL[k] ?? k}</dt>
                <dd>{metricValue(k, v, os)}</dd>
              </div>
            ))}
          </dl>
        </details>
      ) : null}
    </li>
  );
}

/** Every check of the health model with the numbers the agent reported. With the device's platform, only the
 *  checks of that system (lib/deviceOs.ts `checkApplies`): no eBPF sensor on Windows, no Windows FIM on Linux. */
export function HealthBreakdown({ health, os, prioritize = false }: { health: HealthSummary | null | undefined; os?: DeviceOs; prioritize?: boolean }) {
  const checks = os ? relevantChecks(health?.checks, os) : (health?.checks ?? []);
  if (checks.length === 0) return <p className="muted">Sem detalhes de saúde para este dispositivo.</p>;
  const list = (rows: HealthCheck[], label: string) => (
    <ul className="check-list" aria-label={label}>{rows.map((check) => <CheckRow key={check.key} check={check} os={os} foldMetrics={prioritize} />)}</ul>
  );
  if (!prioritize) return list(checks, 'Verificações de saúde');

  const attention = checks.filter(({ state }) => state === 'bad' || state === 'warning');
  const rest = checks.filter(({ state }) => state !== 'bad' && state !== 'warning');
  return <>
    {attention.length ? list(attention, 'Verificações de saúde que exigem atenção') : null}
    {rest.length ? <details className="details health-other-checks">
      <summary>{attention.length ? 'Demais verificações' : 'Verificações de saúde'} ({rest.length})</summary>
      {list(rest, 'Demais verificações de saúde')}
    </details> : null}
  </>;
}

// ------------------------------------------------------------------ responder (agent contract §13.3)

export type ResponderIssue = 'unavailable' | 'binding_mismatch' | 'in_process';

/** What the device's health says about the root service that runs the response actions (sensor-responder):
 *  the list's reasons or the detail's `responder` check. Null when it is fine or the agent does not report it. */
export function responderIssue(health: HealthSummary | null | undefined): ResponderIssue | null {
  const check = health?.checks?.find((c) => c.key === 'responder');
  const codes = [...(health?.reasons ?? []), ...(check?.codes ?? [])];
  if (codes.includes('responder_unavailable')) return 'unavailable';
  if (codes.includes('responder_binding_mismatch')) return 'binding_mismatch';
  if (codes.includes('responder_in_process')) return 'in_process';
  return null;
}

export const RESPONDER_UNAVAILABLE_TEXT = 'As ações de resposta vão falhar neste host: responder indisponível.';
export const RESPONDER_BINDING_TEXT = 'As ações de resposta vão falhar neste host: vínculo do responder diverge da identidade do agente.';

const RESPONDER_BADGE: Partial<Record<ResponderIssue, [label: string, title: string]>> = {
  unavailable: ['responder indisponível', RESPONDER_UNAVAILABLE_TEXT],
  binding_mismatch: ['vínculo do responder divergente', RESPONDER_BINDING_TEXT],
};

/** Short form for a table row (the Live Response device picker): only when the actions will fail. */
export function ResponderBadge({ health }: { health: HealthSummary | null | undefined }) {
  const issue = responderIssue(health);
  const badge = issue ? RESPONDER_BADGE[issue] : undefined;
  if (!badge) return null;
  return (
    <>
      {' '}
      <Badge tone="warning" title={badge[1]}>
        {badge[0]}
      </Badge>
    </>
  );
}

const VIA_RESPONDER =
  'O terminal do Live Response, a LiveQuery e a coleta de arquivos e comandos rodam no serviço sensor-responder (root). ' +
  'Isolamento, antivírus e atualização não dependem dele.';

/** A notice, never a block: the console still creates the action and the agent fails it with a clear message.
 *  Linux only: the Windows agent has no sensor-responder (lib/deviceOs.ts `responderService`). */
export function ResponderNotice({ health, os }: { health: HealthSummary | null | undefined; os?: DeviceOs }) {
  if (os && !capabilities(os).responderService) return null;
  const issue = responderIssue(health);
  if (issue === 'unavailable') {
    return (
      <div className="state state-warning" role="status">
        <strong>{RESPONDER_UNAVAILABLE_TEXT}</strong> O agente não alcançou o serviço no último status. {VIA_RESPONDER}
      </div>
    );
  }
  if (issue === 'binding_mismatch') {
    return (
      <div className="state state-warning" role="status">
        <strong>{RESPONDER_BINDING_TEXT}</strong> O responder recusa as ações até um root rodar{' '}
        <Mono>sensor-responder rebind</Mono> no host (ou reinstalar o agente: o instalador faz isso). {VIA_RESPONDER}
      </div>
    );
  }
  if (issue === 'in_process') {
    return (
      <div className="state state-info" role="status">
        As ações de resposta rodam sem privilégio de root neste host (responder não habilitado: modo{' '}
        <Mono>in_process</Mono>): o terminal e a coleta não alcançam o que só o root lê ou altera.
      </div>
    );
  }
  return null;
}

// ------------------------------------------------------------------ host clock

const CLOCK_BAD = ['clock_behind', 'clock_ahead_refused'];

/** The device's clock check when it says signed actions will (or may) be refused: the detail's `clock` check
 *  (with the measured difference), or the list's reasons (codes only). Null otherwise. */
export function clockIssue(health: HealthSummary | null | undefined): HealthCheck | null {
  const check = health?.checks?.find((c) => c.key === 'clock');
  if (check) return check.state === 'bad' || check.state === 'warning' ? check : null;
  const codes = (health?.reasons ?? []).filter((c) => c.startsWith('clock_') && c !== 'clock_ok');
  if (codes.length === 0) return null;
  return { key: 'clock', state: codes.some((c) => CLOCK_BAD.includes(c)) ? 'bad' : 'warning', codes, metrics: {} };
}

/** A notice, never a block (like the responder's): the agent refuses the action and reports it. */
export function ClockNotice({ health, os }: { health: HealthSummary | null | undefined; os?: DeviceOs }) {
  const check = clockIssue(health);
  if (!check) return null;
  const text = check.codes.map((c) => codeText(check, c, os)).join('. ');
  const limit = typeof check.metrics?.clockSkewLimitSeconds === 'number' ? check.metrics.clockSkewLimitSeconds : 120;
  const fix = os ? capabilities(os).clockFix : 'NTP / serviço de horário do Windows';
  return (
    <div className={`state ${check.state === 'bad' ? 'state-error' : 'state-warning'}`} role="status">
      <strong>{text}.</strong> Acerte o relógio do host ({fix}): o agente aceita no máximo{' '}
      {formatNumber(limit)} s de diferença.
    </div>
  );
}
