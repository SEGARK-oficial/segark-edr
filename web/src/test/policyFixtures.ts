import type {
  FieldMeta,
  PackQuery,
  PolicyContent,
  PolicyDetail,
  PolicySummary,
  PolicyType,
  PolicyTypeMeta,
  PolicyTypesResponse,
  PolicyVersion,
  ScheduledQueryCatalog,
} from '../api/policies';

export const ME = '11111111-1111-4111-8111-111111111111';
export const OTHER = '22222222-2222-4222-8222-222222222222';
export const THIRD = '33333333-3333-4333-8333-333333333333';

const WEEKDAYS = [
  ['sunday', 'Dom'],
  ['monday', 'Seg'],
  ['tuesday', 'Ter'],
  ['wednesday', 'Qua'],
  ['thursday', 'Qui'],
  ['friday', 'Sex'],
  ['saturday', 'Sáb'],
].map(([value, label]) => ({ value, label }));

function f(path: string[], label: string, type: FieldMeta['type'], recommended: unknown, extra: Partial<FieldMeta> = {}): FieldMeta {
  return { path, label, help: `Ajuda: ${label}.`, type, recommended, advisory: false, risky: false, requires: [], ...extra };
}

const DEFAULT_PATHS = ['/etc/', '/bin/', '/usr/bin/', '/root/', '/home/*/.ssh/'];

export const TABLES = {
  process_events: { enabled: true, datafeed: true, max_rate_per_sec: 200 },
  file_events: { enabled: true, datafeed: true, max_rate_per_sec: 200, window_secs: 10, paths: DEFAULT_PATHS },
  network_connections: { enabled: true, datafeed: true, max_rate_per_sec: 200, window_secs: 30 },
  dns_events: { enabled: true, datafeed: true, max_rate_per_sec: 200, window_secs: 10 },
  account_events: { enabled: true, datafeed: true, max_rate_per_sec: 50 },
  security_policy_events: { enabled: true, datafeed: true, max_rate_per_sec: 50 },
  container_events: { enabled: true, datafeed: true, max_rate_per_sec: 50 },
};

/** The `ransomguard` chunk the backend stores by default (agent contract ransomguard.md §1): off, every field explicit. */
export const RANSOMGUARD_OFF = {
  v: 1,
  mode: 'off',
  rollback: true,
  windows: { short_files: 5, short_secs: 90, long_files: 50, long_hours: 24 },
  backup: { max_file_mb: 512, ttl_min: 30, quota_permille: 50, quota_max_gb: 20, memory_mb: 256, preventive_snapshot: false },
  exclusions: { path_prefixes: [], allow_thumbprints: [] },
  canary_dirs: [],
  remote: { enabled: true, block_ip: true, drop_session: true, block_ttl_min: 1440, never_block: [] },
};

const DC_DEFAULTS = {
  removable_storage: 'allow',
  optical: 'allow',
  portable_devices: 'allow',
  bluetooth: 'allow',
  wireless_network: 'allow',
};

export const RECOMMENDED: Record<PolicyType, PolicyContent> = {
  threat_protection: {
    flags: {
      'onaccess.enabled': true,
      'onaccess.block': true,
      'onaccess.process_termination': true,
      'response.kill_enabled': true,
      'response.kill_enforce': true,
      'isolation.auto_enabled': false,
      'windows.quarantine.auto': true,
    },
    antimalware: {
      v: 1,
      scheduled: {
        enabled: false,
        name: 'scheduled',
        days: ['saturday'],
        time: '02:00',
        paths: ['/'],
        exclusions: [],
        scan_archives: false,
        detect_puas: false,
      },
      on_demand_exclusions: [],
      pua: { enabled: true, approved: [] },
    },
    reputation: {
      v: 1,
      lookup: { enabled: true, timeout_ms: 10000, max_lookups_per_sec: 50, cache_entries: 10000 },
      intel_prevention: true,
    },
    updating: { schema: 1, product: { mode: 'auto', days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], time: '03:00' } },
    ransomguard: RANSOMGUARD_OFF,
  },
  data_collection: {
    flags: {
      'telemetry.tables.file_events': true,
      'telemetry.tables.network_connections': true,
      'telemetry.tables.dns_events': true,
    },
    collection: { v: 1, tables: TABLES },
    scheduled_queries: { mode: 'agent_default', overrides: {}, custom: [] },
  },
  exclusions: {
    allowlists: {
      v: 1,
      onaccess_path_exclusions: [],
      sha256_allow: [],
      path_allow: [],
      collection_exclusions: { processes: [], paths: [] },
    },
  },
  isolation: { isolation_exceptions: { v: 1, exclusions: [] } },
  file_integrity: {
    fim: {
      v: 1,
      enabled: false,
      default_rules: true,
      include: [],
      exclude: [],
      limits: { max_events_per_sec: 100, hash_max_bytes: 33554432, store_max_records: 100000 },
    },
  },
  device_control: {
    device_control: {
      v: 2,
      mode: 'audit',
      defaults: DC_DEFAULTS,
      exceptions: [],
      notify_user: true,
      portable_read_only_fallback: 'audit',
    },
  },
  firewall: {
    firewall_rules: { v: 1, mode: 'audit', inbound_default: 'allow', outbound_default: 'allow', rules: [] },
  },
  disk_encryption: {
    disk_encryption: { v: 1, mode: 'off', os_volume: { require: false, protector: 'tpm' } },
  },
  network_block: {
    network_block: {
      v: 1,
      mode: 'off',
      entries: [],
      never_block: [],
      dynamic: { mode: 'off', default_ttl_secs: 3600, max_ttl_secs: 86400, max_entries: 1024, max_per_minute: 60 },
    },
  },
};

const TABLE_META = [
  ['process_events', 'Execuções de processo', false, 200, null, 'always'],
  ['file_events', 'Atividade de arquivos', true, 200, 10, 'true'],
  ['network_connections', 'Conexões de rede', true, 200, 30, 'true'],
  ['dns_events', 'Consultas DNS', true, 200, 10, 'true'],
  ['account_events', 'Contas', false, 50, null, 'always'],
  ['security_policy_events', 'SELinux/AppArmor', false, 50, null, 'always'],
  ['container_events', 'Containers', false, 50, null, 'always'],
] as const;

export function typesFixture(): PolicyTypesResponse {
  const tp: PolicyTypeMeta = {
    type: 'threat_protection',
    label: 'Proteção contra ameaças',
    description: 'Varredura em tempo real e resposta.',
    chunks: ['feature_flags', 'antimalware', 'av_reputation'],
    recommended: RECOMMENDED.threat_protection,
    sections: [
      {
        id: 'onaccess',
        label: 'Varredura em tempo real (on-access)',
        help: 'Arquivos examinados ao abrir e executar.',
        fields: [
          f(['flags', 'onaccess.enabled'], 'Varredura em tempo real', 'bool', true, { locked: true, requires: ['onaccess'] }),
          f(['flags', 'onaccess.block'], 'Bloquear arquivos maliciosos no acesso', 'bool', true, {
            advisory: true,
            risky: true,
            risky_note: 'Muda o que o agente faz com arquivos.',
            requires: ['onaccess', 'av'],
          }),
          f(['flags', 'onaccess.process_termination'], 'Encerrar processos maliciosos', 'bool', true, { advisory: true, risky: true }),
          f(['flags', 'windows.quarantine.auto'], 'Windows: quarentena automática', 'bool', true, {
            advisory: true,
            risky: true,
            platforms: ['windows'],
          }),
        ],
        platforms: ['linux', 'windows'],
      },
      {
        id: 'runtime',
        label: 'Resposta em tempo de execução',
        help: '',
        fields: [
          f(['flags', 'response.kill_enabled'], 'Executar as ações de encerramento das regras', 'bool', true, {
            advisory: true,
            risky: true,
            requires: ['sensor'],
            platforms: ['linux'],
          }),
          f(['flags', 'response.kill_enforce'], 'Encerrar de verdade (desligado = auditoria)', 'bool', true, {
            advisory: true,
            risky: true,
            requires: ['sensor'],
            depends_on: { path: ['flags', 'response.kill_enabled'], value: true },
          }),
          f(['flags', 'isolation.auto_enabled'], 'Isolamento automático', 'bool', false, {
            advisory: true,
            risky: true,
            no_effect: 'Sem efeito nesta versão do agente.',
          }),
        ],
      },
      {
        id: 'scheduled',
        label: 'Varredura agendada',
        help: '',
        fields: [
          f(['antimalware', 'scheduled', 'enabled'], 'Varredura agendada ligada', 'bool', false, { requires: ['av'] }),
          f(['antimalware', 'scheduled', 'days'], 'Dias da varredura', 'weekdays', ['saturday'], {
            options: WEEKDAYS,
            depends_on: { path: ['antimalware', 'scheduled', 'enabled'], value: true },
          }),
          f(['antimalware', 'scheduled', 'time'], 'Horário (hora local do host)', 'time', '02:00'),
          f(['antimalware', 'scheduled', 'paths'], 'Caminhos examinados', 'path_list', ['/'], { max_items: 256 }),
          f(['antimalware', 'scheduled', 'exclusions'], 'Exclusões da varredura agendada', 'path_list', [], { max_items: 256 }),
          f(['antimalware', 'scheduled', 'scan_archives'], 'Examinar arquivos compactados', 'bool', false),
          f(['antimalware', 'scheduled', 'detect_puas'], 'Detectar PUA na varredura', 'bool', false),
        ],
      },
      {
        id: 'pua',
        label: 'Aplicativos potencialmente indesejados (PUA)',
        help: '',
        fields: [
          f(['antimalware', 'pua', 'enabled'], 'Detectar PUA', 'bool', true, { advisory: true }),
          f(['antimalware', 'pua', 'approved'], 'PUA autorizados (nome exato)', 'string_list', [], { max_items: 256 }),
        ],
      },
      {
        id: 'on_demand',
        label: 'Varredura sob demanda',
        help: '',
        fields: [f(['antimalware', 'on_demand_exclusions'], 'Exclusões da varredura sob demanda', 'path_list', [], { max_items: 256 })],
      },
      {
        id: 'reputation',
        label: 'Reputação na nuvem',
        help: 'Só o SHA-256 dos arquivos sai do host.',
        fields: [
          f(['reputation', 'lookup', 'enabled'], 'Consultar a reputação dos arquivos na nuvem', 'bool', true, {
            advisory: true,
            requires: ['onaccess', 'av'],
          }),
          f(['reputation', 'lookup', 'timeout_ms'], 'Prazo de cada consulta', 'int', 10000, {
            min: 1000,
            max: 10000,
            unit: 'ms',
            depends_on: { path: ['reputation', 'lookup', 'enabled'], value: true },
          }),
          f(['reputation', 'lookup', 'max_lookups_per_sec'], 'Máximo de consultas por segundo', 'int', 50, {
            min: 1,
            max: 1000,
            unit: 'consultas/s',
            depends_on: { path: ['reputation', 'lookup', 'enabled'], value: true },
          }),
          f(['reputation', 'lookup', 'cache_entries'], 'Hashes guardados no cache do agente', 'int', 10000, {
            min: 0,
            max: 100000,
            unit: 'hashes',
            depends_on: { path: ['reputation', 'lookup', 'enabled'], value: true },
          }),
          f(['reputation', 'intel_prevention'], 'Aplicar a inteligência da SEGARK na prevenção', 'bool', true, {
            advisory: true,
            risky: true,
            risky_note: 'Muda o que o agente faz nos dispositivos.',
            absent: false,
            requires: ['onaccess', 'av'],
            depends_on: { path: ['reputation', 'lookup', 'enabled'], value: true },
          }),
        ],
      },
      {
        id: 'updating',
        label: 'Atualização do agente',
        help: 'O conteúdo antimalware é atualizado em toda verificação.',
        fields: [
          f(['updating', 'product', 'mode'], 'Atualização da versão do agente', 'enum', 'auto', {
            advisory: true,
            options: [
              { value: 'auto', label: 'Automática' },
              { value: 'scheduled', label: 'Agendada' },
              { value: 'paused', label: 'Pausada' },
            ],
          }),
          f(['updating', 'product', 'days'], 'Dias da semana', 'weekdays', ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], {
            options: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'].map((value, i) => ({
              value,
              label: ['Dom', 'Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb'][i],
            })),
            depends_on: { path: ['updating', 'product', 'mode'], value: 'scheduled' },
          }),
          f(['updating', 'product', 'time'], 'A partir de', 'time', '03:00', {
            depends_on: { path: ['updating', 'product', 'mode'], value: 'scheduled' },
          }),
        ],
      },
      {
        id: 'ransomguard',
        label: 'Proteção contra ransomware (RansomGuard)',
        help: 'Desligado por padrão.',
        fields: [
          f(['ransomguard', 'mode'], 'Modo', 'enum', 'off', {
            help: 'Recomendado: audit por 2 semanas, depois block.',
            risky: true,
            requires: ['onaccess'],
            options: [
              { value: 'off', label: 'Desligado' },
              { value: 'audit', label: 'Auditar (audit): só alerta' },
              { value: 'block', label: 'Bloquear (block): contém o ataque' },
            ],
          }),
          f(['ransomguard', 'rollback'], 'Desfazer as alterações (rollback)', 'bool', true, { risky: true }),
          f(['ransomguard', 'windows', 'short_files'], 'Janela curta: arquivos', 'int', 5, { min: 1, max: 1000, unit: 'arquivos' }),
          f(['ransomguard', 'windows', 'short_secs'], 'Janela curta: duração', 'int', 90, { min: 1, max: 3600, unit: 's' }),
          f(['ransomguard', 'windows', 'long_files'], 'Janela longa: arquivos', 'int', 50, { min: 1, max: 100000, unit: 'arquivos' }),
          f(['ransomguard', 'windows', 'long_hours'], 'Janela longa: duração', 'int', 24, { min: 1, max: 168, unit: 'h' }),
          f(['ransomguard', 'backup', 'max_file_mb'], 'Cópia: tamanho máximo por arquivo', 'int', 512, { min: 1, max: 16384, unit: 'MiB' }),
          f(['ransomguard', 'backup', 'ttl_min'], 'Cópia: tempo de vida', 'int', 30, { min: 1, max: 1440, unit: 'min' }),
          f(['ransomguard', 'backup', 'quota_permille'], 'Cópia: cota do sistema de arquivos', 'int', 50, { min: 1, max: 500, unit: '‰' }),
          f(['ransomguard', 'backup', 'quota_max_gb'], 'Cópia: teto absoluto', 'int', 20, { min: 1, max: 4096, unit: 'GiB' }),
          f(['ransomguard', 'backup', 'preventive_snapshot'], 'Snapshot preventivo', 'bool', false),
          f(['ransomguard', 'exclusions', 'path_prefixes'], 'Caminhos excluídos', 'path_list', [], { risky: true, max_items: 256 }),
          f(['ransomguard', 'exclusions', 'allow_thumbprints'], 'Programas liberados (thumbprints)', 'sha256_list', [], {
            risky: true,
            max_items: 1024,
          }),
          f(['ransomguard', 'canary_dirs'], 'Diretórios com arquivos-isca', 'path_list', [], { max_items: 64 }),
          f(['ransomguard', 'remote', 'enabled'], 'Atribuir ao cliente remoto', 'bool', true),
          f(['ransomguard', 'remote', 'block_ttl_min'], 'Duração do bloqueio do IP', 'int', 1440, {
            min: 1,
            max: 43200,
            unit: 'min',
            depends_on: { path: ['ransomguard', 'remote', 'enabled'], value: true },
          }),
          f(['ransomguard', 'remote', 'never_block'], 'Endereços nunca bloqueados', 'ip_list', [], {
            risky: true,
            max_items: 256,
            depends_on: { path: ['ransomguard', 'remote', 'enabled'], value: true },
          }),
        ],
      },
    ],
  };
  const dc: PolicyTypeMeta = {
    type: 'data_collection',
    label: 'Coleta de dados e investigação',
    description: 'Telemetria e consultas agendadas.',
    chunks: ['feature_flags', 'data_collection', 'telemetry_pack'],
    recommended: RECOMMENDED.data_collection,
    sections: [
      {
        id: 'telemetry',
        label: 'Telemetria enviada ao Data Lake',
        help: '',
        fields: [
          f(['flags', 'telemetry.tables.file_events'], 'Liberar atividade de arquivos', 'bool', true, { advisory: true, requires: ['sensor'] }),
          f(['flags', 'telemetry.tables.network_connections'], 'Liberar conexões de rede', 'bool', true, { advisory: true, requires: ['sensor'] }),
          f(['flags', 'telemetry.tables.dns_events'], 'Liberar consultas DNS', 'bool', true, { advisory: true, requires: ['sensor'] }),
          f(['collection', 'tables'], 'Tabelas de telemetria', 'telemetry_tables', TABLES, {
            advisory: true,
            requires: ['sensor'],
            tables: TABLE_META.map(([name, label, aggregated, rate, win, def]) => ({
              name,
              label,
              help: `Tabela ${name}`,
              aggregated,
              default_rate: rate,
              default_window_secs: win,
              has_paths: name === 'file_events',
              flag: `telemetry.tables.${name}`,
              flag_default: def,
            })),
          }),
          f(['collection', 'tables', 'file_events', 'paths'], 'Diretórios observados (arquivos)', 'path_list', DEFAULT_PATHS, {
            max_items: 128,
          }),
        ],
      },
      {
        id: 'limits',
        label: 'Limites',
        help: '',
        fields: [
          f(['collection', 'daily_upload_limit_mb'], 'Limite diário de envio', 'int', null, {
            nullable: true,
            min: 100,
            max: 4_000_000,
            unit: 'MB',
          }),
          f(['collection', 'journal_size_limit_mb'], 'Tamanho do journal local', 'int', null, {
            nullable: true,
            min: 64,
            max: 65_536,
            unit: 'MB',
          }),
        ],
      },
      {
        id: 'queries',
        label: 'Consultas agendadas',
        help: '',
        fields: [f(['scheduled_queries'], 'Consultas agendadas', 'scheduled_queries', RECOMMENDED.data_collection.scheduled_queries)],
      },
    ],
  };
  const ex: PolicyTypeMeta = {
    type: 'exclusions',
    label: 'Exclusões',
    description: 'O que o agente não examina.',
    chunks: ['allowlists'],
    recommended: RECOMMENDED.exclusions,
    sections: [
      {
        id: 'onaccess',
        label: 'Exclusões do on-access',
        help: '',
        fields: [
          f(['allowlists', 'onaccess_path_exclusions'], 'Diretórios não examinados', 'path_list', [], { risky: true, max_items: 4096 }),
          f(['allowlists', 'path_allow'], 'Arquivos permitidos', 'path_list', [], { risky: true, max_items: 4096 }),
          f(['allowlists', 'sha256_allow'], 'Hashes permitidos (SHA-256)', 'sha256_list', [], { risky: true, max_items: 4096 }),
        ],
      },
      {
        id: 'collection',
        label: 'Exclusões de coleta',
        help: '',
        fields: [
          f(['allowlists', 'collection_exclusions', 'processes'], 'Processos sem telemetria', 'string_list', [], { risky: true }),
          f(['allowlists', 'collection_exclusions', 'paths'], 'Caminhos sem telemetria', 'path_list', [], { risky: true }),
        ],
      },
    ],
  };
  const iso: PolicyTypeMeta = {
    type: 'isolation',
    label: 'Isolamento',
    description: 'Redes acessíveis com o host isolado.',
    chunks: ['isolation_exceptions'],
    recommended: RECOMMENDED.isolation,
    sections: [
      {
        id: 'exceptions',
        label: 'Exceções de isolamento',
        help: '',
        fields: [f(['isolation_exceptions', 'exclusions'], 'Redes permitidas durante o isolamento', 'isolation_rules', [], { risky: true, max_items: 512 })],
      },
    ],
  };
  const fimType: PolicyTypeMeta = {
    type: 'file_integrity',
    label: 'Integridade de arquivos (FIM)',
    description: 'Servidores Windows.',
    chunks: ['fim'],
    recommended: RECOMMENDED.file_integrity,
    sections: [
      {
        id: 'fim',
        label: 'Monitoramento de integridade (FIM)',
        help: '',
        fields: [
          f(['fim', 'enabled'], 'Monitorar a integridade', 'bool', false),
          f(['fim', 'include'], 'Inclusões', 'fim_rules', [], { max_items: 1024, allow_alert: true }),
          f(['fim', 'exclude'], 'Exclusões', 'fim_rules', [], { max_items: 256, allow_alert: false }),
        ],
      },
    ],
  };
  const access = [
    { value: 'allow', label: 'Liberar' },
    { value: 'read_only', label: 'Somente leitura' },
    { value: 'block', label: 'Bloquear' },
  ];
  const mode = [
    { value: 'off', label: 'Desligado' },
    { value: 'audit', label: 'Só auditar' },
    { value: 'enforce', label: 'Impor' },
  ];
  const deviceControl: PolicyTypeMeta = {
    type: 'device_control',
    label: 'Controle de dispositivos',
    description: 'USB e periféricos.',
    chunks: ['device_control'],
    recommended: RECOMMENDED.device_control,
    sections: [
      {
        id: 'device_control',
        label: 'Controle de dispositivos',
        help: '',
        fields: [
          f(['device_control', 'mode'], 'Modo', 'enum', 'audit', { options: mode }),
          f(['device_control', 'defaults'], 'Padrão por categoria', 'device_category_defaults', DC_DEFAULTS, {
            // an `audit` level from an older metadata is never offered (the agent has no per-category audit)
            options: [...access, { value: 'audit', label: 'Só auditar' }],
          }),
          f(['device_control', 'exceptions'], 'Exceções por dispositivo', 'device_exceptions', [], { risky: true, max_items: 1024 }),
          f(['device_control', 'portable_read_only_fallback'], 'Celulares em somente leitura sem imposição', 'enum', 'audit', {
            options: [
              { value: 'audit', label: 'Só auditar' },
              { value: 'block', label: 'Bloquear' },
            ],
          }),
          f(['device_control', 'messages'], 'Mensagem ao usuário', 'localized_messages', null),
        ],
      },
    ],
  };
  const firewall: PolicyTypeMeta = {
    type: 'firewall',
    label: 'Firewall do host',
    description: 'Regras do firewall.',
    chunks: ['firewall_rules'],
    recommended: RECOMMENDED.firewall,
    sections: [
      {
        id: 'firewall',
        label: 'Firewall',
        help: '',
        fields: [
          f(['firewall_rules', 'mode'], 'Modo', 'enum', 'audit', { options: mode }),
          f(['firewall_rules', 'rules'], 'Regras', 'firewall_rules_list', [], { risky: true, max_items: 512 }),
        ],
      },
    ],
  };
  const disk: PolicyTypeMeta = {
    type: 'disk_encryption',
    label: 'Criptografia de disco',
    description: 'BitLocker e LUKS.',
    chunks: ['disk_encryption'],
    recommended: RECOMMENDED.disk_encryption,
    sections: [
      {
        id: 'disk',
        label: 'Volume do sistema',
        help: '',
        fields: [
          f(['disk_encryption', 'mode'], 'Modo', 'enum', 'off', { options: mode }),
          f(['disk_encryption', 'os_volume', 'require'], 'Exigir o volume do sistema cifrado', 'bool', false),
        ],
      },
    ],
  };
  const networkBlock: PolicyTypeMeta = {
    type: 'network_block',
    label: 'Bloqueio de rede',
    description: 'IPs, redes e domínios bloqueados.',
    chunks: ['network_block'],
    recommended: RECOMMENDED.network_block,
    sections: [
      {
        id: 'network_block',
        label: 'Bloqueio de rede',
        help: '',
        fields: [
          f(['network_block', 'mode'], 'Modo', 'enum', 'off', { options: mode, risky: true }),
          f(['network_block', 'entries'], 'Entradas', 'network_block_entries', [], {
            risky: true,
            max_address_entries: 4096,
            max_domain_entries: 1024,
            max_reason: 128,
            directions: [
              { value: 'in', label: 'Entrada' },
              { value: 'out', label: 'Saída' },
              { value: 'both', label: 'Os dois sentidos' },
            ],
            presets: [
              {
                id: 'public_doh',
                label: 'Bloquear resolvedores DoH públicos',
                help: 'Impede o DNS sobre HTTPS fora do resolvedor da empresa.',
                warning: 'Pode quebrar hosts que usam esses resolvedores de forma legítima.',
                entries: [
                  { id: 'doh-1', address: '198.51.100.1', direction: 'out', reason: 'DoH público' },
                  { id: 'doh-2', address: '198.51.100.2', direction: 'out', reason: 'DoH público' },
                ],
              },
            ],
          }),
          f(['network_block', 'never_block'], 'Nunca bloquear', 'ip_list', [], { max_items: 256 }),
          f(['network_block', 'dynamic', 'mode'], 'Modo do bloqueio dinâmico', 'enum', 'off', { options: mode }),
          f(['network_block', 'dynamic', 'default_ttl_secs'], 'Validade padrão', 'int', 3600, { min: 60, max: 2592000, unit: 's' }),
          f(['network_block', 'dynamic', 'max_ttl_secs'], 'Validade máxima', 'int', 86400, { min: 60, max: 2592000, unit: 's' }),
          f(['network_block', 'dynamic', 'max_entries'], 'Máximo de entradas dinâmicas', 'int', 1024, { min: 1, max: 4096 }),
          f(['network_block', 'dynamic', 'max_per_minute'], 'Pedidos por minuto', 'int', 60, { min: 1, max: 600 }),
        ],
      },
    ],
  };
  return {
    types: [tp, dc, ex, iso, fimType, deviceControl, firewall, disk, networkBlock],
    requires: { sensor: 'Sensor eBPF', onaccess: 'Serviço on-access', av: 'Motor antivírus' },
  };
}

function q(name: string, category: string, interval: number, extra: Partial<PackQuery> = {}): PackQuery {
  return {
    name,
    description: `Descrição de ${name}`,
    category,
    interval,
    snapshot: false,
    cost: 'low',
    privilege: 'none',
    mitre: ['T1053.003'],
    sql: `SELECT * FROM ${name};`,
    ...extra,
  };
}

export function catalogFixture(maxQueries = 256): ScheduledQueryCatalog {
  return {
    pack: 'default',
    max_queries: maxQueries,
    min_interval: 5,
    max_interval: 604800,
    max_sql_bytes: 4096,
    categories: [
      { value: 'persistence', label: 'Persistência' },
      { value: 'network', label: 'Rede' },
      { value: 'inventory', label: 'Inventário' },
    ],
    queries: [
      q('persist_cron_jobs_inventory', 'persistence', 3600),
      q('arp_cache', 'network', 3600, { cost: 'medium', privilege: 'root_optional' }),
      q('inv_os_kernel_identity', 'inventory', 86400, { snapshot: true, mitre: [] }),
    ],
  };
}

export function version(n: number, overrides: Partial<PolicyVersion> = {}): PolicyVersion {
  return {
    version: n,
    state: 'draft',
    note: `nota v${n}`,
    content: {},
    created_by: { id: OTHER, username: 'bruno' },
    created_at: '2026-10-20T10:00:00Z',
    publish_requested_by: null,
    publish_requested_at: null,
    approved_by: null,
    published_at: null,
    rejected_by: null,
    rejected_at: null,
    reject_reason: null,
    risky_changes: [],
    ...overrides,
  };
}

export function summary(overrides: Partial<PolicySummary> = {}): PolicySummary {
  return {
    id: 'p1',
    name: 'Servidores web',
    type: 'threat_protection',
    description: null,
    is_base: false,
    priority: 1,
    enabled: true,
    archived: false,
    published_version: 1,
    latest_version: 1,
    pending_approval: null,
    targets: [{ type: 'group', value: 'web', label: 'Grupo web', group_kind: 'static' }],
    target_counts: { all: false, groups: 1, devices: 0, tags: 0 },
    device_type: 'server',
    device_type_label: 'Servidores',
    device_count: 3,
    devices: { total: 3, linux: 2, windows: 1 },
    deviations: 0,
    created_at: '2026-10-01T00:00:00Z',
    updated_by: { id: OTHER, username: 'bruno' },
    updated_at: '2026-10-01T00:00:00Z',
    ...overrides,
  };
}

export function detail(type: PolicyType = 'threat_protection', overrides: Partial<PolicyDetail> = {}): PolicyDetail {
  return {
    ...summary({ type }),
    versions: [
      version(1, {
        state: 'published',
        content: JSON.parse(JSON.stringify(RECOMMENDED[type])) as PolicyContent,
        publish_requested_by: { id: OTHER, username: 'bruno' },
        published_at: '2026-10-20T10:05:00Z',
      }),
    ],
    ...overrides,
  };
}
