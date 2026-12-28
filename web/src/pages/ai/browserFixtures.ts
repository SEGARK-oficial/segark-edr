import type {
  BrowserCoverage,
  BrowserDecisionItem,
  BrowserDecisionsPage,
  BrowserPolicyPage,
  BrowserSimulation,
  IngestToken,
  Installation,
  NetworkItem,
  NetworkPage,
} from '../../api/browserData';

/** Dados FICTÍCIOS de "Navegador e dados" (fase 4A) para os testes de componente e o Playwright com API simulada. */

export const FX_BR_DEVICE = '44444444-4444-4444-8444-444444444444';
export const FX_BR_DEVICE2 = '55555555-5555-4555-8555-555555555555';
export const FX_EXT_ID = 'mknglbhhkjgmpiimamcjljnhpdcjpgho';
export const FX_TOKEN_TEXT = 'oedrbx_TOKEN-FICTICIO-DE-TESTE-0000000000000000';

export const FX_BR_POLICY_DOC = {
  schema: 'openedr.browser-data-policy/v1',
  rev: 'bdp-2026-12-20.1',
  mode: 'enforce',
  corporateDomains: ['empresa.example'],
  apps: { custom: [{ id: 'chat_lab', name: 'Chat de laboratório', hosts: ['chat.exemplo.test'], category: 'ai_chat' }], blocked: ['chat_proibido'] },
  classifiers: { builtin: ['cpf', 'cnpj', 'secret_key'] },
  rules: [
    { id: 'corp-mascara', account: ['corporate'], direction: 'input', actions: ['paste', 'submit', 'attach'], classifiers: ['cpf', 'cnpj'], decision: 'mask' },
    { id: 'pessoal-recusa', account: ['personal'], direction: 'input', actions: ['paste', 'submit', 'attach'], decision: 'block' },
  ],
  defaults: { detected: 'report', clean: 'allow' },
  unsupported: { format: 'block', size: 'warn', language: 'report', stream: 'report' },
};

export function fxBrowserPolicy(over: Partial<BrowserPolicyPage> = {}): BrowserPolicyPage {
  return {
    current: {
      id: 'p1',
      rev: 'bdp-2026-12-20.1',
      valid: true,
      document: FX_BR_POLICY_DOC,
      summary: {
        rev: 'bdp-2026-12-20.1',
        mode: 'enforce',
        corporate_domains: ['empresa.example'],
        custom_apps: [{ id: 'chat_lab', name: 'Chat de laboratório', hosts: ['chat.exemplo.test'], reads: 'none', account: false, response: false }],
        blocked_apps: ['chat_proibido'],
        classifiers: ['cpf', 'cnpj', 'secret_key'],
        rules: [
          { id: 'corp-mascara', decision: 'mask', specificity: 12, match: { account: ['corporate'], direction: 'input', actions: ['paste', 'submit', 'attach'], classifiers: ['cpf', 'cnpj'] }, message: null },
          { id: 'pessoal-recusa', decision: 'block', specificity: 4, match: { account: ['personal'], direction: 'input', actions: ['paste', 'submit', 'attach'] }, message: null },
        ],
        defaults: { detected: 'report', clean: 'allow' },
        unsupported: { format: 'block', size: 'warn', language: 'report', stream: 'report' },
        limits: { maxTextBytes: 262144, maxFileBytes: 10485760 },
      },
      comment: 'Primeira revisão (fictícia)',
      created_at: '2026-12-20T09:00:00Z',
      created_by: { id: 'u1', name: 'Ana Exemplo (fictícia)' },
    },
    versions: [{ id: 'p1', rev: 'bdp-2026-12-20.1', comment: 'Primeira revisão (fictícia)', created_at: '2026-12-20T09:00:00Z', created_by: { id: 'u1', name: 'Ana Exemplo (fictícia)' } }],
    extension: { id: FX_EXT_ID, schema: 'openedr.browser-data-policy/v1', event_schema: 'openedr.browser-data-event/v1' },
    ...over,
  };
}

function inst(over: Partial<Installation>): Installation {
  return {
    install_id: '9b0c6a2e-1111-4c2d-8e0f-0123456789ab',
    device_id: FX_BR_DEVICE,
    hostname: 'estacao-ficticia-01',
    device_ref: 'ESTACAO-FICTICIA-01',
    browser: 'chrome',
    browser_version: '143.0.7499.4',
    managed: true,
    extension_version: '0.4.0',
    policy_rev: 'bdp-2026-12-20.1',
    mode: 'enforce',
    state: 'covered',
    covered: true,
    state_reason: null,
    policy_since: null,
    heartbeat_s: 300,
    accounts: { corporate: 6, personal: 2, unknown: 1 },
    unknown_account: false,
    dropped: 0,
    allowed: 41,
    last_seen_at: '2026-12-20T10:00:00Z',
    last_heartbeat_at: '2026-12-20T10:00:00Z',
    ...over,
  };
}

export const FX_BR_COVERAGE: BrowserCoverage = {
  available: true,
  inventory_available: true,
  items: [
    inst({}),
    inst({ install_id: 'a1', browser: 'edge', browser_version: '143.0.3650.1', state: 'audit_only', mode: 'audit', accounts: { corporate: 3, personal: 0, unknown: 0 }, allowed: 0 }),
    inst({ install_id: 'a2', device_id: FX_BR_DEVICE2, hostname: 'notebook-ficticio-02', state: 'extension_inactive', covered: false, last_heartbeat_at: '2026-12-19T22:00:00Z', accounts: { corporate: 0, personal: 0, unknown: 0 }, allowed: 0 }),
    inst({ install_id: 'a3', device_id: null, hostname: null, device_ref: null, managed: false, policy_rev: null, mode: null, state: 'unmanaged_profile', covered: false, accounts: { corporate: 0, personal: 0, unknown: 0 }, allowed: 0 }),
    inst({ install_id: 'a5', state: 'policy_stale', state_reason: 'rules[0].decision', policy_since: '2026-12-18T09:00:00Z', accounts: { corporate: 0, personal: 0, unknown: 0 }, allowed: 0 }),
    inst({ install_id: 'a4', state: 'policy_invalid', covered: false, state_reason: 'rules[3].decision', accounts: { corporate: 0, personal: 0, unknown: 0 }, allowed: 0 }),
  ],
  gaps: [
    { device_id: FX_BR_DEVICE2, hostname: 'notebook-ficticio-02', browser: 'chrome', state: 'no_extension', covered: false },
    { device_id: FX_BR_DEVICE2, hostname: 'notebook-ficticio-02', browser: 'firefox', state: 'unsupported_browser', covered: false },
  ],
  totals: { covered: 1, audit_only: 1, policy_stale: 1, extension_inactive: 1, unmanaged_profile: 1, policy_invalid: 1, no_extension: 1, unsupported_browser: 1 },
  covered: 3,
  not_covered: 5,
  catalog: { apps: 38, account: 0, response: 0 },
};

export function fxDecision(over: Partial<BrowserDecisionItem> = {}): BrowserDecisionItem {
  return {
    device_id: FX_BR_DEVICE,
    hostname: 'estacao-ficticia-01',
    at: '2026-12-20T09:58:00Z',
    install_id: '9b0c6a2e-1111-4c2d-8e0f-0123456789ab',
    browser: 'chrome',
    policy_rev: 'bdp-2026-12-20.1',
    mode: 'enforce',
    app_id: 'chat_lab',
    app_category: 'ai_chat',
    host: 'chat.exemplo.test',
    account_kind: 'corporate',
    account_domain: 'empresa.example',
    direction: 'input',
    action: 'paste',
    decision: 'mask',
    effective: 'mask',
    rule_id: 'corp-mascara',
    reason: 'rule',
    detections: [{ classifier: 'cpf', count: 2 }],
    bytes: 412,
    file_ext: '',
    file_mime: '',
    file_bytes: 0,
    unsupported: '',
    event_uuid: 'e1',
    ...over,
  };
}

export function fxDecisions(): BrowserDecisionsPage {
  const items = [
    fxDecision(),
    fxDecision({ event_uuid: 'e2', account_kind: 'personal', account_domain: '', action: 'submit', decision: 'block', effective: 'block', rule_id: 'pessoal-recusa' }),
    fxDecision({ event_uuid: 'e3', account_kind: 'unknown', account_domain: '', action: 'attach', decision: 'block', effective: 'block', rule_id: '', reason: 'unsupported', unsupported: 'format', file_ext: 'pdf', file_mime: 'application/pdf', file_bytes: 20480, detections: [] }),
    fxDecision({ event_uuid: 'e4', direction: 'output', action: 'response_stream', decision: 'block', effective: 'report', reason: 'stream_report_only', unsupported: 'stream', account_kind: 'personal', account_domain: '', rule_id: 'saida-pessoal' }),
  ];
  return {
    available: true,
    items,
    total: items.length,
    counts: { effective: { mask: 1, block: 2, report: 1 }, account_kind: { corporate: 1, personal: 2, unknown: 1 }, direction: { input: 3, output: 1 }, action: { paste: 1, submit: 1, attach: 1, response_stream: 1 } },
    truncated: false,
    days: 7,
    limit: 50,
    offset: 0,
  };
}

export function fxNet(over: Partial<NetworkItem> = {}): NetworkItem {
  return {
    device_id: FX_BR_DEVICE,
    hostname: 'estacao-ficticia-01',
    window_start: '2026-12-20T09:55:00Z',
    window_s: 300,
    instance: '1a2b3c4d:4242:99001',
    instance_app: 'claude_code',
    instance_category: 'ai_agent',
    instance_source: 'process_events',
    process_guid: '1a2b3c4d:4250:99100',
    pid: 4250,
    executable: '/usr/bin/node',
    uid: '1101',
    direction: 'out',
    protocol: 'tcp',
    remote_address: '203.0.113.10',
    remote_port: 443,
    remote_scope: 'public',
    domain: 'api.modelo-ficticio.example',
    domain_source: 'sni',
    domain_confidence: 'high',
    domain_candidates: [],
    destination_app: '',
    destination_category: '',
    connections: 3,
    bytes_sent: 48213,
    bytes_received: 912334,
    attribution: 'instance',
    attribution_confidence: 'high',
    limits: ['sni_client_declared', 'bytes_not_content'],
    ...over,
  };
}

export function fxNetwork(): NetworkPage {
  const items = [
    fxNet(),
    fxNet({ remote_address: '198.51.100.7', remote_port: 80, domain: '', domain_source: 'dns_ambiguous', domain_confidence: 'low', domain_candidates: ['a.exemplo-ficticio.example', 'b.exemplo-ficticio.example'], attribution_confidence: 'medium', instance_source: 'proc', bytes_sent: 6107, bytes_received: 1200, connections: 1, limits: ['dns_window_only', 'bytes_not_content'] }),
  ];
  return {
    available: true,
    items,
    total: 2,
    counts: { attribution_confidence: { high: 1, medium: 1 }, domain_source: { sni: 1, dns_ambiguous: 1 }, attribution: { instance: 2 } },
    instances: 1,
    bytes_sent: 54320,
    bytes_received: 913534,
    truncated: false,
    days: 1,
    limit: 50,
    offset: 0,
  };
}

export const FX_BR_SIMULATION: BrowserSimulation = {
  decision: 'block',
  effective: 'block',
  reason: 'rule',
  ruleId: 'pessoal-recusa',
  specificity: 4,
  unsupported: null,
  matched: ['pessoal-recusa'],
  policy: { rev: 'bdp-2026-12-20.1', mode: 'enforce' },
};

export const FX_TOKENS: IngestToken[] = [
  { id: 't1', prefix: 'oedrbx_AbCd', state: 'active', created_at: '2026-12-20T08:00:00Z', expires_at: null, revoked_at: null, last_used_at: '2026-12-20T10:00:00Z' },
  { id: 't0', prefix: 'oedrbx_ZyXw', state: 'expiring', created_at: '2026-12-10T08:00:00Z', expires_at: '2026-12-27T08:00:00Z', revoked_at: null, last_used_at: '2026-12-19T10:00:00Z' },
];
