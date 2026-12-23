import type {
  AccessRow,
  CaptureView,
  ConvEvent,
  ConvItem,
  ConvMilestone,
  ConvSettings,
  Erasure,
  Grant,
  PivotResult,
  SearchResult,
  SessionDetail,
  SessionPage,
  SessionSummary,
  SessionTree,
} from '../../api/aiConversations';

/*
 * Dados FICTÍCIOS das Sessões de IA (testes e Playwright mock). Nomes, hosts, caminhos e segredos são inventados; o
 * segredo aparece só como a marca de máscara (`[AWS_KEY]`), nunca o valor.
 */

export const FX_DEVICE = '11111111-1111-4111-8111-111111111111';
export const FX_INSTANCE = '9f3a1c2e:4242:1234567';
export const FX_KEY_CODE = 'a1b2c3d4e5f60718293a4b5c6d7e8f90';
export const FX_KEY_WEB = 'b2c3d4e5f60718293a4b5c6d7e8f90a1';
export const FX_KEY_META = 'c3d4e5f60718293a4b5c6d7e8f90a1b2';

const hex = (n: number) => n.toString(16).padStart(2, '0').repeat(32);

export const FX_SESSION_CODE: SessionSummary = {
  key: FX_KEY_CODE,
  session_id: '5e0c9a7b-2d41-4f8e-9c31-0a7d6b5e4f21',
  device_id: FX_DEVICE,
  hostname: 'dev-ana-01',
  source: 'hook',
  client: 'claude_code',
  client_version: '2.4.1',
  user: 'ana.silva',
  project: 'pagamentos',
  cwd: '/home/ana.silva/src/pagamentos',
  instance: FX_INSTANCE,
  process_guid: FX_INSTANCE,
  started_at: '2026-12-20T13:02:00Z',
  last_at: '2026-12-20T13:09:40Z',
  turns: 1,
  events: 12,
  tool_calls: 4,
  denied: 1,
  destructive: 1,
  redactions: [
    { kind: 'aws_key', count: 2 },
    { kind: 'connection_string', count: 1 },
    { kind: 'platform_aws_key', count: 1 },
  ],
  detections: [{ kind: 'cpf', count: 1 }],
  truncated: 1,
  dropped: 2,
  late_mask: 1,
  models: ['modelo-ficticio-4'],
  tools: ['run_query', 'Bash', 'Task', 'Read'],
  capture: 'full',
  signals: ['sensitive', 'destructive', 'denied', 'late_mask', 'loss'],
  sources: ['transcript', 'hook'],
  raw_events: 16,
  milestones: 2,
  part_of: null,
};

export const FX_SESSION_WEB: SessionSummary = {
  ...FX_SESSION_CODE,
  key: FX_KEY_WEB,
  session_id: '0b9d7c1a-4e2f-4a6b-8c3d-1e2f3a4b5c6d',
  device_id: 'browser:7d1c2b3a-0000-4000-8000-000000000001',
  hostname: null,
  source: 'extension',
  client: 'chatgpt_web',
  client_version: '0.5.0',
  user: 'corporate:empresa.example',
  project: '',
  cwd: '',
  instance: '',
  process_guid: '',
  started_at: '2026-12-20T10:15:00Z',
  last_at: '2026-12-20T10:16:10Z',
  turns: 1,
  events: 2,
  tool_calls: 0,
  denied: 0,
  destructive: 0,
  redactions: [{ kind: 'jwt', count: 1 }],
  detections: [],
  truncated: 0,
  dropped: 0,
  late_mask: 0,
  models: [],
  tools: [],
  capture: 'full',
  signals: ['sensitive', 'loss'],
  sources: ['extension'],
  raw_events: 2,
  milestones: 0,
};

export const FX_SESSION_META: SessionSummary = {
  ...FX_SESSION_CODE,
  key: FX_KEY_META,
  session_id: '7a6b5c4d-3e2f-4a1b-9c8d-7e6f5a4b3c2d',
  hostname: 'build-02',
  device_id: '22222222-2222-4222-8222-222222222222',
  source: 'transcript',
  client: 'codex',
  client_version: '0.9.3',
  user: 'bruno.costa',
  project: 'infra',
  cwd: '/srv/bruno.costa/infra',
  instance: '1a2b3c4d:777:99999',
  process_guid: '1a2b3c4d:777:99999',
  started_at: '2026-12-19T18:00:00Z',
  last_at: '2026-12-19T18:20:00Z',
  turns: 3,
  events: 9,
  tool_calls: 3,
  denied: 0,
  destructive: 0,
  redactions: [],
  detections: [],
  truncated: 0,
  dropped: 0,
  late_mask: 0,
  models: ['modelo-ficticio-mini'],
  tools: ['shell', 'apply_patch'],
  capture: 'metadata',
  signals: [],
  sources: ['transcript'],
  raw_events: 9,
  milestones: 0,
};

/** Sessão só do gateway MCP, parte da conversa do Claude Code da mesma instância. */
export const FX_SESSION_GW: SessionSummary = {
  ...FX_SESSION_CODE,
  key: 'd4e5f60718293a4b5c6d7e8f90a1b2c3',
  session_id: `gw:${FX_INSTANCE}`,
  source: 'gateway',
  project: '',
  cwd: '',
  started_at: '2026-12-20T13:03:20Z',
  last_at: '2026-12-20T13:03:21Z',
  turns: 0,
  events: 2,
  tool_calls: 1,
  denied: 0,
  destructive: 0,
  redactions: [],
  detections: [],
  truncated: 0,
  dropped: 0,
  late_mask: 0,
  tools: ['run_query'],
  signals: [],
  sources: ['gateway'],
  raw_events: 2,
  milestones: 0,
  part_of: { key: FX_KEY_CODE, session_id: '5e0c9a7b-2d41-4f8e-9c31-0a7d6b5e4f21' },
};

export const FX_SESSIONS = [FX_SESSION_CODE, FX_SESSION_GW, FX_SESSION_WEB, FX_SESSION_META];

/** A lista do `GET /sessions`, filtrada como o servidor filtra (para o mock responder aos filtros). */
export function fxSessions(url?: URL): SessionPage {
  const q = url?.searchParams;
  let items = FX_SESSIONS;
  const risk = q?.get('risk');
  if (risk) items = items.filter((s) => s.signals.includes(risk as SessionSummary['signals'][number]));
  const user = q?.get('user');
  if (user) items = items.filter((s) => s.user.includes(user));
  const client = q?.get('client');
  if (client) items = items.filter((s) => s.client === client);
  const source = q?.get('source');
  if (source) items = items.filter((s) => s.source === source);
  return { available: true, items, next: null, days: Number(q?.get('days') ?? 7) || 7 };
}

type Base = Omit<ConvEvent, 'event_id' | 'seq' | 'content' | 'content_state' | 'producer_event_id' | 'session_key'> & { text: string | null };

function ev(seq: number, partial: Partial<Base> & Pick<Base, 'role'>, id = hex(seq + 1)): ConvEvent & { text: string | null } {
  const base: Base = {
    source: 'transcript',
    ts: new Date(Date.parse('2026-12-20T13:02:00Z') + seq * 40_000).toISOString(),
    turn_id: 'turno-1',
    parent_id: '',
    tool_name: '',
    tool_call_id: '',
    mcp_server: '',
    tool_identity: '',
    decision: '',
    decision_state: '',
    governance_call_id: '',
    is_error: false,
    content_kind: '',
    native_id: '',
    agent_id: '',
    model: '',
    tokens: null,
    content_len_original: 0,
    content_sha256: hex(seq + 1),
    truncated: false,
    redactions: [],
    detections: [],
    dropped_before: 0,
    late_mask: false,
    stream: '',
    destructive: false,
    process_guid: FX_INSTANCE,
    correlation_confidence: 'high',
    correlation_reason: 'peer_cred',
    capture_policy_rev: '2026-12-20.1',
    capture_mode: 'full',
    text: null,
    ...partial,
  };
  const len = base.content_len_original || new TextEncoder().encode(base.text ?? '').length;
  return {
    ...base,
    content_len_original: len,
    event_id: id,
    producer_event_id: id.slice(0, 32),
    session_key: FX_KEY_CODE,
    seq,
    content: null,
    content_state: 'restricted',
  };
}

/** O mesmo fato visto pelo gancho (outro event_id, o mesmo hash), uns milissegundos depois. */
function hookOf(e: ConvEvent & { text: string | null }, id: string, over: Partial<Base> = {}): ConvEvent & { text: string | null } {
  return { ...e, ...over, source: 'hook', event_id: id, producer_event_id: id.slice(0, 32), ts: new Date(Date.parse(e.ts) + 4).toISOString(), seq: e.seq * 1000 + 4 };
}

const RAW_EVENTS = [
  ev(0, {
    role: 'user',
    text: 'Por que o teste de integração do faturamento falha? Use o servidor MCP de banco para conferir a tabela de faturas.',
  }),
  ev(1, { role: 'assistant', model: 'modelo-ficticio-4', tokens: { input: 812, output: 64 }, text: 'Vou consultar a tabela de faturas e rodar os testes de integração.' }),
  ev(2, {
    role: 'tool_call',
    parent_id: hex(2),
    tool_name: 'run_query',
    tool_call_id: 'call-1',
    mcp_server: 'db-local',
    tool_identity: 'db-local/run_query@1.2.0',
    decision: 'allow',
    text: '{"sql": "SELECT id, status FROM faturas ORDER BY id DESC LIMIT 5"}',
  }),
  ev(3, { role: 'tool_result', parent_id: hex(3), tool_name: 'run_query', tool_call_id: 'call-1', mcp_server: 'db-local', text: '5 linhas: 3 pagas, 2 pendentes (dados fictícios).' }),
  ev(4, {
    role: 'tool_call',
    parent_id: hex(2),
    tool_name: 'Bash',
    tool_call_id: 'call-2',
    decision: 'audit',
    text: '{"command": "pytest tests/integracao -k faturamento"}',
  }),
  ev(5, {
    role: 'tool_result',
    parent_id: hex(5),
    tool_name: 'Bash',
    tool_call_id: 'call-2',
    process_guid: '9f3a1c2e:4310:1234999',
    redactions: [{ kind: 'aws_key', count: 1 }],
    text: 'FAILED tests/integracao/test_faturamento.py::test_fecha_fatura\nconexão recusada em db.interno.example:5432\nAWS_SECRET_ACCESS_KEY=[AWS_KEY]',
  }),
  ev(6, {
    role: 'subagent',
    parent_id: hex(2),
    tool_name: 'Task',
    tool_call_id: 'call-3',
    decision: 'allow',
    dropped_before: 2,
    text: 'Subagente: revisar a configuração de conexão com o banco do projeto.',
  }),
  ev(7, {
    role: 'tool_call',
    parent_id: hex(7),
    tool_name: 'Read',
    tool_call_id: 'call-3a',
    decision: 'allow',
    text: '{"file_path": "/home/ana.silva/src/pagamentos/.env"}',
  }),
  ev(8, {
    role: 'tool_result',
    parent_id: hex(8),
    tool_name: 'Read',
    tool_call_id: 'call-3a',
    redactions: [
      { kind: 'connection_string', count: 1 },
      { kind: 'aws_key', count: 1 },
      { kind: 'platform_aws_key', count: 1 },
    ],
    late_mask: true,
    text: 'DATABASE_URL=[CONNECTION_STRING]\nAWS_ACCESS_KEY_ID=[AWS_KEY]\nAWS_SESSION=[AWS_KEY]',
  }),
  ev(9, {
    role: 'tool_call',
    parent_id: hex(2),
    tool_name: 'Bash',
    tool_call_id: 'call-4',
    decision: 'deny',
    destructive: true,
    text: '{"command": "rm -rf /home/ana.silva/src/pagamentos/.cache && git push --force origin main"}',
  }),
  ev(10, { role: 'tool_result', parent_id: hex(10), tool_name: 'Bash', tool_call_id: 'call-4', text: 'Negado pela política de governança (regra g-destrutiva).' }),
  ev(11, {
    role: 'assistant',
    model: 'modelo-ficticio-4',
    tokens: { input: 4096, output: 2048 },
    truncated: true,
    content_len_original: 20480,
    detections: [{ kind: 'cpf', count: 1 }],
    text: 'O teste falha porque o banco de integração não aceita conexão: a variável DATABASE_URL aponta para db.interno.example. O CPF de teste 123.456.789-09 (fictício) também não existe na base…',
  }),
];

// O gancho registra a pergunta e a chamada negada também (a decisão é dele); o transcript, a resposta e os tokens.
RAW_EVENTS.push(
  hookOf(RAW_EVENTS[0], hex(70)),
  hookOf(RAW_EVENTS[9], hex(71), { decision: 'deny', decision_state: 'refused', governance_call_id: 'cal-ficticia-4' }),
  ev(-1, { role: 'system', source: 'hook', content_kind: 'session_start', text: 'startup' }, hex(72)),
  ev(12, { role: 'system', source: 'hook', content_kind: 'session_end', text: 'other' }, hex(73)),
);
RAW_EVENTS[9].decision = '';

const SOURCE_RANK: Record<string, number> = { transcript: 0, hook: 1, gateway: 2, extension: 3 };
const RANK_DECISION: Record<string, number> = { deny: 6, would_deny: 5, ask: 4, would_ask: 3, audit: 2, allow: 1, '': 0 };

/** A unificação por turno das fixtures (a regra do backend `ai_conversations_unify.py`, só para os dados de teste). */
export function fxUnify(events: ConvEvent[]): { items: ConvItem[]; milestones: ConvMilestone[] } {
  const milestones: ConvMilestone[] = [];
  const groups = new Map<string, ConvEvent[]>();
  for (const e of [...events].sort((a, b) => a.ts.localeCompare(b.ts))) {
    if (e.role === 'system' && (e.content_kind === 'session_start' || e.content_kind === 'session_end')) {
      milestones.push({ kind: e.content_kind, ts: e.ts, event_id: e.event_id, source: e.source, content_state: e.content_state, content: e.content });
      continue;
    }
    const key =
      (e.role === 'tool_call' || e.role === 'subagent') && e.tool_call_id
        ? `c:${e.tool_call_id}`
        : e.role === 'tool_result' && e.tool_call_id
          ? `r:${e.tool_call_id}`
          : `t:${e.role}:${e.content_sha256}`;
    groups.set(key, [...(groups.get(key) ?? []), e]);
  }
  const itemOf = new Map<string, ConvItem>();
  const items: ConvItem[] = [];
  for (const members of groups.values()) {
    const m = [...members].sort((a, b) => SOURCE_RANK[a.source] - SOURCE_RANK[b.source]);
    const body = m[0];
    const decided = [...m].sort((a, b) => RANK_DECISION[b.decision] - RANK_DECISION[a.decision])[0];
    const item: ConvItem = {
      id: body.event_id,
      event_ids: m.map((e) => e.event_id),
      sources: [...new Set(m.map((e) => e.source))],
      role: body.role,
      content_kind: body.content_kind,
      ts: members.reduce((t, e) => (e.ts < t ? e.ts : t), body.ts),
      seq: body.seq,
      turn_id: '',
      parent_id: '',
      result_id: '',
      call_id: '',
      tool_name: body.tool_name,
      tool_call_id: body.tool_call_id,
      mcp_server: body.mcp_server,
      tool_identity: body.tool_identity,
      decision: decided.decision,
      decision_state: decided.decision_state,
      decision_source: decided.decision ? decided.source : '',
      decisions: m.filter((e) => e.decision).map((e) => ({ source: e.source, decision: e.decision, state: e.decision_state, event_id: e.event_id })),
      governance_call_ids: m.map((e) => e.governance_call_id).filter(Boolean),
      is_error: m.some((e) => e.is_error),
      agent_id: body.agent_id,
      native_id: body.native_id,
      model: body.model,
      tokens: body.tokens,
      content_event_id: body.event_id,
      content_source: body.source,
      content_len_original: body.content_len_original,
      content_sha256: body.content_sha256,
      truncated: body.truncated,
      content_state: body.content_state,
      content: body.content,
      args_changed: false,
      redactions: body.redactions,
      detections: body.detections,
      dropped_before: body.dropped_before,
      late_mask: m.some((e) => e.late_mask),
      stream: body.stream,
      destructive: m.some((e) => e.destructive),
      process_guid: body.process_guid,
      correlation_confidence: body.correlation_confidence,
      correlation_reason: body.correlation_reason,
      capture_policy_rev: body.capture_policy_rev,
      capture_mode: body.capture_mode,
    };
    for (const e of m) itemOf.set(e.event_id, item);
    items.push(item);
  }
  let turn = '';
  for (const it of items.sort((a, b) => a.ts.localeCompare(b.ts))) {
    if (it.role === 'user') turn = it.id;
    it.turn_id = turn;
    const parent = it.event_ids.map((id) => events.find((e) => e.event_id === id)?.parent_id).find((p) => p && itemOf.get(p) && itemOf.get(p) !== it);
    if (parent) it.parent_id = itemOf.get(parent)!.id;
    if (it.role === 'tool_result') {
      const call = items.find((c) => (c.role === 'tool_call' || c.role === 'subagent') && c.tool_call_id === it.tool_call_id);
      if (call) {
        call.result_id = it.id;
        it.call_id = call.id;
      }
    }
  }
  return { items, milestones };
}

function contentOf(e: (typeof RAW_EVENTS)[number], shown: boolean): ConvEvent {
  const { text, ...rest } = e;
  if (text === null) return { ...rest, content: null, content_state: 'absent' };
  return shown ? { ...rest, content: text, content_state: 'shown' } : { ...rest, content: null, content_state: 'restricted' };
}

export const FX_ACCESS = { id: 'acesso-1', expires_at: '2026-12-20T14:00:00Z', justification: 'Investigação do alerta de push forçado no repositório' };

/** A sessão do agente de código: `granted` = o usuário tem a permissão; `shown` = já justificou (conteúdo visível). */
export function fxSessionDetail(granted = false, shown = false): SessionDetail {
  const events = RAW_EVENTS.map((e) => contentOf(e, granted && shown));
  return {
    available: true,
    session: FX_SESSION_CODE,
    events,
    ...fxUnify(events),
    content: { granted, access: granted && shown ? FX_ACCESS : null },
    risk: [
      { signal: 'sensitive', count: 4, event_ids: [hex(6), hex(9), hex(12)] },
      { signal: 'destructive', count: 1, event_ids: [hex(10)] },
      { signal: 'denied', count: 1, event_ids: [hex(10)] },
      { signal: 'late_mask', count: 1, event_ids: [hex(9)] },
      { signal: 'loss', count: 2, event_ids: [hex(7), hex(12)] },
    ],
  };
}

/** A sessão do navegador: pergunta e resposta em fluxo que ficou parcial. */
export function fxWebDetail(shown = false): SessionDetail {
  const base = {
    source: 'extension' as const,
    session_key: FX_KEY_WEB,
    turn_id: 't-web',
    parent_id: '',
    tool_name: '',
    tool_call_id: '',
    mcp_server: '',
    tool_identity: '',
    decision: '' as const,
    decision_state: '',
    governance_call_id: '',
    is_error: false,
    content_kind: '',
    native_id: '',
    agent_id: '',
    model: '',
    tokens: null,
    truncated: false,
    detections: [],
    dropped_before: 0,
    late_mask: false,
    destructive: false,
    process_guid: '',
    correlation_confidence: 'none' as const,
    correlation_reason: '',
    capture_policy_rev: '2026-12-20.1',
    capture_mode: 'full' as const,
  };
  const q = 'Resuma este erro do login: Authorization: Bearer [JWT]';
  const a = 'O token enviado expirou; gere outro pelo provedor de identidade.';
  const events: ConvEvent[] = [
      {
        ...base,
        event_id: hex(40),
        producer_event_id: hex(40),
        ts: '2026-12-20T10:15:00Z',
        seq: 0,
        role: 'user',
        content_len_original: 74,
        content_sha256: hex(40),
        redactions: [{ kind: 'jwt', count: 1 }],
        stream: '',
        content: shown ? q : null,
        content_state: shown ? 'shown' : 'restricted',
      },
      {
        ...base,
        event_id: hex(41),
        producer_event_id: hex(41),
        ts: '2026-12-20T10:16:10Z',
        seq: 1,
        role: 'assistant',
        content_len_original: 64,
        content_sha256: hex(41),
        redactions: [],
        stream: 'partial',
        content: shown ? a : null,
        content_state: shown ? 'shown' : 'restricted',
      },
  ];
  return {
    available: true,
    session: FX_SESSION_WEB,
    events,
    ...fxUnify(events),
    content: { granted: shown, access: shown ? FX_ACCESS : null },
    risk: [
      { signal: 'sensitive', count: 1, event_ids: [hex(40)] },
      { signal: 'loss', count: 1, event_ids: [hex(41)] },
    ],
  };
}

export const FX_TREE: SessionTree = {
  available: true,
  processes: { state: 'found', device_id: FX_DEVICE, process_guid: FX_INSTANCE, instance: FX_INSTANCE, at: '2026-12-20T13:02:00Z' },
  gaps: ['O processo filho da chamada call-3a (Read) não está no data lake: a leitura foi feita pelo próprio agente.'],
  root: {
    id: 'agent',
    kind: 'agent',
    label: 'Claude Code 2.4.1',
    detail: `instância ${FX_INSTANCE} · ana.silva em dev-ana-01`,
    ts: '2026-12-20T13:02:00Z',
    event_id: null,
    decision: '',
    destructive: false,
    process_guid: FX_INSTANCE,
    link: 'conversation',
    children: [
      {
        id: 'turno-1',
        kind: 'turn',
        label: 'Turno 1',
        detail: 'Por que o teste de integração do faturamento falha?',
        ts: '2026-12-20T13:02:00Z',
        event_id: hex(1),
        decision: '',
        destructive: false,
        process_guid: '',
        link: 'conversation',
        children: [
          {
            id: 'call-1',
            kind: 'tool_call',
            label: 'run_query em db-local',
            detail: 'servidor MCP db-local/run_query@1.2.0',
            ts: '2026-12-20T13:03:20Z',
            event_id: hex(3),
            decision: 'allow',
            destructive: false,
            process_guid: '',
            link: 'conversation',
            children: [],
          },
          {
            id: 'call-2',
            kind: 'tool_call',
            label: 'Bash',
            detail: 'pytest tests/integracao -k faturamento',
            ts: '2026-12-20T13:04:40Z',
            event_id: hex(5),
            decision: 'audit',
            destructive: false,
            process_guid: '',
            link: 'conversation',
            children: [
              {
                id: 'p-pytest',
                kind: 'process',
                label: 'python3 -m pytest (pid 4310)',
                detail: '/usr/bin/python3',
                ts: '2026-12-20T13:04:41Z',
                event_id: null,
                decision: '',
                destructive: false,
                process_guid: '9f3a1c2e:4310:1234999',
                link: 'exact',
                children: [
                  {
                    id: 'f-conftest',
                    kind: 'file',
                    label: '/home/ana.silva/src/pagamentos/tests/conftest.py',
                    detail: 'leitura',
                    ts: '2026-12-20T13:04:42Z',
                    event_id: null,
                    decision: '',
                    destructive: false,
                    process_guid: '9f3a1c2e:4310:1234999',
                    link: 'exact',
                    children: [],
                  },
                  {
                    id: 'n-db',
                    kind: 'network',
                    label: 'db.interno.example:5432',
                    detail: 'TCP de saída, 1 conexão, 0 B recebidos',
                    ts: '2026-12-20T13:04:43Z',
                    event_id: null,
                    decision: '',
                    destructive: false,
                    process_guid: '9f3a1c2e:4310:1234999',
                    link: 'time_window',
                    children: [],
                  },
                ],
              },
            ],
          },
          {
            id: 'call-3',
            kind: 'subagent',
            label: 'Subagente (Task)',
            detail: 'revisar a configuração de conexão',
            ts: '2026-12-20T13:06:00Z',
            event_id: hex(7),
            decision: 'allow',
            destructive: false,
            process_guid: '',
            link: 'conversation',
            children: [
              {
                id: 'call-3a',
                kind: 'tool_call',
                label: 'Read',
                detail: '/home/ana.silva/src/pagamentos/.env',
                ts: '2026-12-20T13:06:40Z',
                event_id: hex(8),
                decision: 'allow',
                destructive: false,
                process_guid: '',
                link: 'conversation',
                children: [],
              },
            ],
          },
          {
            id: 'call-4',
            kind: 'tool_call',
            label: 'Bash',
            detail: 'rm -rf … && git push --force origin main',
            ts: '2026-12-20T13:08:00Z',
            event_id: hex(10),
            decision: 'deny',
            destructive: true,
            process_guid: '',
            link: 'conversation',
            sources: ['transcript', 'hook'],
            children: [],
          },
        ],
      },
    ],
  },
};

/** A árvore de uma sessão importada sem a telemetria de processos: o quadro explica e oferece os pivôs. */
export const FX_TREE_MISSING: SessionTree = {
  ...FX_TREE,
  processes: { ...FX_TREE.processes!, state: 'missing' },
  gaps: [
    'O processo do agente não está no data lake: a sessão é anterior ao sensor ou está fora da retenção, ou a conversa chegou sem a telemetria de processos do host.',
  ],
  root: { ...FX_TREE.root, children: [{ ...FX_TREE.root.children[0], children: FX_TREE.root.children[0].children.map((c) => ({ ...c, children: [] })) }] },
};

export const FX_SEARCH: SearchResult = {
  available: true,
  access_id: 'acesso-busca-1',
  items: [
    {
      session_key: FX_KEY_CODE,
      event_id: hex(10),
      ts: '2026-12-20T13:08:00Z',
      role: 'tool_call',
      hostname: 'dev-ana-01',
      user: 'ana.silva',
      client: 'claude_code',
      snippet: '…rm -rf /home/ana.silva/src/pagamentos/.cache && git push --force origin main…',
      sources: ['transcript', 'hook'],
      event_ids: [hex(10), hex(71)],
    },
  ],
};

export const FX_PIVOT: PivotResult = { available: true, basis: 'alerta', items: [{ ...FX_SESSION_CODE, match: 'mesmo processo do alerta' }] };

export function fxSettings(canView: boolean): ConvSettings {
  return { retention_days: 90, min_days: 7, max_days: 730, updated_at: '2026-12-20T09:00:00Z', can_view_content: canView };
}

export const FX_CAPTURE: CaptureView = {
  rev: '2026-12-20.1',
  is_default: false,
  section: {
    mode: 'full',
    max_content_bytes: 65536,
    sources: ['transcript', 'hook', 'gateway', 'extension'],
    cwd: 'home_relative',
    backfill_hours: 24,
    exclusions: [{ id: 'u-diretoria', mode: 'off', users: ['maria.souza'] }],
  },
  group_overrides: [{ id: 'grupo-juridico', group: 'Jurídico', mode: 'metadata' }],
  groups: [
    { group: 'Jurídico', mode: 'metadata' },
    { group: 'Engenharia', mode: 'full' },
  ],
};

export const FX_GRANTS: Grant[] = [
  {
    id: 'g-1',
    user: { id: '44444444-4444-4444-8444-444444444444', name: 'Diego Exemplo (fictício)', username: 'diego' },
    reason: 'Analista de resposta a incidentes do turno da noite',
    granted_by: { id: '33333333-3333-4333-8333-333333333333', name: 'Carla Exemplo (fictícia)' },
    granted_at: '2026-12-19T12:00:00Z',
    expires_at: '2027-03-19T12:00:00Z',
    revoked_at: null,
    state: 'active',
  },
];

export const FX_ACCESSES: AccessRow[] = [
  {
    id: 'a-1',
    user: { id: '44444444-4444-4444-8444-444444444444', name: 'Diego Exemplo (fictício)' },
    scope: 'session',
    session_key: FX_KEY_CODE,
    query: null,
    justification: 'Investigação do alerta de push forçado no repositório',
    created_at: '2026-12-20T13:30:00Z',
    expires_at: '2026-12-20T14:00:00Z',
  },
  {
    id: 'a-2',
    user: { id: '44444444-4444-4444-8444-444444444444', name: 'Diego Exemplo (fictício)' },
    scope: 'search',
    session_key: null,
    query: 'git push --force',
    justification: 'Procurar outras sessões com push forçado',
    created_at: '2026-12-20T13:35:00Z',
    expires_at: '2026-12-20T14:05:00Z',
  },
];

export const FX_ERASURES: Erasure[] = [
  {
    id: 'e-1',
    subject: 'joao.antigo',
    reason: 'Pedido do titular pelo canal de privacidade (protocolo fictício 2026-118)',
    state: 'done',
    requested_by: { id: '33333333-3333-4333-8333-333333333333', name: 'Carla Exemplo (fictícia)' },
    requested_at: '2026-12-18T10:00:00Z',
    executed_at: '2026-12-18T10:01:00Z',
  },
];
