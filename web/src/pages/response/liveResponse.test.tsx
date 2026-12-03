import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { useEffect } from 'react';
import {
  inputFrame,
  resizeFrame,
  terminalSocketUrl,
  TerminalChannel,
  type QuarantineInventory,
  type ResponseActionInfo,
  type LiveResponseStatus,
  type TerminalHandlers,
  type TerminalSession,
} from '../../api/liveResponse';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, makeUser, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import type { TerminalPaneProps } from './TerminalPane';
import { formatBytes } from '../../lib/format';
import { closeReasonLabel, formatClock } from './labels';

// xterm must not run in jsdom: the pane is replaced by a recorder.
const pane = vi.hoisted(() => ({
  props: null as null | { onData: (t: string) => void; onResize: (r: number, c: number) => void },
  written: [] as Uint8Array[],
}));

vi.mock('./TerminalPane', () => ({
  default: function FakePane({ onData, onResize, registerSink }: TerminalPaneProps) {
    useEffect(() => {
      pane.props = { onData, onResize };
      registerSink((bytes) => pane.written.push(bytes));
      onResize(24, 80);
      return () => registerSink(null);
    }, [onData, onResize, registerSink]);
    return <div data-testid="terminal" />;
  },
}));

class FakeWebSocket {
  static instances: FakeWebSocket[] = [];
  readyState = 0;
  binaryType = 'blob';
  sent: (string | Uint8Array)[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  closed: number | null = null;
  constructor(public url: string) {
    FakeWebSocket.instances.push(this);
  }
  send(data: string | Uint8Array) {
    this.sent.push(data);
  }
  close(code = 1000) {
    this.closed = code;
    this.readyState = 3;
  }
  // test helpers
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  say(msg: unknown) {
    this.onmessage?.({ data: typeof msg === 'string' ? msg : JSON.stringify(msg) });
  }
  bytes(data: ArrayBuffer) {
    this.onmessage?.({ data });
  }
  serverClose(code = 1000) {
    this.readyState = 3;
    this.onclose?.({ code });
  }
}

const socket = () => FakeWebSocket.instances[0];
const buf = (...b: number[]) => new Uint8Array(b).buffer;

function sessionFixture(overrides: Partial<TerminalSession> = {}): TerminalSession {
  return {
    id: 's1',
    device_id: 'd1',
    device_hostname: 'web-01',
    operator_id: 'u1',
    operator_username: 'rita',
    purpose: 'investigar alerta 42',
    state: 'pending',
    created_at: '2026-10-22T10:00:00Z',
    expires_at: '2099-10-22T10:05:00Z',
    agent_connected_at: null,
    operator_connected_at: null,
    closed_at: null,
    close_reason: null,
    bytes_from_agent: 0,
    bytes_to_agent: 0,
    action_id: 'act-s1',
    action_state: 'queued',
    max_session_s: 3600,
    idle_timeout_s: 900,
    can_download_transcript: true,
    can_end: true,
    ...overrides,
  };
}

const STATUS: LiveResponseStatus = {
  configured: true,
  mfa_required: true,
  user_mfa_enabled: true,
  can_start: true,
  unavailable_reason: null,
  max_session_s: 3600,
  idle_timeout_s: 900,
  token_ttl_s: 300,
};

const CATALOG: ResponseActionInfo[] = [
  { app_id: 'ISOLATION', kind: 'Isolation', min_role: 'responder', needs_approval: false, available: true, unavailable_reason: null, note: null },
  { app_id: 'AV', kind: 'ScanNow', min_role: 'responder', needs_approval: false, available: true, unavailable_reason: null, note: null },
  { app_id: 'AV', kind: 'ThreatClear', min_role: 'responder', needs_approval: false, available: true, unavailable_reason: null, note: null },
  { app_id: 'AV', kind: 'QuarantineRestore', min_role: 'responder', needs_approval: true, available: true, unavailable_reason: null, note: null },
  {
    app_id: 'CORE',
    kind: 'RunCommands',
    min_role: 'responder',
    needs_approval: true,
    available: false,
    unavailable_reason: 'no_command_catalog',
    note: 'Não oferecido: o agente só executa comandos pelo nome, da lista de permissão local do administrador.',
  },
];

const QUARANTINE: QuarantineInventory = {
  window_days: 30,
  removed: { restored: 1, deleted: 0 },
  items: [
    {
      quarantine_id: 'q1',
      threat_name: 'Eicar-Test',
      threat_type: 'virus',
      path: '/tmp/eicar.com',
      sha256: 'a'.repeat(64),
      correlation_id: 'c1',
      quarantined_at: '2026-10-21T10:00:00Z',
      event_id: 'e1',
      pending_action: null,
    },
    {
      quarantine_id: 'q2',
      threat_name: 'Mirai',
      threat_type: 'trojan',
      path: '/var/tmp/mirai',
      sha256: 'b'.repeat(64),
      correlation_id: 'c2',
      quarantined_at: '2026-10-21T11:00:00Z',
      event_id: 'e2',
      pending_action: { id: 'act5', kind: 'QuarantineDelete', state: 'requested' },
    },
  ],
};

interface Opts {
  status?: Partial<LiveResponseStatus>;
  device?: Parameters<typeof deviceFixture>[0];
  role?: 'viewer' | 'analyst' | 'responder' | 'admin';
  extra?: Route[];
}

// The platform's view of session s1: the agent joined (the relay records it before it tells the console)
// and it is closed once ended through the API.
const CONNECTED_S1 = sessionFixture({
  state: 'connected',
  agent_connected_at: '2026-10-22T10:01:00Z',
  operator_connected_at: '2026-10-22T10:00:30Z',
  action_state: 'succeeded',
});
const CLOSED_S1 = sessionFixture({ state: 'closed', close_reason: 'ended_by_operator', closed_at: '2026-10-22T10:10:00Z' });
let serverS1: TerminalSession = CONNECTED_S1;

function routes(o: Opts = {}) {
  serverS1 = CONNECTED_S1;
  return installFetch([
    ...(o.extra ?? []),
    ...sessionRoutes(o.role ?? 'responder'),
    ['GET', '/api/devices/d1', () => json(200, deviceFixture(o.device))],
    ['GET', '/api/live-response/status', () => json(200, { ...STATUS, ...o.status })],
    ['GET', '/api/response-actions', () => json(200, { items: CATALOG })],
    ['GET', '/api/devices/d1/quarantine', () => json(200, QUARANTINE)],
    ['GET', '/api/devices/d1/terminal-sessions', () => json(200, { items: [sessionFixture({ state: 'closed', close_reason: 'idle_timeout', closed_at: '2026-10-22T10:20:00Z', operator_connected_at: '2026-10-22T10:01:00Z', bytes_from_agent: 2048, bytes_to_agent: 10 })], total: 1 })],
    ['GET', '/api/terminal-sessions', () => json(200, { items: [sessionFixture({ state: 'closed', close_reason: 'ended_by_operator' })], total: 1 })],
    ['GET', '/api/terminal-sessions/s1', () => json(200, serverS1)],
    ['POST', '/api/devices/d1/terminal-sessions', () => json(201, { session: sessionFixture(), ticket: 'tk-secret', ws_url: '/terminal/ws/s1' })],
    [
      'POST',
      '/api/terminal-sessions/s1/end',
      () => {
        serverS1 = CLOSED_S1;
        return json(200, CLOSED_S1);
      },
    ],
    ['GET', '/api/terminal-sessions/s1/transcript', () => new Response('transcript', { status: 200, headers: { 'content-type': 'text/plain' } })],
    [
      'POST',
      '/api/devices/d1/actions',
      () => json(201, { id: 'act9', device_id: 'd1', app_id: 'AV', kind: 'x', payload: {}, state: 'requested', result: {} }),
    ],
  ]);
}

async function startSession(user: ReturnType<typeof userEvent.setup>, mock: ReturnType<typeof routes>) {
  renderApp('/devices/d1/live-response');
  const form = await screen.findByRole('form', { name: 'Iniciar sessão de Live Response' });
  await user.type(within(form).getByLabelText('Finalidade da sessão'), 'investigar alerta 42');
  await user.click(within(form).getByRole('button', { name: 'Iniciar sessão' }));
  await waitFor(() => expect(mock.to('POST', '/api/devices/d1/terminal-sessions')).toHaveLength(1));
  await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(1));
}

beforeEach(() => {
  FakeWebSocket.instances = [];
  pane.props = null;
  pane.written = [];
  vi.stubGlobal('WebSocket', FakeWebSocket);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('Live Response: a partir do dispositivo', () => {
  it('the device header opens the reason dialog and keeps the history accessible', async () => {
    const user = userEvent.setup();
    routes({
      extra: [
        ['GET', '/api/devices/d1/policy', () => json(200, { effective: {}, desired: null, applied: null, in_sync: true })],
        ['GET', '/api/devices/d1/timeline', () => json(200, { buckets: [] })],
      ],
    });
    const first = renderApp('/devices/d1');
    await screen.findByRole('heading', { name: 'web-01', level: 1 });
    const header = screen.getByRole('heading', { name: 'web-01', level: 1 }).closest('header') as HTMLElement;

    await user.click(within(header).getByRole('button', { name: 'Live Response' }));
    const modal = await screen.findByRole('dialog', { name: 'Live Response · web-01' });
    expect(await within(modal).findByLabelText('Motivo')).toBeInTheDocument();
    expect(within(modal).getByRole('link', { name: 'Ver sessões e ações' })).toHaveAttribute('href', '/devices/d1/live-response');
    expect(within(modal).getByRole('button', { name: 'Iniciar sessão' })).toBeDisabled();
    first.unmount();

    renderApp('/devices/d1/live-response');
    expect(await screen.findByRole('heading', { name: 'Live Response · web-01', level: 1 })).toBeInTheDocument();
  });

  it('waits for the new tab before creating a session and only hands it off to the matching tab', async () => {
    const user = userEvent.setup();
    const mock = routes();
    const child = { closed: false, postMessage: vi.fn(), close: vi.fn() };
    const open = vi.spyOn(window, 'open').mockReturnValue(child as unknown as Window);
    renderApp('/devices/d1');
    await user.click(await screen.findByRole('button', { name: 'Live Response' }));
    const modal = await screen.findByRole('dialog');
    await user.type(await within(modal).findByLabelText('Motivo'), 'investigar alerta 42');
    await user.click(within(modal).getByRole('button', { name: 'Iniciar sessão' }));

    const message = (type: string, overrides: object = {}) => {
      const event = new MessageEvent('message', { data: { type, deviceId: 'd1', tenantId: makeUser().tenant_id, ...overrides }, origin: window.location.origin });
      Object.defineProperty(event, 'source', { value: child });
      window.dispatchEvent(event);
    };
    expect(open).toHaveBeenCalledWith('/devices/d1/live-response/console', '_blank');
    message('openedr.terminal.ready', { tenantId: 'other' });
    expect(mock.to('POST', '/api/devices/d1/terminal-sessions')).toHaveLength(0);
    message('openedr.terminal.ready');
    await waitFor(() => expect(child.postMessage).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'openedr.terminal.session', deviceId: 'd1', created: expect.objectContaining({ ticket: 'tk-secret' }) }),
      window.location.origin,
    ));
    expect(mock.to('POST', '/api/devices/d1/terminal-sessions')).toHaveLength(1);
    message('openedr.terminal.accepted', { sessionId: 's1' });
    await waitFor(() => expect(modal).not.toBeInTheDocument());
    expect(child.close).not.toHaveBeenCalled();
  });

  it('does not request a terminal session if the browser blocks the new tab', async () => {
    const user = userEvent.setup();
    const mock = routes();
    vi.spyOn(window, 'open').mockReturnValue(null);
    renderApp('/devices/d1');
    await user.click(await screen.findByRole('button', { name: 'Live Response' }));
    const modal = await screen.findByRole('dialog');
    await user.type(await within(modal).findByLabelText('Motivo'), 'investigar alerta 42');
    await user.click(within(modal).getByRole('button', { name: 'Iniciar sessão' }));
    expect(await within(modal).findByRole('alert')).toHaveTextContent('Permita a abertura de abas');
    expect(mock.to('POST', '/api/devices/d1/terminal-sessions')).toHaveLength(0);
  });

  it('the header button is disabled with the reason when the agent cannot open a terminal, absent for analysts', async () => {
    routes({ device: { present: false, presence_reason: 'offline' } as object });
    const first = renderApp('/devices/d1');
    const header = (await screen.findByRole('heading', { name: 'web-01', level: 1 })).closest('header') as HTMLElement;
    expect(within(header).getByRole('button', { name: 'Live Response' })).toBeDisabled();
    first.unmount();

    // A Windows agent that does not announce the terminal (the server refuses the session the same way).
    routes({ device: { os: 'windows', status: { capabilities: { schema: '1' } } } as object });
    const second = renderApp('/devices/d1');
    const winHeader = (await screen.findByRole('heading', { name: 'web-01', level: 1 })).closest('header') as HTMLElement;
    expect(within(winHeader).getByRole('button', { name: 'Live Response' })).toHaveAttribute('title', expect.stringMatching(/não oferece o terminal remoto/));
    second.unmount();

    installFetch([...sessionRoutes('analyst'), ['GET', '/api/devices/d1', () => json(200, deviceFixture())]]);
    renderApp('/devices/d1');
    const analystHeader = (await screen.findByRole('heading', { name: 'web-01', level: 1 })).closest('header') as HTMLElement;
    expect(within(analystHeader).queryByRole('link', { name: 'Live Response' })).not.toBeInTheDocument();
    expect(within(analystHeader).queryByRole('button', { name: 'Live Response' })).not.toBeInTheDocument();
  });

  it('the old list address opens the session history in Auditoria e histórico', async () => {
    routes();
    renderApp('/resposta');
    expect(await screen.findByRole('heading', { name: 'Auditoria e histórico', level: 1 })).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: 'Sessões de Live Response' })).toHaveAttribute('aria-selected', 'true');
    const table = await screen.findByRole('table', { name: 'Sessões de Live Response' });
    expect(within(table).getByText('investigar alerta 42')).toBeInTheDocument();
    expect(within(table).getByText('Encerrada pelo operador')).toBeInTheDocument();
    expect(within(table).getByRole('link', { name: 'web-01' })).toHaveAttribute('href', '/devices/d1');
  });
});

describe('Live Response: sessão', () => {
  it('starts a session, authenticates with the ticket outside the URL and relays I/O', async () => {
    const user = userEvent.setup();
    const mock = routes();
    await startSession(user, mock);
    expect(mock.to('POST', '/api/devices/d1/terminal-sessions')[0].body).toEqual({ purpose: 'investigar alerta 42' });

    const ws = socket();
    const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    expect(ws.url).toBe(`${scheme}//${window.location.host}/terminal/ws/s1`);
    expect(ws.url).not.toContain('tk-secret');
    expect(ws.binaryType).toBe('arraybuffer');

    act(() => ws.open());
    expect(JSON.parse(ws.sent[0] as string)).toEqual({ type: 'auth', ticket: 'tk-secret' });

    await waitFor(() => expect(pane.props).not.toBeNull()); // lazy pane mounted
    act(() => ws.say({ type: 'status', state: 'waiting_agent' }));
    expect(await screen.findByText(/Aguardando o agente conectar/)).toBeInTheDocument();
    expect(screen.getByText(/Expira em/)).toBeInTheDocument();

    act(() => ws.say({ type: 'status', state: 'connected' }));
    expect(await screen.findByText('Conectado')).toBeInTheDocument();
    // size reported by the pane before "connected" is sent right after it
    expect(Array.from(ws.sent[1] as Uint8Array)).toEqual([2, 0, 24, 0, 80]);

    act(() => ws.bytes(buf(1, 0x68, 0x69)));
    expect(new TextDecoder().decode(pane.written[0])).toBe('hi');

    act(() => pane.props!.onData('ls\r'));
    expect(Array.from(ws.sent.at(-1) as Uint8Array)).toEqual([0, 0x6c, 0x73, 0x0d]);

    act(() => pane.props!.onResize(30, 100));
    expect(Array.from(ws.sent.at(-1) as Uint8Array)).toEqual([2, 0, 30, 0, 100]);
  });

  it('after the relay says connected, reads the session again and keeps the badge and the counters current', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
      const mock = routes();
      await startSession(user, mock);
      const ws = socket();
      act(() => ws.open());
      act(() => ws.say({ type: 'status', state: 'waiting_agent' }));
      const bar = (await screen.findByText(/Aguardando o agente conectar/)).closest('.lr-bar') as HTMLElement;
      expect(within(bar).getByText('Aguardando o agente')).toBeInTheDocument();
      expect(within(bar).getByText(`↓ ${formatBytes(0)} · ↑ ${formatBytes(0)}`)).toBeInTheDocument();
      const reads = () => mock.to('GET', '/api/terminal-sessions/s1').length;
      const before = reads();

      // The agent joins: the relay already wrote state "connected" and the first bytes.
      serverS1 = { ...CONNECTED_S1, bytes_from_agent: 2048, bytes_to_agent: 12 };
      act(() => ws.say({ type: 'status', state: 'connected' }));
      expect(await within(bar).findByText('Conectada')).toBeInTheDocument();
      expect(within(bar).queryByText('Aguardando o agente')).not.toBeInTheDocument();
      expect(within(bar).getByText(`↓ ${formatBytes(2048)} · ↑ ${formatBytes(12)}`)).toBeInTheDocument();
      expect(reads()).toBe(before + 1);

      // And it keeps polling while the shell is open: the relay flushes the counters as the operator works.
      serverS1 = { ...CONNECTED_S1, bytes_from_agent: 5 * 1024 * 1024, bytes_to_agent: 300 };
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });
      expect(await within(bar).findByText(`↓ ${formatBytes(5 * 1024 * 1024)} · ↑ ${formatBytes(300)}`)).toBeInTheDocument();
      expect(reads()).toBe(before + 2);

      // An end through the API (another tab, an administrator) ends the console too.
      serverS1 = sessionFixture({ state: 'closed', close_reason: 'ended_by_admin', closed_at: '2026-10-22T10:20:00Z' });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(5000);
      });
      expect(await screen.findByText(`Sessão encerrada: ${closeReasonLabel('ended_by_admin')}`)).toBeInTheDocument();
      expect(ws.closed).toBe(1000);
    } finally {
      vi.useRealTimers();
    }
  });

  it('ends the session, records it and offers the transcript', async () => {
    const user = userEvent.setup();
    const created: { download: string }[] = [];
    Object.assign(URL, { createObjectURL: vi.fn(() => 'blob:x'), revokeObjectURL: vi.fn() });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      created.push({ download: this.download });
    });
    const mock = routes();
    await startSession(user, mock);
    const ws = socket();
    act(() => ws.open());
    act(() => ws.say({ type: 'status', state: 'connected' }));
    await screen.findByText('Conectado');

    await user.click(screen.getByRole('button', { name: 'Encerrar sessão' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Encerrar' }));

    expect(await screen.findByText(/Sessão encerrada: Encerrada pelo operador/)).toBeInTheDocument();
    expect(ws.sent.some((f) => f === '{"type":"end"}')).toBe(true);
    expect(mock.to('POST', '/api/terminal-sessions/s1/end')).toHaveLength(1);
    expect(ws.closed).toBe(1000);

    const terminalCard = screen.getByRole('region', { name: 'Terminal remoto' });
    await user.click(within(terminalCard).getByRole('button', { name: 'Baixar transcrição (.txt)' }));
    await waitFor(() => expect(mock.to('GET', '/api/terminal-sessions/s1/transcript')).toHaveLength(1));
    expect(mock.to('GET', '/api/terminal-sessions/s1/transcript')[0].query.get('format')).toBe('text');
    await waitFor(() => expect(created).toEqual([{ download: 'live-response-s1.txt' }]));
    expect(screen.getByRole('button', { name: 'Nova sessão' })).toBeInTheDocument();
  });

  it('shows pt-BR messages for relay errors and for a closed frame', async () => {
    const user = userEvent.setup();
    const mock = routes();
    await startSession(user, mock);
    const ws = socket();
    act(() => ws.open());
    act(() => ws.say({ type: 'error', code: 'auth_failed', message: 'x' }));
    expect(await screen.findByText(/Falha de autenticação no terminal/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Nova sessão' }));

    await user.type(screen.getByLabelText('Finalidade da sessão'), 'segunda sessão de teste');
    await user.click(screen.getByRole('button', { name: 'Iniciar sessão' }));
    await waitFor(() => expect(FakeWebSocket.instances).toHaveLength(2));
    const ws2 = FakeWebSocket.instances[1];
    act(() => ws2.open());
    act(() => ws2.say({ type: 'status', state: 'connected' }));
    act(() => ws2.say({ type: 'warning', code: 'idle', seconds_left: 60 }));
    expect(await screen.findByText(/será encerrada por inatividade em/)).toBeInTheDocument();
    act(() => ws2.say({ type: 'closed', reason: 'idle_timeout' }));
    expect(await screen.findByText('Sessão encerrada: Inatividade')).toBeInTheDocument();
  });

  it('disables the start form with the reason (MFA, not configured, role, offline)', async () => {
    routes({ status: { can_start: false, unavailable_reason: 'mfa_required', user_mfa_enabled: false } });
    const first = renderApp('/devices/d1/live-response');
    const form = await screen.findByRole('form', { name: 'Iniciar sessão de Live Response' });
    expect(within(form).getByText(/exige MFA ativo na sua conta/)).toBeInTheDocument();
    expect(within(form).getByRole('link', { name: 'Minha conta' })).toHaveAttribute('href', '/account');
    expect(within(form).getByRole('button', { name: 'Iniciar sessão' })).toBeDisabled();
    expect(within(form).getByLabelText('Finalidade da sessão')).toBeDisabled();
    first.unmount();

    routes({ status: { can_start: false, unavailable_reason: 'not_configured', configured: false } });
    const second = renderApp('/devices/d1/live-response');
    expect(await screen.findByText(/OPENEDR_TERMINAL_JWT_KEY/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Iniciar sessão' })).toBeDisabled();
    second.unmount();

    routes({ status: { can_start: false, unavailable_reason: 'role' } });
    const third = renderApp('/devices/d1/live-response');
    expect(await screen.findByText('Requer o papel Respondedor ou superior.')).toBeInTheDocument();
    third.unmount();

    routes({ device: { online: false } });
    const fourth = renderApp('/devices/d1/live-response');
    expect(await screen.findByText(/O dispositivo está offline: o terminal precisa que o agente esteja conectado\./)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Iniciar sessão' })).toBeDisabled();
    fourth.unmount();

    // Contract §10.3: the platform says why the device is not present.
    routes({ device: { online: true, present: false, presence_reason: 'superseded', state: 'superseded' } });
    const fifth = renderApp('/devices/d1/live-response');
    expect(await screen.findByText(/O dispositivo está substituído: o host se registrou de novo/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Iniciar sessão' })).toBeDisabled();
    fifth.unmount();

    routes({ device: { online: true, present: false, presence_reason: 'offline' } });
    renderApp('/devices/d1/live-response');
    expect(await screen.findByText(/O dispositivo está offline: o agente não busca comandos há mais de 5 minutos\./)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Iniciar sessão' })).toBeDisabled();
  });

  it('warns that the session will fail on a host whose responder is unavailable, but still starts it', async () => {
    const user = userEvent.setup();
    const health = {
      state: 'bad',
      reasons: ['responder_unavailable'],
      checks: [{ key: 'responder', state: 'bad', codes: ['responder_unavailable'], metrics: {} }],
    };
    const mock = routes({ device: { health } as object });
    await startSession(user, mock); // agent contract §13.1: the agent fails it with "responder indisponível"
    const notice = screen.getByText('As ações de resposta vão falhar neste host: responder indisponível.');
    expect(notice.closest('[role="status"]')).toHaveTextContent(/O terminal do Live Response, a LiveQuery/);
  });

  it('says when the actions run without root, and nothing for a connected or older agent', async () => {
    routes({ device: { health: { state: 'warning', reasons: ['responder_in_process'] } } as object });
    const first = renderApp('/devices/d1/live-response');
    expect(await screen.findByText(/As ações de resposta rodam sem privilégio de root neste host/)).toBeInTheDocument();
    first.unmount();

    routes({ device: { health: { state: 'good', reasons: [] } } as object });
    renderApp('/devices/d1/live-response');
    await screen.findByRole('form', { name: 'Iniciar sessão de Live Response' });
    expect(screen.queryByText(/responder indisponível|sem privilégio de root/)).not.toBeInTheDocument();
  });

  it('after a re-enrollment, tells the operator to rebind the responder', async () => {
    routes({ device: { health: { state: 'bad', reasons: ['responder_binding_mismatch'] } } as object });
    renderApp('/devices/d1/live-response');
    const notice = (await screen.findByText(/vínculo do responder diverge da identidade do agente/)).closest('[role="status"]');
    expect(notice).toHaveTextContent('As ações de resposta vão falhar neste host');
    expect(notice).toHaveTextContent(/sensor-responder rebind/);
    // Not a block: the session can still be requested (the button waits only for the purpose).
    const form = screen.getByRole('form', { name: 'Iniciar sessão de Live Response' });
    expect(within(form).getByLabelText('Finalidade da sessão')).not.toBeDisabled();
    await userEvent.setup().type(within(form).getByLabelText('Finalidade da sessão'), 'investigar alerta 42');
    expect(within(form).getByRole('button', { name: 'Iniciar sessão' })).not.toBeDisabled();
  });
});

describe('Live Response: ações de resposta', () => {
  it('isolates with exclusions using the agent payload', async () => {
    const user = userEvent.setup();
    const mock = routes();
    renderApp('/devices/d1/live-response');
    const form = await screen.findByRole('form', { name: 'Executar ação de resposta' });
    await user.selectOptions(within(form).getByLabelText('Ação de resposta'), 'isolate');
    expect(within(form).getByText(/IPv4 \/16 ou mais específica/)).toBeInTheDocument();
    await user.type(within(form).getByLabelText(/Exclusões de rede/), '10.20.0.0/16');
    await user.type(within(form).getByLabelText(/Motivo da ação/), 'contenção do incidente');
    await user.click(within(form).getByRole('button', { name: 'Enviar ação' }));
    expect(await screen.findByRole('link', { name: 'Acompanhar a ação' })).toHaveAttribute('href', '/response/actions/act9');
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'ISOLATION',
      kind: 'Isolation',
      payload: { enabled: true, exclusions: ['10.20.0.0/16'] },
      reason: 'contenção do incidente',
    });
  });

  it('rejects an obviously wrong exclusion on the client', async () => {
    const user = userEvent.setup();
    const mock = routes();
    renderApp('/devices/d1/live-response');
    const form = await screen.findByRole('form', { name: 'Executar ação de resposta' });
    await user.selectOptions(within(form).getByLabelText('Ação de resposta'), 'isolate');
    await user.type(within(form).getByLabelText(/Exclusões de rede/), '10.0.0.0/8');
    await user.type(within(form).getByLabelText(/Motivo da ação/), 'contenção');
    await user.click(within(form).getByRole('button', { name: 'Enviar ação' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(/mínimo \/16/);
    expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(0);
  });

  it('offers a Windows ScanNow without POSIX paths', async () => {
    const user = userEvent.setup();
    const mock = routes({ device: { os: 'windows' } });
    renderApp('/devices/d1/live-response');
    const form = await screen.findByRole('form', { name: 'Executar ação de resposta' });
    await user.selectOptions(within(form).getByLabelText('Ação de resposta'), 'scan');
    expect(within(form).queryByLabelText(/Caminhos da varredura/)).toBeNull();
    await user.type(within(form).getByLabelText('Nome da varredura (opcional)'), 'quick_scan');
    // A scan is routine on Windows too: an optional comment, no mandatory reason (lib/actionReason.ts).
    expect(within(form).queryByLabelText(/Motivo da ação/)).not.toBeInTheDocument();
    await user.type(within(form).getByLabelText(/Comentário \(opcional/), 'varredura rápida');
    await user.click(within(form).getByRole('button', { name: 'Enviar ação' }));
    await screen.findByRole('link', { name: 'Acompanhar a ação' });
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'AV',
      kind: 'ScanNow',
      payload: { name: 'quick_scan' },
      reason: 'Varredura antivírus sob demanda (rotina, pelo console). Comentário: varredura rápida',
    });
  });

  it('runs ScanNow with paths and lists RunCommands as unavailable', async () => {
    const user = userEvent.setup();
    const mock = routes();
    renderApp('/devices/d1/live-response');
    const form = await screen.findByRole('form', { name: 'Executar ação de resposta' });
    await user.selectOptions(within(form).getByLabelText('Ação de resposta'), 'scan');
    await user.type(within(form).getByLabelText('Nome da varredura (opcional)'), 'scan_tmp');
    await user.type(within(form).getByLabelText(/Caminhos da varredura/), '/tmp\n/home');
    // A scan is routine: no mandatory reason, an optional comment (lib/actionReason.ts).
    expect(within(form).queryByLabelText(/Motivo da ação/)).not.toBeInTheDocument();
    await user.type(within(form).getByLabelText(/Comentário \(opcional/), 'verificação rápida');
    await user.click(within(form).getByRole('button', { name: 'Enviar ação' }));
    await screen.findByRole('link', { name: 'Acompanhar a ação' });
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'AV',
      kind: 'ScanNow',
      payload: { name: 'scan_tmp', paths: ['/tmp', '/home'] },
      reason: 'Varredura antivírus sob demanda (rotina, pelo console). Comentário: verificação rápida',
    });

    const list = screen.getByRole('list', { name: 'Ações indisponíveis' });
    expect(
      within(list).getByText('Não oferecido: o agente só executa comandos pelo nome, da lista de permissão local do administrador.'),
    ).toBeInTheDocument();
    const select = within(form).getByLabelText('Ação de resposta');
    expect(within(select).queryByRole('option', { name: /RunCommands|Executar comandos/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /RunCommands/ })).not.toBeInTheDocument();
  });
});

describe('Live Response: quarentena', () => {
  it('says when the inventory was cut to the most recent files', async () => {
    routes({ extra: [['GET', '/api/devices/d1/quarantine', () => json(200, { ...QUARANTINE, truncated: true })]] });
    renderApp('/devices/d1/live-response');
    await screen.findByRole('table', { name: 'Arquivos em quarentena' });
    expect(screen.getByText(/só os mais recentes aparecem/)).toBeInTheDocument();
  });

  it('renders the inventory, requests a restore and shows pending actions', async () => {
    const user = userEvent.setup();
    const mock = routes();
    renderApp('/devices/d1/live-response');
    const table = await screen.findByRole('table', { name: 'Arquivos em quarentena' });
    expect(within(table).getByText('/tmp/eicar.com')).toBeInTheDocument();
    expect(within(table).getByTitle('a'.repeat(64))).toBeInTheDocument();
    const rows = within(table).getAllByRole('row');
    expect(within(rows[2]).getByText('Exclusão')).toBeInTheDocument();
    expect(within(rows[2]).getByRole('link', { name: 'Ver ação' })).toHaveAttribute('href', '/response/actions/act5');
    expect(within(rows[2]).queryByRole('button', { name: 'Restaurar' })).not.toBeInTheDocument();
    expect(screen.getByText(/dos últimos 30 dias/)).toBeInTheDocument();
    expect(screen.queryByText(/só os mais recentes aparecem/)).not.toBeInTheDocument();

    await user.click(within(rows[1]).getByRole('button', { name: 'Restaurar' }));
    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByRole('textbox'), 'falso positivo confirmado');
    await user.click(within(dialog).getByRole('button', { name: 'Solicitar restauração' }));
    expect(await screen.findByText(/Aguardando aprovação de outro administrador/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'AV',
      kind: 'QuarantineRestore',
      payload: { quarantineId: 'q1' },
      reason: 'falso positivo confirmado',
    });
  });
});

describe('TerminalChannel', () => {
  function channel() {
    const handlers = {
      onStatus: vi.fn(),
      onOutput: vi.fn(),
      onWarning: vi.fn(),
      onClosed: vi.fn(),
      onError: vi.fn(),
      onSocketClosed: vi.fn(),
    } satisfies TerminalHandlers;
    const ch = new TerminalChannel('/terminal/ws/abc', 'secret', handlers, FakeWebSocket as unknown as typeof WebSocket);
    return { ch, handlers, ws: FakeWebSocket.instances.at(-1)! };
  }

  it('frames resize and input as the relay expects', () => {
    expect(Array.from(resizeFrame(0x0102, 0x0304))).toEqual([2, 1, 2, 3, 4]);
    expect(Array.from(resizeFrame(40, 120))).toEqual([2, 0, 40, 0, 120]);
    expect(Array.from(inputFrame('é'))).toEqual([0, 0xc3, 0xa9]);
    const { ch, ws } = channel();
    ch.sendInput('x'); // not open yet: dropped
    ch.resize(10, 20);
    expect(ws.sent).toHaveLength(0);
    ws.open();
    ch.sendInput('x');
    ch.resize(10, 20);
    ch.end();
    expect(Array.from(ws.sent[1] as Uint8Array)).toEqual([0, 0x78]);
    expect(Array.from(ws.sent[2] as Uint8Array)).toEqual([2, 0, 10, 0, 20]);
    expect(ws.sent[3]).toBe('{"type":"end"}');
  });

  it('sends the ticket once, as the first text frame', () => {
    const { ws } = channel();
    expect(ws.url).not.toContain('secret');
    ws.open();
    ws.onopen?.();
    const auth = ws.sent.filter((f) => typeof f === 'string');
    expect(auth).toEqual(['{"type":"auth","ticket":"secret"}']);
  });

  it('strips the type byte from output and keeps multi-byte characters intact', () => {
    const { handlers, ws } = channel();
    ws.open();
    ws.bytes(buf(1, 0xe2, 0x82));
    ws.bytes(buf(1, 0xac));
    const decoder = new TextDecoder();
    const text = handlers.onOutput.mock.calls.map(([b]) => decoder.decode(b as Uint8Array, { stream: true })).join('');
    expect(text).toBe('€');
    ws.bytes(buf(9, 1, 2)); // unknown type: ignored
    ws.bytes(new ArrayBuffer(0));
    expect(handlers.onOutput).toHaveBeenCalledTimes(2);
  });

  it('dispatches control messages and ignores junk', () => {
    const { handlers, ws } = channel();
    ws.say({ type: 'status', state: 'waiting_agent' });
    ws.say({ type: 'status', state: 'bogus' });
    ws.say({ type: 'warning', code: 'idle', seconds_left: 30 });
    ws.say({ type: 'warning', code: 'max_duration', seconds_left: 45 });
    ws.say({ type: 'warning', code: 'bogus', seconds_left: 1 });
    ws.say({ type: 'closed', reason: 'max_duration' });
    ws.say({ type: 'error', code: 'ticket_expired', message: 'm' });
    ws.say('not json');
    ws.serverClose(4401);
    expect(handlers.onStatus.mock.calls).toEqual([['waiting_agent']]);
    expect(handlers.onWarning.mock.calls).toEqual([
      [30, 'idle'],
      [45, 'max_duration'],
    ]);
    expect(handlers.onClosed).toHaveBeenCalledWith('max_duration');
    expect(handlers.onError).toHaveBeenCalledWith('ticket_expired');
    expect(handlers.onSocketClosed).toHaveBeenCalledWith(4401);
  });

  it('close() detaches the handlers', () => {
    const { ch, handlers, ws } = channel();
    ws.open();
    ch.close();
    expect(ws.closed).toBe(1000);
    ws.say({ type: 'closed', reason: 'x' });
    expect(handlers.onClosed).not.toHaveBeenCalled();
  });

  it('builds the URL from the page location', () => {
    vi.stubGlobal('location', { protocol: 'https:', host: 'console.test' });
    expect(terminalSocketUrl('/terminal/ws/s1')).toBe('wss://console.test/terminal/ws/s1');
    vi.stubGlobal('location', { protocol: 'http:', host: 'localhost:5173' });
    expect(terminalSocketUrl('/terminal/ws/s1')).toBe('ws://localhost:5173/terminal/ws/s1');
  });
});

describe('labels', () => {
  it('maps close reasons with a fallback to the code', () => {
    expect(closeReasonLabel('agent_rejected:no_pty')).toBe('O agente recusou a sessão (no_pty)');
    expect(closeReasonLabel('agent_rejected:responder_unavailable')).toBe(
      'O agente não abriu a sessão: responder indisponível no host',
    );
    expect(closeReasonLabel('relay_restarted')).toBe('O relay foi reiniciado');
    expect(closeReasonLabel('something_new')).toBe('something_new');
    expect(formatClock(75)).toBe('01:15');
    expect(formatClock(3725)).toBe('1:02:05');
  });
});
