import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useEffect } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { TerminalSession } from '../../api/liveResponse';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import type { TerminalPaneProps } from './TerminalPane';

// The recorded-session banner of the Live Response terminal (design-system round). A minimal
// harness of its own: liveResponse.test.tsx belongs to the Live Response team.

vi.mock('./TerminalPane', () => ({
  default: function FakePane({ onResize, registerSink }: TerminalPaneProps) {
    useEffect(() => {
      registerSink(() => undefined);
      onResize(24, 80);
      return () => registerSink(null);
    }, [onResize, registerSink]);
    return <div data-testid="terminal" />;
  },
}));

class FakeWebSocket {
  static last: FakeWebSocket | null = null;
  readyState = 0;
  binaryType = 'blob';
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  constructor(public url: string) {
    FakeWebSocket.last = this;
  }
  send() {}
  close() {
    this.readyState = 3;
  }
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  say(msg: unknown) {
    this.onmessage?.({ data: JSON.stringify(msg) });
  }
}

function session(overrides: Partial<TerminalSession> = {}): TerminalSession {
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

beforeEach(() => {
  FakeWebSocket.last = null;
  vi.stubGlobal('WebSocket', FakeWebSocket);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('Live Response: aviso de sessão gravada', () => {
  it('stays in view with the purpose while the shell is open, and goes away when it ends', async () => {
    const user = userEvent.setup();
    const closed = session({ state: 'closed', close_reason: 'ended_by_operator' });
    let ended = false;
    installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/devices/d1', () => json(200, deviceFixture())],
      [
        'GET',
        '/api/live-response/status',
        () =>
          json(200, {
            configured: true,
            mfa_required: false,
            user_mfa_enabled: true,
            can_start: true,
            unavailable_reason: null,
            max_session_s: 3600,
            idle_timeout_s: 900,
            token_ttl_s: 300,
          }),
      ],
      ['GET', '/api/response-actions', () => json(200, { items: [] })],
      ['GET', '/api/devices/d1/quarantine', () => json(200, { window_days: 30, removed: { restored: 0, deleted: 0 }, items: [] })],
      ['GET', '/api/devices/d1/terminal-sessions', () => json(200, { items: [], total: 0 })],
      // The console reads the session again once the agent joins: connected until it is ended.
      ['GET', '/api/terminal-sessions/s1', () => json(200, ended ? closed : session({ state: 'connected' }))],
      ['POST', '/api/devices/d1/terminal-sessions', () => json(201, { session: session(), ticket: 'tk', ws_url: '/terminal/ws/s1' })],
      [
        'POST',
        '/api/terminal-sessions/s1/end',
        () => {
          ended = true;
          return json(200, closed);
        },
      ],
    ]);
    renderApp('/devices/d1/live-response');
    const form = await screen.findByRole('form', { name: 'Iniciar sessão de Live Response' });
    expect(screen.queryByRole('note', { name: 'Sessão gravada' })).not.toBeInTheDocument();
    await user.type(within(form).getByLabelText('Finalidade da sessão'), 'investigar alerta 42');
    await user.click(within(form).getByRole('button', { name: 'Iniciar sessão' }));
    await waitFor(() => expect(FakeWebSocket.last).not.toBeNull());
    act(() => FakeWebSocket.last!.open());
    act(() => FakeWebSocket.last!.say({ type: 'status', state: 'connected' }));
    await screen.findByText('Conectado');

    const banner = screen.getByRole('note', { name: 'Sessão gravada' });
    expect(banner).toHaveTextContent('Sessão gravada e auditada.');
    expect(banner).toHaveTextContent('finalidade: investigar alerta 42');

    await user.click(screen.getByRole('button', { name: 'Encerrar sessão' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Encerrar' }));
    expect(await screen.findByText(/Sessão encerrada/)).toBeInTheDocument();
    expect(screen.queryByRole('note', { name: 'Sessão gravada' })).not.toBeInTheDocument();
  });
});
