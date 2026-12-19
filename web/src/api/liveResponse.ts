import { api, saveBlob, seg } from './client';
import type { HashEntryChange } from './reputation';
import type { OffsetList } from './types';

/** Live Response: terminal sessions (relay), response-action catalog and quarantine inventory. */

export type TerminalState = 'pending' | 'connected' | 'closed' | 'failed' | 'expired';

export interface LiveResponseStatus {
  configured: boolean;
  mfa_required: boolean;
  user_mfa_enabled: boolean;
  can_start: boolean;
  unavailable_reason: null | 'not_configured' | 'mfa_required' | 'role';
  max_session_s: number;
  idle_timeout_s: number;
  token_ttl_s: number;
}

export interface TerminalSession {
  id: string;
  device_id: string;
  device_hostname: string | null;
  operator_id: string | null;
  operator_username: string | null;
  purpose: string;
  state: TerminalState;
  created_at: string;
  expires_at: string;
  agent_connected_at: string | null;
  operator_connected_at: string | null;
  closed_at: string | null;
  close_reason: string | null;
  bytes_from_agent: number;
  bytes_to_agent: number;
  action_id: string | null;
  action_state: string | null;
  max_session_s: number;
  idle_timeout_s: number;
  can_download_transcript: boolean;
  can_end: boolean;
}

export interface TerminalSessionCreated {
  session: TerminalSession;
  /** Single use, ~60 s. Never log it and never put it in a URL. */
  ticket: string;
  /** A path, e.g. "/terminal/ws/<session id>". */
  ws_url: string;
}

/** Where a "Restaurar e permitir" applies: the device, its static group or the whole organization. */
export type QuarantineAllowScope = 'device' | 'group' | 'tenant';

/** The live "Restaurar e permitir" of the file's SHA-256 that covers its device (a Reputação allow entry). */
export interface QuarantineAllow {
  id: string;
  state: 'active' | 'pending_approval';
  scope: QuarantineAllowScope;
  scope_target: string | null;
  expires_at: string | null;
}

export interface QuarantineAllowCreate {
  scope: QuarantineAllowScope;
  /** Optional validity (ISO 8601, in the future); the hash leaves the policy when it expires. */
  expires_at?: string | null;
  /** 4 to 256 characters: the audit's reason and the Reputação entry's comment. */
  reason: string;
}

export interface QuarantineItem {
  quarantine_id: string;
  threat_name: string;
  threat_type: string;
  path: string;
  sha256: string;
  correlation_id: string;
  quarantined_at: string;
  event_id: string;
  pending_action: { id: string; kind: 'QuarantineRestore' | 'QuarantineDelete'; state: string } | null;
  allow?: QuarantineAllow | null;
}

export interface QuarantineInventory {
  items: QuarantineItem[];
  window_days: number;
  removed: { restored: number; deleted: number };
  /** More quarantined files in the window than the server returns: only the most recent are listed. */
  truncated?: boolean;
}

export type QuarantineState = 'in_vault' | 'restored' | 'deleted';

/** One file that went through a device's vault (`GET /api/quarantine`). */
export interface FleetQuarantineItem {
  device_id: string;
  hostname: string;
  quarantine_id: string;
  state: QuarantineState;
  /** When it was restored or deleted (null while in the vault). */
  state_at: string | null;
  /** What restored it: `action` (an operator) or the agent's trigger (e.g. `rescan_content`). */
  restored_by: string;
  threat_name: string;
  threat_type: string;
  path: string;
  sha256: string;
  trigger: string;
  quarantined_at: string;
  event_id: string;
  alert_id: string | null;
  pending_action: { id: string; kind: 'QuarantineRestore' | 'QuarantineDelete'; state: string } | null;
  /** Present on the page's items: the "Restaurar e permitir" pending or waiting for the agent, else null. */
  allow?: QuarantineAllow | null;
}

export interface FleetQuarantine {
  items: FleetQuarantineItem[];
  total: number;
  counts: Record<QuarantineState, number>;
  window_days: number;
  truncated: boolean;
}

export interface FleetQuarantineQuery {
  days?: number;
  state?: QuarantineState | '';
  q?: string;
  device_id?: string;
  quarantine_id?: string;
  limit?: number;
  offset?: number;
}

export interface ResponseActionInfo {
  app_id: string;
  kind: string;
  min_role: 'viewer' | 'analyst' | 'responder' | 'admin';
  needs_approval: boolean;
  available: boolean;
  unavailable_reason: string | null;
  note: string | null;
  /** Platforms whose agent runs it (contract C4). */
  platforms?: string[];
}

export type TranscriptFormat = 'text' | 'jsonl';

export interface SessionListQuery {
  device_id?: string;
  state?: string;
  limit?: number;
  offset?: number;
}

export const liveResponseApi = {
  status: (signal?: AbortSignal) => api.get<LiveResponseStatus>('/api/live-response/status', undefined, signal),
  createSession: (deviceId: string, purpose: string) =>
    api.post<TerminalSessionCreated>(`/api/devices/${seg(deviceId)}/terminal-sessions`, { purpose }),
  ticket: (sessionId: string) =>
    api.post<{ ticket: string; ws_url: string }>(`/api/terminal-sessions/${seg(sessionId)}/ticket`),
  get: (sessionId: string, signal?: AbortSignal) =>
    api.get<TerminalSession>(`/api/terminal-sessions/${seg(sessionId)}`, undefined, signal),
  list: (query: SessionListQuery, signal?: AbortSignal) =>
    api.get<OffsetList<TerminalSession>>('/api/terminal-sessions', { ...query }, signal),
  listForDevice: (deviceId: string, query: { limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<OffsetList<TerminalSession>>(`/api/devices/${seg(deviceId)}/terminal-sessions`, { ...query }, signal),
  end: (sessionId: string) => api.post<TerminalSession>(`/api/terminal-sessions/${seg(sessionId)}/end`),
  async downloadTranscript(sessionId: string, format: TranscriptFormat): Promise<void> {
    const { blob } = await api.download(`/api/terminal-sessions/${seg(sessionId)}/transcript`, { format });
    saveBlob(blob, `live-response-${sessionId}.${format === 'text' ? 'txt' : 'jsonl'}`);
  },
  /** The catalog; with `os`, only what a device of that platform runs (contract C4: Windows = Isolation, RunCommands, Cancel);
   * with `deviceId`, what that device runs given the capabilities its agent announces. */
  responseActions: (signal?: AbortSignal, os?: string, deviceId?: string) =>
    api.get<{ items: ResponseActionInfo[] }>(
      '/api/response-actions',
      deviceId ? { device_id: deviceId } : os ? { os } : undefined,
      signal,
    ),
  quarantine: (deviceId: string, signal?: AbortSignal) =>
    api.get<QuarantineInventory>(`/api/devices/${seg(deviceId)}/quarantine`, undefined, signal),
  /**
   * "Restaurar e permitir": the file's SHA-256 goes to the Reputação allow list and to the signed exclusions of the
   * devices of the scope; the agent releases the file from its vault when the policy arrives (no restore action).
   */
  allowQuarantined: (deviceId: string, quarantineId: string, body: QuarantineAllowCreate) =>
    api.post<HashEntryChange>(`/api/devices/${seg(deviceId)}/quarantine/${seg(quarantineId)}/allow`, body),
  /** The tenant's quarantined files with their state (or one device's, or one quarantine id). */
  fleetQuarantine: (query: FleetQuarantineQuery, signal?: AbortSignal) =>
    api.get<FleetQuarantine>('/api/quarantine', { ...query, state: query.state || undefined, q: query.q?.trim() || undefined }, signal),
};

// ------------------------------------------------------------------ operator WebSocket

export type RelayState = 'waiting_agent' | 'connected';

export interface TerminalHandlers {
  onStatus: (state: RelayState) => void;
  /** Terminal output (the 0x01 type byte already removed). */
  onOutput: (bytes: Uint8Array) => void;
  /** `code`: 'idle' (no keystroke) or 'max_duration' (the session's time is running out). */
  onWarning: (secondsLeft: number, code: 'idle' | 'max_duration') => void;
  onClosed: (reason: string) => void;
  onError: (code: string) => void;
  /** The socket closed (any cause); `code` is the WebSocket close code. */
  onSocketClosed?: (code: number) => void;
}

const FRAME_INPUT = 0x00;
const FRAME_OUTPUT = 0x01;
const FRAME_RESIZE = 0x02;

const ENCODER = new TextEncoder();

/** Frame browser -> relay: 0x00 + UTF-8 input. */
export function inputFrame(text: string): Uint8Array<ArrayBuffer> {
  const data = ENCODER.encode(text);
  const frame = new Uint8Array(data.length + 1);
  frame[0] = FRAME_INPUT;
  frame.set(data, 1);
  return frame;
}

/** Frame browser -> relay: 0x02 + rows (uint16 BE) + cols (uint16 BE). */
export function resizeFrame(rows: number, cols: number): Uint8Array<ArrayBuffer> {
  const clamp = (n: number) => Math.max(1, Math.min(0xffff, Math.trunc(n)));
  const frame = new Uint8Array(5);
  const view = new DataView(frame.buffer);
  frame[0] = FRAME_RESIZE;
  view.setUint16(1, clamp(rows), false);
  view.setUint16(3, clamp(cols), false);
  return frame;
}

export function terminalSocketUrl(wsPath: string): string {
  const scheme = globalThis.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${scheme}//${globalThis.location.host}${wsPath}`;
}

/** Operator side of the relay. The ticket goes in the first TEXT frame, never in the URL. */
export class TerminalChannel {
  private readonly ws: WebSocket;
  private ticket: string | null;
  private closedByUs = false;

  constructor(
    wsPath: string,
    ticket: string,
    private readonly handlers: TerminalHandlers,
    WebSocketImpl: typeof WebSocket = globalThis.WebSocket,
  ) {
    this.ticket = ticket;
    this.ws = new WebSocketImpl(terminalSocketUrl(wsPath));
    this.ws.binaryType = 'arraybuffer';
    this.ws.onopen = () => {
      const t = this.ticket;
      this.ticket = null;
      if (t !== null) this.ws.send(JSON.stringify({ type: 'auth', ticket: t }));
    };
    this.ws.onmessage = (ev: MessageEvent) => this.receive(ev.data as unknown);
    this.ws.onclose = (ev: CloseEvent) => {
      this.ticket = null;
      this.handlers.onSocketClosed?.(ev.code);
    };
  }

  private receive(data: unknown): void {
    if (typeof data === 'string') {
      let msg: unknown;
      try {
        msg = JSON.parse(data);
      } catch {
        return;
      }
      if (!msg || typeof msg !== 'object') return;
      const m = msg as Record<string, unknown>;
      switch (m.type) {
        case 'status':
          if (m.state === 'waiting_agent' || m.state === 'connected') this.handlers.onStatus(m.state);
          break;
        case 'warning':
          if (m.code === 'idle' || m.code === 'max_duration')
            this.handlers.onWarning(typeof m.seconds_left === 'number' ? m.seconds_left : 0, m.code);
          break;
        case 'closed':
          this.handlers.onClosed(typeof m.reason === 'string' ? m.reason : '');
          break;
        case 'error':
          this.handlers.onError(typeof m.code === 'string' ? m.code : 'unknown');
          break;
        default:
          break;
      }
      return;
    }
    const bytes =
      data instanceof ArrayBuffer ? new Uint8Array(data) : ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : null;
    if (bytes && bytes.length > 0 && bytes[0] === FRAME_OUTPUT) this.handlers.onOutput(bytes.subarray(1));
  }

  private get open(): boolean {
    return this.ws.readyState === 1;
  }

  sendInput(text: string): void {
    if (this.open && text) this.ws.send(inputFrame(text));
  }

  resize(rows: number, cols: number): void {
    if (this.open) this.ws.send(resizeFrame(rows, cols));
  }

  /** Asks the relay to end the session. */
  end(): void {
    if (this.open) this.ws.send(JSON.stringify({ type: 'end' }));
  }

  /** Closes the socket without ending the session explicitly (the relay ends it on disconnect). */
  close(): void {
    if (this.closedByUs) return;
    this.closedByUs = true;
    this.ws.onopen = null;
    this.ws.onmessage = null;
    this.ws.onclose = null;
    if (this.ws.readyState === 0 || this.ws.readyState === 1) this.ws.close(1000);
  }
}
