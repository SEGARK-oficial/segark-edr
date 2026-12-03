import { lazy, Suspense, useCallback, useEffect, useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { ApiError } from '../../api/client';
import {
  liveResponseApi,
  TerminalChannel,
  type LiveResponseStatus,
  type RelayState,
  type TerminalSession,
  type TerminalSessionCreated,
} from '../../api/liveResponse';
import type { Device } from '../../api/types';
import { ConfirmButton } from '../../components/ConfirmButton';
import { NavigationGuard } from '../../components/NavigationGuard';
import { Card, Field, InlineError, Loading, Time } from '../../components/ui';
import { parseDate, formatBytes } from '../../lib/format';
import { presenceText } from '../../lib/labels';
import { TerminalStateBadge, TranscriptButtons } from './SessionsHistory';
import { closeReasonLabel, formatClock, relayErrorLabel } from './labels';

const TerminalPane = lazy(() => import('./TerminalPane'));

export const PURPOSE_MIN = 8;
export const PURPOSE_MAX = 500;
// Session polling: faster while waiting for the agent, slower once the shell is up (counters, badge).
const PENDING_POLL_MS = 3000;
const CONNECTED_POLL_MS = 5000;

type Phase = 'idle' | 'live' | 'ended';

const START_ERROR: Record<string, string> = {
  mfa_required: 'O Live Response exige MFA ativo na sua conta.',
  not_configured: 'O Live Response não está configurado nesta plataforma.',
  device_offline:
    'O dispositivo está offline: o agente não busca comandos há mais de 5 minutos (o terminal precisa que o agente esteja conectado).',
  invalid_state: 'O dispositivo não está ativo.',
  too_many_sessions: 'Este dispositivo já tem o máximo de sessões abertas que o agente aceita. Encerre uma antes de abrir outra.',
};

function startErrorText(err: unknown): string | null {
  if (err instanceof ApiError && Object.prototype.hasOwnProperty.call(START_ERROR, err.code)) return START_ERROR[err.code];
  return null;
}

/** Why the start form is disabled, or null when a session may be started. */
export function startBlockReason(status: LiveResponseStatus, device: Device): React.ReactNode {
  switch (status.unavailable_reason) {
    case 'not_configured':
      return 'O Live Response não está configurado nesta plataforma (chave do terminal ausente: OPENEDR_TERMINAL_JWT_KEY).';
    case 'mfa_required':
      return (
        <>
          O Live Response exige MFA ativo na sua conta. Ative em <Link to="/account">Minha conta</Link>.
        </>
      );
    case 'role':
      return 'Requer o papel Respondedor ou superior.';
    default:
      break;
  }
  if (!status.can_start) return 'O Live Response não está disponível para a sua conta.';
  // Contract §10.3: the platform says why (substituído, removido, revogado, offline...).
  if (device.present === false) return presenceText(device.presence_reason);
  if (device.state !== 'active') return 'O dispositivo não está ativo.';
  if (!device.online) return 'O dispositivo está offline: o terminal precisa que o agente esteja conectado.';
  return null;
}

export function SessionConsole({
  device,
  status,
  onChanged,
  handoff,
  waitingForHandoff = false,
}: {
  device: Device;
  status: LiveResponseStatus;
  onChanged: () => void;
  handoff?: TerminalSessionCreated | null;
  waitingForHandoff?: boolean;
}) {
  const [phase, setPhase] = useState<Phase>('idle');
  const [session, setSession] = useState<TerminalSession | null>(null);
  const [relay, setRelay] = useState<RelayState | null>(null);
  const [connectedAt, setConnectedAt] = useState<number | null>(null);
  const [idleDeadline, setIdleDeadline] = useState<number | null>(null);
  const [now, setNow] = useState(() => Date.now());
  const [closeReason, setCloseReason] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [purpose, setPurpose] = useState('');
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<unknown>(null);

  const channelRef = useRef<TerminalChannel | null>(null);
  const sinkRef = useRef<((bytes: Uint8Array) => void) | null>(null);
  const pendingRef = useRef<Uint8Array[]>([]);
  const sizeRef = useRef<{ rows: number; cols: number } | null>(null);
  const phaseRef = useRef<Phase>('idle');
  const relayRef = useRef<RelayState | null>(null);
  const sessionIdRef = useRef<string | null>(null);
  const onChangedRef = useRef(onChanged);
  useEffect(() => {
    onChangedRef.current = onChanged;
  }, [onChanged]);

  const finish = useCallback((reason: string | null, message?: string) => {
    if (phaseRef.current !== 'live') return;
    phaseRef.current = 'ended';
    setPhase('ended');
    setCloseReason(reason);
    if (message) setNotice(message);
    setIdleDeadline(null);
    channelRef.current?.close();
    channelRef.current = null;
    const id = sessionIdRef.current;
    if (id) {
      liveResponseApi.get(id).then(
        (s) => setSession(s),
        () => undefined,
      );
    }
    onChangedRef.current();
  }, []);

  const onData = useCallback((text: string) => {
    channelRef.current?.sendInput(text);
    setIdleDeadline(null);
  }, []);

  const onResize = useCallback((rows: number, cols: number) => {
    sizeRef.current = { rows, cols };
    if (relayRef.current === 'connected') channelRef.current?.resize(rows, cols);
  }, []);

  const registerSink = useCallback((write: ((bytes: Uint8Array) => void) | null) => {
    sinkRef.current = write;
    if (write) {
      for (const chunk of pendingRef.current) write(chunk);
      pendingRef.current = [];
    }
  }, []);

  const open = useCallback((created: TerminalSessionCreated) => {
    sessionIdRef.current = created.session.id;
    phaseRef.current = 'live';
    relayRef.current = null;
    pendingRef.current = [];
    setSession(created.session);
    setRelay(null);
    setConnectedAt(null);
    setIdleDeadline(null);
    setCloseReason(null);
    setNotice(null);
    setNow(Date.now());
    setPhase('live');
    channelRef.current = new TerminalChannel(created.ws_url, created.ticket, {
      onStatus: (state) => {
        relayRef.current = state;
        setRelay(state);
        if (state === 'connected') {
          setConnectedAt(Date.now());
          const size = sizeRef.current;
          if (size) channelRef.current?.resize(size.rows, size.cols);
        }
      },
      onOutput: (bytes) => {
        if (sinkRef.current) sinkRef.current(bytes);
        else pendingRef.current.push(bytes.slice());
      },
      onWarning: (secondsLeft, code) => {
        if (code === 'idle') setIdleDeadline(Date.now() + secondsLeft * 1000);
        else setNotice(`A sessão atinge a duração máxima em ${secondsLeft}s e será encerrada.`);
      },
      onClosed: (reason) => finish(reason),
      onError: (code) => finish(null, relayErrorLabel(code)),
      onSocketClosed: () => finish(null, 'A conexão com o terminal foi perdida.'),
    });
  }, [finish]);

  const accepted = useRef(false);
  const controls = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!handoff || accepted.current) return;
    accepted.current = true;
    open(handoff);
  }, [handoff, open]);

  const start = async (e: FormEvent) => {
    e.preventDefault();
    const text = purpose.trim();
    if (text.length < PURPOSE_MIN || text.length > PURPOSE_MAX) return;
    setStarting(true);
    setStartError(null);
    try {
      open(await liveResponseApi.createSession(device.id, text));
      onChanged();
    } catch (err) {
      setStartError(err);
    } finally {
      setStarting(false);
    }
  };

  const endSession = async () => {
    const id = sessionIdRef.current;
    if (!id) return null;
    channelRef.current?.end();
    return liveResponseApi.end(id);
  };

  const reset = () => {
    phaseRef.current = 'idle';
    sessionIdRef.current = null;
    pendingRef.current = [];
    setPhase('idle');
    setSession(null);
    setRelay(null);
    setConnectedAt(null);
    setCloseReason(null);
    setNotice(null);
    setPurpose('');
  };

  // Clock for the timers and the countdowns.
  useEffect(() => {
    if (phase !== 'live') return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [phase]);

  // Poll the session while it is live. Before the agent connects it may reject or never show up; after,
  // the badge, the byte counters and an end through the API (another tab, an admin) come from here: the
  // relay only says "connected" once and never sends the counters.
  const sessionId = session?.id;
  const connected = relay === 'connected';
  useEffect(() => {
    if (phase !== 'live' || !sessionId) return;
    let cancelled = false;
    const refresh = () =>
      liveResponseApi.get(sessionId).then(
        (s) => {
          if (cancelled || phaseRef.current !== 'live') return;
          setSession(s);
          if (s.state === 'failed' || s.state === 'expired' || s.state === 'closed') finish(s.close_reason);
        },
        () => undefined,
      );
    // The relay records the agent's arrival before it tells the console: read the new state right away.
    if (connected) void refresh();
    const timer = window.setInterval(refresh, connected ? CONNECTED_POLL_MS : PENDING_POLL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [phase, connected, sessionId, finish]);

  // Leaving the page with a live session asks first: see the NavigationGuard in the markup below.

  // Unmount: the relay ends the session when the operator disconnects.
  useEffect(
    () => () => {
      channelRef.current?.close();
      channelRef.current = null;
    },
    [],
  );

  const block = startBlockReason(status, device);
  const purposeLen = purpose.trim().length;
  const purposeOk = purposeLen >= PURPOSE_MIN && purposeLen <= PURPOSE_MAX;

  if (phase === 'idle' && waitingForHandoff) return <Loading text="Aguardando o início pelo dispositivo…" />;

  if (phase === 'idle') {
    const friendly = startErrorText(startError);
    return (
      <Card title="Terminal remoto">
        <form className="stack lr-start" aria-label="Iniciar sessão de Live Response" onSubmit={(e) => void start(e)}>
          {block ? (
            <div className="state state-warning" role="note">
              {block}
            </div>
          ) : null}
          <Field
            label="Finalidade da sessão"
            hint={
              <>
                A sessão é auditada; tudo o que for digitado e exibido fica gravado na transcrição. Expira após{' '}
                {Math.round(status.idle_timeout_s / 60)} min sem digitação ou {Math.round(status.max_session_s / 60)} min no total.
              </>
            }
          >
            <textarea
              rows={3}
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              minLength={PURPOSE_MIN}
              maxLength={PURPOSE_MAX}
              required
              disabled={!!block}
              placeholder="Ex.: investigar o alerta de execução suspeita em /tmp"
            />
          </Field>
          <div className="lr-counter" aria-live="off">
            {purposeLen}/{PURPOSE_MAX} caracteres (mínimo {PURPOSE_MIN})
          </div>
          {friendly ? (
            <div className="inline-error" role="alert">
              {friendly}
            </div>
          ) : (
            <InlineError error={startError} />
          )}
          <div>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={!!block || starting || !purposeOk}
              title={block ? 'Indisponível: veja o aviso acima.' : undefined}
            >
              {starting ? 'Iniciando…' : 'Iniciar sessão'}
            </button>
          </div>
        </form>
      </Card>
    );
  }

  const live = phase === 'live';
  const max = session?.max_session_s ?? status.max_session_s;
  const elapsed = connectedAt ? (now - connectedAt) / 1000 : 0;
  const expires = parseDate(session?.expires_at);
  const untilExpiry = expires ? (expires.getTime() - now) / 1000 : null;
  const idleLeft = idleDeadline ? Math.max(0, Math.ceil((idleDeadline - now) / 1000)) : null;

  let line: string;
  if (!live) line = `Sessão encerrada: ${closeReasonLabel(closeReason ?? session?.close_reason)}`;
  else if (relay === 'connected') line = 'Conectado';
  else if (relay === 'waiting_agent')
    line = 'Aguardando o agente conectar… (o agente busca comandos periodicamente; pode levar até ~2 min)';
  else line = 'Conectando ao relay…';

  return (
    <Card title="Terminal remoto" className="lr-terminal-card">
      <NavigationGuard when={phase === 'live'} title="Encerrar a sessão de Live Response?" leaveLabel="Sair e encerrar" stayLabel="Continuar na sessão">
        <p>Há um terminal aberto neste dispositivo. Sair desta página encerra a sessão; a gravação fica no histórico.</p>
      </NavigationGuard>
      {live ? (
        // Always in view while the shell is open: everything typed and shown is recorded.
        <div className="lr-recording" role="note" aria-label="Sessão gravada">
          <span className="lr-rec-dot" aria-hidden="true" />
          <div>
            <strong>Sessão gravada e auditada.</strong> Tudo o que for digitado e exibido neste terminal fica na
            transcrição{session?.purpose ? <> · finalidade: <span className="lr-purpose-inline">{session.purpose}</span></> : null}
          </div>
        </div>
      ) : null}
      <div className="lr-bar" ref={controls} tabIndex={-1} aria-label="Controles da sessão">
        <div className={waitingForHandoff && connected && live ? 'sr-only' : undefined} role="status" aria-live="polite">
          {line}
          {live && relay !== 'connected' && untilExpiry !== null ? (
            <span className="muted"> Expira em {formatClock(untilExpiry)}.</span>
          ) : null}
        </div>
        <span className="lr-spacer" />
        {session ? <TerminalStateBadge state={waitingForHandoff && connected && live ? 'connected' : session.state} /> : null}
        {live && relay === 'connected' ? (
          <>
            <span className="lr-timer" title="Tempo desde a conexão">
              {formatClock(elapsed)}
            </span>
            <span className="muted" title="Tempo restante até a duração máxima">
              restam {formatClock(max - elapsed)}
            </span>
          </>
        ) : null}
        {session ? (
          <span className="muted" title="Recebido do agente / enviado ao agente">
            ↓ {formatBytes(session.bytes_from_agent)} · ↑ {formatBytes(session.bytes_to_agent)}
          </span>
        ) : null}
        {live ? (
          <ConfirmButton
            small
            tone="danger"
            label="Encerrar sessão"
            title="Encerrar a sessão de Live Response"
            description="O shell no host é finalizado e a sessão é encerrada. A transcrição fica disponível."
            confirmLabel="Encerrar"
            onConfirm={endSession}
            onDone={(s) => {
              if (s) setSession(s as TerminalSession);
              finish('ended_by_operator');
            }}
          />
        ) : null}
      </div>
      {live && idleLeft !== null ? (
        <div className="state state-warning" role="alert">
          Sessão inativa: será encerrada por inatividade em {idleLeft}s. Digite algo para mantê-la aberta.
        </div>
      ) : null}
      {notice ? (
        <div className="state state-error" role="alert">
          {notice}
        </div>
      ) : null}
      {live ? <p className="muted small lr-key-hint">Alt + Esc volta aos controles da sessão.</p> : null}
      <div className="lr-terminal-wrap" onKeyDownCapture={(e) => {
        if (e.altKey && e.key === 'Escape') {
          e.preventDefault();
          e.stopPropagation();
          controls.current?.focus();
        }
      }}>
        <Suspense fallback={<Loading text="Carregando o terminal…" />}>
          <TerminalPane onData={onData} onResize={onResize} registerSink={registerSink} readOnly={!live || relay !== 'connected'} />
        </Suspense>
      </div>
      {!live ? (
        <div className="lr-bar">
          {session ? <TranscriptButtons session={session} small={false} /> : null}
          {!waitingForHandoff ? <button type="button" className="btn btn-primary" onClick={reset}>Nova sessão</button> : null}
          {session?.closed_at ? (
            <span className="muted">
              Encerrada em <Time value={session.closed_at} />
            </span>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}
