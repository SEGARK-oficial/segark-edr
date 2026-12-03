import type { TerminalSession, TerminalState } from '../../api/liveResponse';
import { parseDate } from '../../lib/format';
import type { Tone } from '../../components/ui';

export const TERMINAL_STATE_LABEL: Record<TerminalState, string> = {
  pending: 'Aguardando o agente',
  connected: 'Conectada',
  closed: 'Encerrada',
  failed: 'Falhou',
  expired: 'Expirada',
};

export const TERMINAL_STATE_TONE: Record<TerminalState, Tone> = {
  pending: 'pending',
  connected: 'success',
  closed: 'neutral',
  failed: 'danger',
  expired: 'neutral',
};

const CLOSE_REASON_LABEL: Record<string, string> = {
  ended_by_operator: 'Encerrada pelo operador',
  ended_by_admin: 'Encerrada por um administrador',
  operator_disconnected: 'O navegador do operador desconectou',
  agent_disconnected: 'O agente encerrou (shell finalizado ou conexão perdida)',
  idle_timeout: 'Inatividade',
  max_duration: 'Duração máxima atingida',
  agent_did_not_connect: 'O agente não conectou a tempo',
  agent_rejected: 'O agente recusou a sessão',
  relay_restarted: 'O relay foi reiniciado',
  action_cancelled: 'Ação cancelada',
};

export function closeReasonLabel(code: string | null | undefined): string {
  if (!code) return '—';
  if (code.startsWith('agent_rejected:')) {
    const detail = code.slice('agent_rejected:'.length).trim();
    // Agent contract §13.1: the root service sensor-responder was down; the agent never runs the shell itself.
    if (detail === 'responder_unavailable') return 'O agente não abriu a sessão: responder indisponível no host';
    return detail ? `O agente recusou a sessão (${detail})` : CLOSE_REASON_LABEL.agent_rejected;
  }
  return Object.prototype.hasOwnProperty.call(CLOSE_REASON_LABEL, code) ? CLOSE_REASON_LABEL[code] : code;
}

const RELAY_ERROR_LABEL: Record<string, string> = {
  auth_failed: 'Falha de autenticação no terminal. Inicie uma nova sessão.',
  ticket_expired: 'O ticket de conexão expirou. Inicie uma nova sessão.',
  operator_already_connected: 'Esta sessão já está aberta em outra aba ou janela.',
  session_closed: 'A sessão já foi encerrada.',
};

export function relayErrorLabel(code: string): string {
  return Object.prototype.hasOwnProperty.call(RELAY_ERROR_LABEL, code) ? RELAY_ERROR_LABEL[code] : `Erro do terminal (${code}).`;
}

/** "mm:ss" (or "h:mm:ss" past one hour). */
export function formatClock(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const mm = String(m).padStart(2, '0');
  const ss = String(sec).padStart(2, '0');
  return h > 0 ? `${h}:${mm}:${ss}` : `${mm}:${ss}`;
}

/** Duration of a finished session, counted from the operator connection (or the request). */
export function sessionDuration(session: TerminalSession): string {
  const start = parseDate(session.operator_connected_at ?? session.agent_connected_at ?? session.created_at);
  const end = parseDate(session.closed_at);
  if (!start || !end) return '—';
  return formatClock((end.getTime() - start.getTime()) / 1000);
}
