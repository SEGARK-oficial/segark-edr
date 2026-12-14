/**
 * Which response actions ask the operator for a reason.
 *
 * To keep routine work fast, the console asks for a justification only where the impact is
 * high: network isolation (and its release), IP blocking from the console, quarantine restore/delete (four eyes) and named
 * commands. Routine steps (antivirus scan, threat clean-up, agent update, read-only queries,
 * cancelling a pending action) run after a plain confirmation, with an optional comment.
 *
 * The API still requires `reason` (4–500 characters) on every device action and Live Discover run
 * (backend ActionCreate / RunCreate), so for routine steps the console sends a descriptive reason,
 * marked as routine, followed by the operator's comment when there is one. The audit keeps who did
 * what; the request body keeps its shape.
 */

export const MIN_REASON = 4;
export const MAX_REASON = 500;
/** Room left for the operator's comment after the routine description. */
export const MAX_COMMENT = 400;

const REQUIRED = new Set(['Isolation', 'ContainerIsolation', 'NetworkBlock', 'QuarantineRestore', 'QuarantineDelete', 'RunCommands']);

const ROUTINE: Record<string, string> = {
  ScanNow: 'Varredura antivírus sob demanda',
  ThreatClear: 'Limpeza de ameaças já tratadas',
  UpdateNow: 'Atualização do agente sob demanda',
  LiveQuery: 'Consulta LiveQuery de leitura',
  Cancel: 'Cancelamento de uma ação já entregue',
  LiveDiscover: 'Consulta Live Discover de leitura',
};

/** True when the operator must write the reason (unknown kinds too: never weaker by default). */
export function reasonRequired(kind: string): boolean {
  return REQUIRED.has(kind) || !Object.prototype.hasOwnProperty.call(ROUTINE, kind);
}

/** Longest subject (saved query name) kept in a routine reason, so the comment always has room. */
export const MAX_SUBJECT = 80;

/** At most `max` characters (code points, as the API counts them), with an ellipsis when cut. */
function clip(text: string, max: number): string {
  const chars = Array.from(text);
  return chars.length <= max ? text : `${chars.slice(0, Math.max(0, max - 1)).join('')}…`;
}

/** The reason sent for a routine step: what was done, marked as routine, plus the optional comment.
 * Never longer than MAX_REASON code points; a long comment is cut visibly, never a character in half. */
export function routineReason(kind: string, comment = '', subject?: string): string {
  const what = ROUTINE[kind] ?? kind;
  const topic = subject?.trim();
  const base = `${what}${topic ? `: ${clip(topic, MAX_SUBJECT)}` : ''} (rotina, pelo console)`;
  const note = comment.trim();
  if (!note) return base;
  const prefix = `${base}. Comentário: `;
  return prefix + clip(note, MAX_REASON - Array.from(prefix).length);
}

/** The reason for any kind: the operator's text when it is required, the routine text otherwise. */
export function actionReason(kind: string, text: string, subject?: string): string {
  return reasonRequired(kind) ? text.trim() : routineReason(kind, text, subject);
}

/** Field label for the reason or comment of a kind. */
export function reasonLabel(kind: string): string {
  return reasonRequired(kind) ? 'Motivo (fica na auditoria)' : 'Comentário (opcional, fica na auditoria)';
}
