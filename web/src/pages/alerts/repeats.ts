/**
 * Grouped detections (backend `openedr/alerts.py` `_fold_repeats`, docs/features/alertas-agrupados.md): the same rule
 * on the same device from the same parent process within 10 minutes is ONE alert, with how many times it happened,
 * between which instants, and what each occurrence acted on. And the agent's own update (`update_authorized`): the
 * installer's `systemctl` during an update the platform recorded, closed as it arrived with the reason.
 */

export interface RepeatSummary {
  occurrences?: string | null;
  repeat_targets?: string[] | null;
  repeat_targets_omitted?: string | null;
  update_authorized?: string | null;
  update_installer?: string | null;
}

/** How long a span is, in the words the console uses: "menos de 1 min", "2 min", "1 h 5 min". */
export function spanLabel(first: string | null | undefined, last: string | null | undefined): string {
  const a = first ? Date.parse(first) : NaN;
  const b = last ? Date.parse(last) : NaN;
  if (Number.isNaN(a) || Number.isNaN(b)) return '';
  const minutes = Math.round(Math.abs(b - a) / 60_000);
  if (minutes < 1) return 'menos de 1 min';
  if (minutes < 60) return `${minutes} min`;
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  return m ? `${h} h ${m} min` : `${h} h`;
}

/** "14 ocorrências em 2 min", or `null` when the alert stands for one occurrence. */
export function repeatLabel(
  summary: RepeatSummary | null | undefined,
  first: string | null | undefined,
  last: string | null | undefined,
): string | null {
  const n = Number(summary?.occurrences ?? 1);
  if (!Number.isFinite(n) || n <= 1) return null;
  const span = spanLabel(first, last);
  return `${n} ocorrências${span ? ` em ${span}` : ''}`;
}

/** The distinct targets of a grouped alert, and how many more were not listed. */
export function repeatTargets(summary: RepeatSummary | null | undefined): { listed: string[]; omitted: number } {
  const listed = Array.isArray(summary?.repeat_targets) ? summary.repeat_targets.filter((t) => typeof t === 'string' && t) : [];
  const omitted = Number(summary?.repeat_targets_omitted ?? 0);
  return { listed, omitted: Number.isFinite(omitted) && omitted > 0 ? omitted : 0 };
}

const UPDATE_EVIDENCE: Record<string, string> = {
  update_now: 'pedido “Atualizar agora” da console',
  pending_version: 'versão publicada em instalação',
  version_confirmed: 'nova versão publicada confirmada',
};

/** Why an alert was closed as the agent's own update, or `null`. */
export function updateAuthorizedLabel(summary: RepeatSummary | null | undefined): string | null {
  const evidence = summary?.update_authorized;
  if (!evidence) return null;
  return `Autorizado: atualização do agente (${UPDATE_EVIDENCE[evidence] ?? evidence})`;
}
