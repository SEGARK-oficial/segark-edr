import type { AlertStatus } from '../../api/types';
import './alerts.css';

/**
 * One-click classifications when closing a detection (true positive, expected activity, false
 * positive): the common answers, one click each.
 * The API asks for a resolution text when closing; a quick answer fills it and stays editable.
 */
export const RESOLUTION_PRESETS: Record<string, string[]> = {
  resolved: [
    'Verdadeiro positivo: ameaça contida',
    'Verdadeiro positivo: host remediado',
    'Atividade esperada: teste ou administração autorizada',
  ],
  false_positive: [
    'Falso positivo: comportamento legítimo',
    'Falso positivo: a regra precisa de ajuste',
    'Duplicada de outra detecção',
  ],
};

export function ResolutionPresets({
  status,
  onPick,
  disabled,
}: {
  status: AlertStatus | string;
  onPick: (text: string) => void;
  disabled?: boolean;
}) {
  const presets = RESOLUTION_PRESETS[status] ?? [];
  if (presets.length === 0) return null;
  return (
    <div className="resolution-presets" role="group" aria-label="Classificações rápidas">
      {presets.map((p) => (
        <button key={p} type="button" className="chip-button" disabled={disabled} onClick={() => onPick(p)}>
          {p}
        </button>
      ))}
    </div>
  );
}
