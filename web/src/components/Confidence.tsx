import { CONFIDENCE_LABEL, confidenceText } from '../lib/labels';

/** Whether the detection carries a rule confidence (only shadow observations and L2/W2 alerts do). */
export function hasConfidence(value: string | null | undefined): value is string {
  return !!value && Object.prototype.hasOwnProperty.call(CONFIDENCE_LABEL, value);
}

/**
 * The rule's confidence of a detection, always shown apart from its severity: only shadow observations and L2/W2
 * alerts carry one; the other detections show "não informada".
 *
 * `whenKnown` is for dense lists (the detections queue): most detections carry no confidence, and "não informada"
 * under every severity made each row three lines tall. There the confidence appears only where a rule gives one;
 * the detail and the preview keep saying "não informada".
 */
export function Confidence({ value, whenKnown = false }: { value: string | null | undefined; whenKnown?: boolean }) {
  if (whenKnown && !hasConfidence(value)) return null;
  return (
    <span className="muted small confidence" title="Confiança da regra (separada da gravidade)">
      confiança {confidenceText(value)}
    </span>
  );
}
