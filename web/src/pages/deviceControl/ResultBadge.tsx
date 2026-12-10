import type { PeripheralResult } from '../../api/fleetControls';
import { Badge } from '../../components/ui';
import { resultOf } from './labels';

/** The result of a peripheral event; "Conectado" for an arrival without a decision, a dash when unknown. */
export function ResultBadge({ result }: { result: PeripheralResult | '' | null | undefined }) {
  const shown = resultOf(result);
  return shown ? <Badge tone={shown[1]}>{shown[0]}</Badge> : <>—</>;
}
