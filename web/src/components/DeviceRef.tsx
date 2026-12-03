import { deviceHref } from '../lib/routes';
import { ContextLink } from './ContextLink';

/**
 * The device of a detection: a link to its page, or, when the device was deleted (its detections stay in the queue),
 * the hostname with "dispositivo excluído" instead of a link that would answer "não encontrado".
 */
export function DeviceRef({
  deviceId,
  hostname,
  deleted,
  fallback,
}: {
  deviceId: string;
  hostname: string | null | undefined;
  deleted?: boolean;
  /** Shown when there is no hostname (default: the id). */
  fallback?: string;
}) {
  const name = hostname || fallback || deviceId;
  if (deleted) {
    return (
      <span title="O dispositivo foi excluído; a detecção continua na fila.">
        {name} <span className="muted small">(dispositivo excluído)</span>
      </span>
    );
  }
  return (
    <ContextLink to={deviceHref(deviceId)} title={name}>
      {name}
    </ContextLink>
  );
}
