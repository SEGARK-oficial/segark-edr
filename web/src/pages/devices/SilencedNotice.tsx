import type { Device } from '../../api/types';
import { ContextLink } from '../../components/ContextLink';
import { Icon } from '../../components/icons';
import { Badge } from '../../components/ui';
import { parseDate } from '../../lib/format';

/** "HH:MM" (local time), with the date when the silence did not start today. */
export function silencedSinceText(value: string | null | undefined, now: Date = new Date()): string {
  const date = parseDate(value);
  if (!date) return '';
  const time = date.toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });
  if (date.toDateString() === now.toDateString()) return time;
  return `${time} de ${date.toLocaleDateString('pt-BR', { day: '2-digit', month: '2-digit' })}`;
}

/** Header badge of a silenced device (openedr/silence.py). */
export function SilencedBadge({ device }: { device: Pick<Device, 'silenced' | 'silenced_since'> }) {
  if (!device.silenced) return null;
  const since = silencedSinceText(device.silenced_since);
  return (
    <Badge tone="critical" title={since ? `Sensor silenciado desde ${since}` : 'Sensor silenciado'}>
      Silenciado
    </Badge>
  );
}

/** "Sensor silenciado desde HH:MM": the device stopped talking to the platform past its threshold. */
export function SilencedNotice({ device }: { device: Device }) {
  if (!device.silenced) return null;
  const since = silencedSinceText(device.silenced_since);
  const server = device.silenced_kind !== 'workstation';
  return (
    <div className={`state ${server ? 'state-error' : 'state-warning'} state-with-icon`} role="alert">
      <Icon name="warning" className="state-icon" />
      <div className="state-body">
        <strong>Sensor silenciado desde {since || '—'}</strong>. A plataforma deixou de receber dados do agente.{' '}
        {device.silence_alert_id ? (
          <ContextLink to={`/alerts/${encodeURIComponent(device.silence_alert_id)}`}>Abrir o alerta SENSOR-SILENCED</ContextLink>
        ) : null}
      </div>
    </div>
  );
}
