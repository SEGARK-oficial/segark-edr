import type { ConsoleDevice } from '../../api/console';
import { DEVICE_STATE_LABEL, label, presenceText } from '../../lib/labels';

/** Why a Live Response session cannot start on this device, or null (the server refuses the same cases:
 * `routes_terminal.create_session`). Offline but present still offers the session (the agent may reconnect). */
export function liveResponseBlocker(device: ConsoleDevice): string | null {
  if (device.superseded_by) return 'Este registro foi substituído por uma nova inscrição do host.';
  if (device.state !== 'active') return `O dispositivo não está ativo (${label(DEVICE_STATE_LABEL, device.state)}).`;
  if (device.os === 'windows') {
    // Windows agents announce the terminal in their capabilities (`liveTerminal`, schema 1).
    const caps = device.status?.capabilities as Record<string, unknown> | undefined;
    if (caps?.schema !== '1' || caps?.liveTerminal !== 'true') {
      return 'O agente Windows deste dispositivo não oferece o terminal remoto: atualize o agente.';
    }
  }
  // Contract §10.3: no session for a device whose agent is not fetching commands.
  if (device.present === false) return presenceText(device.presence_reason);
  return null;
}
