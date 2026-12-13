import type { AlertDetail } from '../../api/types';
import { consoleApi } from '../../api/console';
import { useAuth } from '../../auth/AuthContext';
import { KnownFacts } from '../../components/KnownFacts';
import { Badge, Card, Mono, type Tone } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { NetworkBlockButton } from '../devices/NetworkBlockActions';

/**
 * What the active response did on a `RESPONSE:<rule>` detection: the action (kill, block the remote IP, isolate the
 * host or the process's network) and its outcome. For a blocked remote IP the responder can block it on the host
 * from here (same action and rules as the host page). Unknown tokens are shown as they came.
 */

export const RESPONSE_ACTION_LABEL: Record<string, string> = {
  'block-remote-ip': 'Bloqueio do IP remoto',
  'isolate-host': 'Isolamento do host',
  'isolate-process-network': 'Isolamento de rede do processo',
  'kill-parent-tree': 'Encerramento da árvore do processo pai',
  'kill-group': 'Encerramento do grupo de processos',
};

export const RESPONSE_OUTCOME_LABEL: Record<string, [string, Tone]> = {
  killed: ['Encerrado', 'success'],
  partial: ['Parcial', 'warning'],
  failed: ['Falhou', 'danger'],
  audit: ['Auditoria (nada foi executado)', 'info'],
  off: ['Resposta desligada', 'neutral'],
  applied: ['Aplicada', 'success'],
  refused: ['Recusada', 'danger'],
};

export function responseActionLabel(action: unknown): string | null {
  if (typeof action !== 'string' || !action) return null;
  return RESPONSE_ACTION_LABEL[action] ?? action;
}

export function responseOutcome(outcome: unknown): [string, Tone] | null {
  if (typeof outcome !== 'string' || !outcome) return null;
  return RESPONSE_OUTCOME_LABEL[outcome] ?? [outcome, 'neutral'];
}

function text(value: unknown): string | null {
  return typeof value === 'string' && value ? value : null;
}

export function ResponseActionCard({ alert }: { alert: AlertDetail }) {
  const auth = useAuth();
  const s = alert.summary ?? {};
  const response = s.response && typeof s.response === 'object' && !Array.isArray(s.response) ? s.response : null;
  const action = responseActionLabel(response?.action);
  const outcome = responseOutcome(s.response_outcome);
  const ip = text(response?.remote_ip);
  const cgroup = text(response?.cgroup);
  const offer = !!ip && auth.can('responder');
  const device = useAsync((signal) => consoleApi.device(alert.device_id, signal), [alert.device_id], { enabled: offer });
  if (!action && !outcome) return null;
  return (
    <Card title="Resposta ativa">
      <KnownFacts
        items={[
          ['Ação', action],
          ['Resultado', outcome ? <Badge tone={outcome[1]}>{outcome[0]}</Badge> : null],
          ['IP remoto', ip ? <Mono>{ip}</Mono> : null],
          ['Cgroup', cgroup ? <Mono>{cgroup}</Mono> : null],
        ]}
      />
      {offer && device.data ? (
        <div className="button-row">
          <NetworkBlockButton
            deviceId={alert.device_id}
            hostname={alert.hostname}
            op="block"
            status={device.data.status?.networkBlock as Record<string, unknown> | null | undefined}
            ips={[ip as string]}
            active={device.data.state === 'active'}
            defaultReason={`Detecção: ${alert.title || alert.id}`.slice(0, 400)}
            label="Bloquear este IP no host"
          />
        </div>
      ) : null}
    </Card>
  );
}
