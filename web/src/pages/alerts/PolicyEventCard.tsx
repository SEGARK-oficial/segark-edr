import type { ReactNode } from 'react';
import { Link } from 'react-router';
import type { Alert } from '../../api/types';
import { KnownFacts } from '../../components/KnownFacts';
import { Badge, Card, Mono } from '../../components/ui';
import { ALERT_CATEGORY_LABEL, POLICY_EVENT_LABEL, label } from '../../lib/labels';
import { deviceHref } from '../../lib/routes';
import { DEVICE_ACCESS_LABEL, DEVICE_CATEGORY_LABEL } from '../policies/policyLabels';

/**
 * The event behind a host-control alert (docs/features/politicas-de-controle.md §4): `alert.details.event` carries the
 * event's columns as they came — the Windows `security_policy_events` (`device_*` columns, `action`) or the Linux
 * `device_control` feed (`event_type`, `vendor_id`, …) — and `alert.details.module` the module. Only the known
 * fields are shown; the raw row stays in "Linha original do agente".
 */

const CONTROL_CATEGORIES = new Set(['device_control', 'disk_encryption', 'firewall', 'network_block']);
/** The platform alerts of the network block status (`network_block.<event>`): the same events as the firewall's. */
const NETWORK_BLOCK_EVENT_LABEL: Record<string, string> = {
  error: 'Bloqueio de rede com erro',
  stale: 'Bloqueio de rede sem atualização',
};
const MODE_LABEL: Record<string, string> = { off: 'Desligado', audit: 'Só auditoria', enforce: 'Imposição' };
const VOLUME_KIND_LABEL: Record<string, string> = { os: 'Sistema', fixed: 'Dados (fixo)', removable: 'Removível' };

export function isPolicyAlert(alert: Pick<Alert, 'source' | 'category'>): boolean {
  return alert.source === 'policy' || CONTROL_CATEGORIES.has(alert.category ?? '');
}

type Event = Record<string, unknown>;

/** The first non-empty value among `keys`, as text. */
function pick(event: Event, ...keys: string[]): string | null {
  for (const k of keys) {
    const v = event[k];
    if (v !== undefined && v !== null && v !== '') return String(v);
  }
  return null;
}

function mono(value: string | null): ReactNode {
  return value ? <Mono>{value}</Mono> : null;
}

export function policyEventOf(alert: Pick<Alert, 'details'>): { module: string | null; event: Event } | null {
  const details = alert.details;
  const event = details?.event;
  if (!event || typeof event !== 'object' || Array.isArray(event)) return null;
  return { module: details?.module ? String(details.module) : pick(event, 'module'), event };
}

/** The event's name: the row's `action` (Windows) or `event_type` (Linux), else the `<module>.<event>` policy id. */
export function eventName(alert: Pick<Alert, 'details' | 'policy_id'>): string | null {
  const found = policyEventOf(alert);
  const fromRow = found ? pick(found.event, 'action', 'event_type') : null;
  if (fromRow) return fromRow;
  const policy = alert.policy_id ?? '';
  const dot = policy.indexOf('.');
  return dot > 0 && CONTROL_CATEGORIES.has(policy.slice(0, dot)) ? policy.slice(dot + 1) : null;
}

export function isAccessRequest(alert: Pick<Alert, 'details' | 'policy_id'>): boolean {
  return eventName(alert) === 'access_requested';
}

/** List and header badge: the control area of a policy alert, and a user's access request, which asks for action. */
export function PolicyCategoryBadge({ alert }: { alert: Pick<Alert, 'source' | 'category' | 'details' | 'policy_id'> }) {
  if (!isPolicyAlert(alert)) return null;
  if (isAccessRequest(alert))
    return (
      <Badge tone="info" title="O usuário pediu a liberação de um dispositivo bloqueado">
        Pedido de liberação
      </Badge>
    );
  return alert.category ? <Badge tone="neutral">{label(ALERT_CATEGORY_LABEL, alert.category)}</Badge> : null;
}

export function PolicyEventCard({ alert }: { alert: Alert }) {
  if (!isPolicyAlert(alert)) return null;
  const found = policyEventOf(alert);
  if (!found) return null;
  const { module, event: e } = found;
  const action = eventName(alert);
  const category = pick(e, 'category', 'device_category');
  const vid = pick(e, 'device_vid', 'vendor_id');
  const pid = pick(e, 'device_pid', 'product_id');
  const access = pick(e, 'device_access', 'access');
  const request = action === 'access_requested';
  const user = pick(e, 'user', 'device_user');
  const name = pick(e, 'device_name', 'name') ?? pick(e, 'device_description');
  // Windows disk events carry `disk_*` columns; the contract's generic names are read too.
  const mount = pick(e, 'disk_mount', 'mount', 'device_volume');
  const volumeId = pick(e, 'disk_volume_id', 'volume_id');
  const mode = pick(e, 'device_mode', 'disk_mode', 'mode');
  const volumeKind = pick(e, 'disk_volume_kind');
  return (
    <Card title={request ? 'Pedido de liberação' : 'Evento da política de controle'}>
      {request ? (
        <div className="state state-info" role="note">
          <p>
            <strong>{user ?? 'O usuário'}</strong> pediu, pelo aviso na área de trabalho, a liberação de{' '}
            <strong>{name ?? 'um dispositivo'}</strong>
            {vid ? (
              <>
                {' '}
                (VID <Mono>{vid}</Mono>
                {pid ? (
                  <>
                    {' '}
                    PID <Mono>{pid}</Mono>
                  </>
                ) : null}
                )
              </>
            ) : null}
            . O agente não libera nada sozinho: para atender, crie uma exceção para este dispositivo na política de
            controle de dispositivos que vale para o host e publique a nova versão.
          </p>
          <p className="button-row">
            <Link className="btn btn-small btn-primary" to={`${deviceHref(alert.device_id)}?tab=policies`}>
              Ver a política do dispositivo
            </Link>
            <Link className="btn btn-small" to="/policies?type=device_control">
              Políticas de controle de dispositivos
            </Link>
          </p>
        </div>
      ) : null}
      <KnownFacts
        items={[
          ['Módulo', module ? label(ALERT_CATEGORY_LABEL, module) : null],
          [
            'Evento',
            action ? label(module === 'network_block' ? NETWORK_BLOCK_EVENT_LABEL : POLICY_EVENT_LABEL, action) : null,
          ],
          ['Dispositivo', name],
          ['VID / PID', vid || pid ? mono([vid, pid].filter(Boolean).join(' / ')) : null],
          ['Número de série', mono(pick(e, 'device_serial', 'serial'))],
          ['ID de instância', mono(pick(e, 'device_instance_id', 'instance_id'))],
          ['Categoria', category ? label(DEVICE_CATEGORY_LABEL, category) : null],
          ['Acesso decidido', access ? label(DEVICE_ACCESS_LABEL, access) : null],
          ['Exceção que decidiu', mono(pick(e, 'device_exception', 'exception_id'))],
          ['Usuário', user],
          ['Processo', mono(pick(e, 'process', 'device_process'))],
          ['Arquivo', mono(pick(e, 'file', 'device_file'))],
          ['Tentativas agregadas', pick(e, 'count', 'device_count')],
          ['Volume', mono(mount ?? volumeId)],
          ['ID do volume', mount ? mono(volumeId) : null],
          ['Tipo do volume', volumeKind ? label(VOLUME_KIND_LABEL, volumeKind) : null],
          ['Protetor', mono([pick(e, 'protector_id', 'disk_protector_id'), pick(e, 'disk_protector_type')].filter(Boolean).join(' · ') || null)],
          ['Camada', mono(pick(e, 'device_layer', 'layer'))],
          ['Modo', mode ? label(MODE_LABEL, mode) : null],
          // firewall (status of the device: state, conflicts, last error)
          ['Estado do firewall', module === 'firewall' ? pick(e, 'state') : null],
          ['Conflitos', module === 'firewall' && pick(e, 'conflicts') !== '0' ? mono(pick(e, 'conflicts')) : null],
          // bloqueio de rede (status of the device: state, the dynamic blocks' mode, last error)
          ['Estado do bloqueio de rede', module === 'network_block' ? pick(e, 'state') : null],
          [
            'Bloqueios por detecção',
            module === 'network_block' && pick(e, 'dynamicMode') ? label(MODE_LABEL, pick(e, 'dynamicMode') ?? '') : null,
          ],
          ['Último erro', mono(pick(e, 'lastError'))],
          ['Motivo', mono(pick(e, 'reason'))],
          ['Resumo do agente', pick(e, 'detail')],
          ['Revisão da política', mono(pick(e, 'rev', 'policy_rev', 'device_policy_rev', 'disk_policy_rev'))],
        ]}
      />
    </Card>
  );
}
