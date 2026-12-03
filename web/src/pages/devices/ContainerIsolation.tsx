import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { devicesApi } from '../../api/endpoints';
import type { ConsoleDevice } from '../../api/console';
import type { DeviceContainer, DeviceContainers, IsolationState } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Badge, Button, Card, Field, InlineError, IsolationBadge, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { MIN_POLL_MS, usePolling } from '../../hooks/usePolling';
import { actionReason } from '../../lib/actionReason';
import {
  buildContainerIsolation,
  CONTAINER_CONFIRM_NOTE,
  CONTAINER_EXCLUSION_RULE,
  CONTAINER_ISOLATION_WARNING,
} from '../../lib/containerIsolation';
import { formatNumber, plural } from '../../lib/format';
import { CONTAINER_ENDED_LABEL, CONTAINER_PERSISTENCE_LABEL, CONTAINER_SOURCE_LABEL, label } from '../../lib/labels';
import { actionHref } from '../../lib/routes';
import { ISOLATION_EXPIRY_CHOICES } from './ActionLauncher';

/**
 * Network isolation of ONE container (agent contract `sensor_wire::container_isolation`): the agent cuts the
 * container's network through its cgroup v2; the host and the other containers keep theirs. The console only shows
 * what the agent confirmed (pending until then), like the host isolation.
 */

export function containerLabel(c: { name?: string | null; short_id?: string; container_id: string }): string {
  return c.name || c.short_id || c.container_id.slice(0, 12);
}

const PENDING: IsolationState[] = ['isolation_pending', 'release_pending'];

/** The agent's `enforced="false"`, `waiting` and `locked` (agent contract `container_isolation`). */
export const CONTAINER_NOT_ENFORCED = 'Isolamento não aplicado agora (reaplicando)';
export const CONTAINER_WAITING = 'Contêiner parado; o isolamento volta se ele reiniciar';
export const CONTAINER_LOCKED = 'O registro do isolamento de contêineres neste host está ilegível';

interface Target {
  deviceId: string;
  hostname?: string;
  containerId: string;
  label: string;
}

export function IsolateContainerButton({
  target,
  disabled,
  disabledReason,
  defaultReason = '',
  caseId,
  small,
  onCreated,
}: {
  target: Target;
  disabled?: boolean;
  disabledReason?: string;
  defaultReason?: string;
  caseId?: string;
  small?: boolean;
  onCreated: () => void;
}) {
  const notify = useNotify();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState(defaultReason);
  const [duration, setDuration] = useState('');
  const [exclusions, setExclusions] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();
  const [localError, setLocalError] = useState<string | null>(null);
  const reset = () => {
    setReason(defaultReason);
    setDuration('');
    setExclusions('');
    setError(undefined);
    setLocalError(null);
  };
  const close = () => {
    if (busy) return;
    setOpen(false);
    reset();
  };
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || reason.trim().length < 4) return;
    const built = buildContainerIsolation(target.containerId, exclusions, duration);
    if ('error' in built) {
      setLocalError(built.error);
      return;
    }
    setBusy(true);
    setError(undefined);
    setLocalError(null);
    try {
      await devicesApi.createAction(target.deviceId, {
        app_id: 'ISOLATION',
        kind: 'ContainerIsolation',
        payload: built.payload,
        reason: actionReason('ContainerIsolation', reason),
        case_id: caseId,
      });
      setOpen(false);
      reset();
      notify('success', `Isolamento do contêiner ${target.label} pedido. Ele aparece como isolado quando o agente confirmar.`);
      onCreated();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button
        variant="danger"
        size={small ? 'sm' : 'md'}
        disabled={disabled}
        title={disabled ? disabledReason : undefined}
        onClick={() => setOpen(true)}
      >
        Isolar contêiner
      </Button>
      {open ? (
        <Modal title={`Isolar o contêiner ${target.label}?`} onClose={close}>
          <form className="stack" onSubmit={(event) => void submit(event)} aria-label="Isolar contêiner">
            <div className="state state-warning" role="note">
              {CONTAINER_ISOLATION_WARNING}
            </div>
            <p className="muted small">
              Contêiner <Mono>{target.containerId}</Mono>
              {target.hostname ? <> em {target.hostname}</> : null}.
            </p>
            <Field label="Duração do isolamento" hint="Com prazo, o agente libera o contêiner sozinho quando ele vence e o console acompanha.">
              <select value={duration} onChange={(event) => setDuration(event.target.value)}>
                {ISOLATION_EXPIRY_CHOICES.map(({ value, label: text }) => (
                  <option key={value} value={value}>
                    {text}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Exceções de rede (opcional, um CIDR por linha, máx. 64)" hint={CONTAINER_EXCLUSION_RULE}>
              <textarea
                className="mono"
                rows={3}
                value={exclusions}
                onChange={(event) => setExclusions(event.target.value)}
                placeholder={'10.20.0.0/16\n192.168.10.0/24'}
              />
            </Field>
            <Field label="Motivo (fica na auditoria)">
              <textarea required minLength={4} maxLength={500} rows={3} value={reason} onChange={(event) => setReason(event.target.value)} />
            </Field>
            <div className="state state-info" role="note">
              {CONTAINER_CONFIRM_NOTE}
            </div>
            {localError ? (
              <div className="inline-error" role="alert">
                {localError}
              </div>
            ) : null}
            <InlineError error={error} />
            <div className="modal-actions">
              <Button onClick={close} disabled={busy}>
                Voltar
              </Button>
              <Button type="submit" variant="danger" loading={busy} disabled={reason.trim().length < 4}>
                Isolar
              </Button>
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

export function ReleaseContainerButton({
  target,
  disabled,
  disabledReason,
  defaultReason,
  caseId,
  small,
  onCreated,
}: {
  target: Target;
  disabled?: boolean;
  disabledReason?: string;
  defaultReason?: string;
  caseId?: string;
  small?: boolean;
  onCreated: () => void;
}) {
  const notify = useNotify();
  return (
    <ConfirmButton
      label="Liberar contêiner"
      small={small}
      title={`Liberar o isolamento do contêiner ${target.label}?`}
      description={`Devolve a rede ao contêiner depois que o agente confirmar. ${CONTAINER_CONFIRM_NOTE}`}
      confirmLabel="Liberar"
      disabled={disabled}
      disabledReason={disabledReason}
      reason={{ label: 'Motivo (fica na auditoria)', minLength: 4, maxLength: 500, defaultValue: defaultReason }}
      onConfirm={(reason) =>
        devicesApi.createAction(target.deviceId, {
          app_id: 'ISOLATION',
          kind: 'ContainerIsolation',
          payload: { containerId: target.containerId, enabled: false },
          reason: actionReason('ContainerIsolation', reason),
          case_id: caseId,
        })
      }
      onDone={() => {
        notify('success', `Liberação pedida. O contêiner ${target.label} continua isolado até o agente confirmar.`);
        onCreated();
      }}
    />
  );
}

/** Isolate, release or "waiting for the agent", by the container's state. Responder and above. */
export function ContainerIsolationActions({
  target,
  state,
  active = true,
  defaultReason,
  caseId,
  small,
  onCreated,
}: {
  target: Target;
  state: IsolationState | string;
  active?: boolean;
  defaultReason?: string;
  caseId?: string;
  small?: boolean;
  onCreated: () => void;
}) {
  const auth = useAuth();
  if (!auth.can('responder')) return null;
  const inactive = active ? undefined : 'Ações só podem ser enviadas a dispositivos ativos.';
  if (PENDING.includes(state as IsolationState)) {
    return <span className="muted small">Aguardando a confirmação do agente.</span>;
  }
  const common = { target, disabled: !active, disabledReason: inactive, defaultReason, caseId, small, onCreated };
  return state === 'isolated' ? <ReleaseContainerButton {...common} /> : <IsolateContainerButton {...common} />;
}

/** The isolation facts of one container: state, origin, deadline, persistence, drops, why it ended. */
export function ContainerIsolationFacts({ container: c }: { container: DeviceContainer }) {
  const iso = c.isolation;
  return (
    <span className="container-isolation-facts">
      <IsolationBadge state={c.state} subject="container" />
      {iso && (c.state === 'isolated' || PENDING.includes(c.state)) ? (
        <>
          {' '}
          <Badge tone={iso.source === 'policy' ? 'warning' : 'neutral'} title={iso.rule ? `Regra ${iso.rule}` : undefined}>
            {label(CONTAINER_SOURCE_LABEL, iso.source)}
          </Badge>
          {iso.expires_at ? (
            <span className="cell-sub">
              expira em <Time value={iso.expires_at} />
            </span>
          ) : null}
          {iso.persistence ? <span className="cell-sub">{label(CONTAINER_PERSISTENCE_LABEL, iso.persistence)}</span> : null}
          {c.state === 'isolated' && iso.enforced === false ? (
            <span className="cell-sub">
              <Badge
                tone="danger"
                title="O registro do agente manda isolar, mas o anexo não está no kernel agora: o sensor está reaplicando ou o contêiner está reiniciando."
              >
                {CONTAINER_NOT_ENFORCED}
              </Badge>
            </span>
          ) : null}
          {c.state === 'isolated' && iso.waiting_since ? (
            <span className="cell-sub" title="O sensor espera até 10 minutos que o mesmo id volte (reinício do Docker/Podman).">
              {CONTAINER_WAITING} (desde <Time value={iso.waiting_since} />)
            </span>
          ) : null}
        </>
      ) : null}
      {iso && c.state === 'not_isolated' && iso.ended_reason ? (
        <span className="cell-sub">Último isolamento: {label(CONTAINER_ENDED_LABEL, iso.ended_reason)}</span>
      ) : null}
    </span>
  );
}

function drops(c: DeviceContainer): string {
  const iso = c.isolation;
  if (!iso || (iso.dropped_egress == null && iso.dropped_ingress == null)) return '—';
  return `${formatNumber(iso.dropped_egress ?? 0)} saída · ${formatNumber(iso.dropped_ingress ?? 0)} entrada`;
}

/** The device list and header: "N contêiner(es) isolado(s)" (the agent's last status), linking to the tab. */
export function ContainersIsolatedBadge({
  device,
}: {
  device: { id: string; container_isolation?: { isolated_count: number; locked?: boolean; reason?: string | null } | null };
}) {
  const s = device.container_isolation;
  const n = s?.isolated_count ?? 0;
  if (!n && !s?.locked) return null;
  const to = `/devices/${encodeURIComponent(device.id)}?tab=containers`;
  return (
    <>
      {s?.locked ? (
        <Link to={to}>
          <Badge tone="danger" title={`${CONTAINER_LOCKED}${s.reason ? ` (${s.reason})` : ''}: o agente recusa isolar e liberar contêineres.`}>
            registro de contêineres ilegível
          </Badge>
        </Link>
      ) : null}
      {n ? (
        <Link to={to}>
          <Badge tone="critical" title="Contêineres com a rede isolada neste host (o host segue na rede)">
            {plural(n, 'contêiner isolado', 'contêineres isolados')}
          </Badge>
        </Link>
      ) : null}
    </>
  );
}

/** "N contêiner(es) isolado(s) neste host", when the platform knows of any. */
export function IsolatedContainersBanner({ count }: { count: number }) {
  if (!count) return null;
  return (
    <div className="state state-warning" role="status">
      {plural(count, 'contêiner isolado', 'contêineres isolados')} neste host.
    </div>
  );
}

/** The device's "Contêineres" tab (Linux): the containers the agent saw, their isolation and the actions. */
export function DeviceContainersTab({ device, onChanged }: { device: ConsoleDevice; onChanged?: () => void }) {
  const [onlyIsolated, setOnlyIsolated] = useState(false);
  const [onlyRunning, setOnlyRunning] = useState(false);
  const list = useAsync(
    (signal) =>
      devicesApi.containers(
        device.id,
        { ...(onlyIsolated ? { state: 'isolated' as const } : {}), ...(onlyRunning ? { running: true } : {}) },
        signal,
      ),
    [device.id, onlyIsolated, onlyRunning],
  );
  const pending = (list.data?.items ?? []).some((c) => PENDING.includes(c.state));
  usePolling(list.reload, MIN_POLL_MS, pending);
  const changed = () => {
    list.reload();
    onChanged?.();
  };
  const active = device.state === 'active';
  return (
    <Card
      title="Contêineres"
      actions={
        <>
          <label className="check">
            <input type="checkbox" checked={onlyIsolated} onChange={(e) => setOnlyIsolated(e.target.checked)} />
            Só isolados
          </label>
          <label className="check">
            <input type="checkbox" checked={onlyRunning} onChange={(e) => setOnlyRunning(e.target.checked)} />
            Só em execução
          </label>
          <button type="button" className="btn btn-small" onClick={list.reload}>
            Atualizar
          </button>
        </>
      }
    >
      <Loadable
        skeleton="table"
        state={list}
        isEmpty={(d) => d.items.length === 0}
        empty={
          onlyIsolated || onlyRunning ? (
            'Nenhum contêiner com esses filtros.'
          ) : (
            <p className="muted">
              Nenhum contêiner visto neste host nos últimos 7 dias. O inventário vem dos eventos de ciclo de vida de
              contêiner que o agente envia (telemetria de contêineres); um host sem Docker, containerd, Podman, CRI-O,
              LXC ou nspawn fica vazio.
            </p>
          )
        }
      >
        {(d) => <ContainersTable data={d} deviceId={device.id} hostname={device.hostname} active={active} onCreated={changed} />}
      </Loadable>
    </Card>
  );
}

/** `<containerIsolation locked="true">`: an error on the device, the actions refused until it is fixed. */
export function ContainerRegistryLocked({ reason }: { reason?: string | null }) {
  return (
    <div className="state state-error" role="alert">
      {CONTAINER_LOCKED}
      {reason ? ` (${reason})` : ''}. O agente recusa isolar e liberar contêineres até o arquivo de estado ser corrigido
      no host; os isolamentos já aplicados continuam valendo.
    </div>
  );
}

function SupportNotice({ data }: { data: DeviceContainers }) {
  const s = data.container_isolation;
  if (s.capability && s.locked) return <ContainerRegistryLocked reason={s.reason} />;
  if (!s.capability) {
    return (
      <p className="state state-info" role="note">
        O agente deste host não anuncia o isolamento de contêiner (versão anterior): a lista é só o inventário.
      </p>
    );
  }
  if (!s.supported) {
    return (
      <p className="state state-warning" role="note">
        O host não atende o isolamento de contêiner{s.reason ? ` (${s.reason})` : ''}: ele exige o cgroup v2.
      </p>
    );
  }
  return null;
}

function ContainersTable({
  data,
  deviceId,
  hostname,
  active,
  onCreated,
}: {
  data: DeviceContainers;
  deviceId: string;
  hostname: string;
  active: boolean;
  onCreated: () => void;
}) {
  const offer = data.container_isolation.supported && !data.container_isolation.locked;
  return (
    <div className="stack">
      <IsolatedContainersBanner count={data.isolated_count} />
      <SupportNotice data={data} />
      {!data.datalake_available ? (
        <p className="state state-warning" role="note">
          O data lake está indisponível: a lista mostra só os contêineres com isolamento registrado.
        </p>
      ) : null}
      <div className="table-wrap">
        <CardTable className="table table-dense">
          <caption className="sr-only">Contêineres do dispositivo</caption>
          <thead>
            <tr>
              <th scope="col">Contêiner</th>
              <th scope="col">Imagem</th>
              <th scope="col">Runtime</th>
              <th scope="col">Pod / namespace</th>
              <th scope="col">Visto por último</th>
              <th scope="col">Isolamento</th>
              <th scope="col">Descartes</th>
              <th scope="col">
                <span className="sr-only">Ações</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {data.items.map((c) => {
              const name = containerLabel(c);
              return (
                <tr key={c.container_id}>
                  <td className="cell-main">
                    {c.name || <Mono>{c.short_id}</Mono>}
                    {c.name ? <div className="cell-sub mono" title={c.container_id}>{c.short_id}</div> : null}
                    {c.running === false ? <div className="cell-sub">parado</div> : null}
                  </td>
                  <td className="mono truncate">{c.image || '—'}</td>
                  <td>{c.runtime || c.isolation?.runtime || '—'}</td>
                  <td>{c.pod ? `${c.namespace ? `${c.namespace}/` : ''}${c.pod}` : '—'}</td>
                  <td>
                    <Time value={c.last_seen} />
                  </td>
                  <td>
                    <ContainerIsolationFacts container={c} />
                    {c.isolation?.last_action_id ? (
                      <div className="cell-sub">
                        <Link to={actionHref(c.isolation.last_action_id)}>Ver a ação</Link>
                      </div>
                    ) : null}
                  </td>
                  <td className="small">{drops(c)}</td>
                  <td>
                    {offer || (c.state === 'isolated' && !data.container_isolation.locked) ? (
                      <ContainerIsolationActions
                        small
                        target={{ deviceId, hostname, containerId: c.container_id, label: name }}
                        state={c.state}
                        active={active}
                        onCreated={onCreated}
                      />
                    ) : null}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </CardTable>
      </div>
      {data.truncated ? <p className="muted small">Mostrando os 500 vistos mais recentemente.</p> : null}
    </div>
  );
}
