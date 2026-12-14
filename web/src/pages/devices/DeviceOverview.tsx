import { useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router';
import { devicesApi } from '../../api/endpoints';
import type { ConsoleDevice } from '../../api/console';
import type { DevicePrevention, PreventionState } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Modal } from '../../components/Modal';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { HealthBadge, sensorModeReasons } from '../../components/health';
import { Badge, Button, Card, Field, InlineError, KeyValue, Mono, Time, type Tone } from '../../components/ui';
import { LastUser } from './DeviceUsers';
import { actionReason, MAX_COMMENT, routineReason } from '../../lib/actionReason';
import { formatNumber } from '../../lib/format';
import { actionSupported, capabilities, deviceOs, OS_LABEL } from '../../lib/deviceOs';
import { ISOLATION_EXPIRY_CHOICES, supportsIsolationExpiry } from './ActionLauncher';
import { DeviceStatusDetails } from './DeviceSections';
import { HostProtectionSummary } from './DeviceHostControlsTab';

/** One labelled fact in the device summary. */
function Fact({ label, children, wide }: { label: string; children: ReactNode; wide?: boolean }) {
  const empty = children === null || children === undefined || children === '';
  return (
    <div className={`fact${wide ? ' fact-wide' : ''}`}>
      <dt>{label}</dt>
      <dd>{empty ? <span className="muted">—</span> : children}</dd>
    </div>
  );
}

function addresses(list: string[] | null | undefined): ReactNode {
  if (!list || list.length === 0) return null;
  const shown = list.slice(0, 2).join(', ');
  return (
    <Mono title={list.join(', ')}>
      {shown}
      {list.length > 2 ? ` +${list.length - 2}` : ''}
    </Mono>
  );
}

const PREVENTION: Record<PreventionState, [label: string, tone: Tone, title: string]> = {
  active: ['Ativa', 'success', 'Bloqueio, encerramento de processos ou isolamento automático valem neste host (com o aceite do cliente).'],
  detect_only: ['Só detecção', 'neutral', 'Nenhuma ação de prevenção ligada: o agente detecta e reporta.'],
  requested_without_opt_in: [
    'Pedida sem aceite',
    'warning',
    'A política pede prevenção, mas o aceite do cliente (prevention.opt_in) está desligado: o agente só detecta. ' +
      'Agentes anteriores a 01/11/2026 ignoram o aceite e previnem assim mesmo.',
  ],
};

const PREVENTION_FLAG_LABEL: Record<string, string> = {
  'onaccess.block': 'bloqueio on-access',
  'response.kill_enforce': 'encerramento pelas regras',
  'onaccess.process_termination': 'encerramento pelo on-access',
  'isolation.auto_enabled': 'isolamento automático',
  'response.container_isolation_enforce': 'isolamento automático de contêiner',
  'response.network_block_enforce': 'bloqueio do IP remoto pelas regras',
  'response.process_isolation_enforce': 'isolamento de rede do processo pelas regras',
};

/** Agent contract docs/contratos/prevencao-opt-in.md §3.4: whether prevention is in effect on the host. */
export function PreventionStatus({ prevention: p }: { prevention: DevicePrevention | null | undefined }) {
  if (!p) return null;
  const [label, tone, title] = PREVENTION[p.state] ?? [p.state, 'neutral', ''];
  const names = (list: string[]) => list.map((f) => PREVENTION_FLAG_LABEL[f] ?? f);
  const flags = names(p.state === 'requested_without_opt_in' && p.suppressed?.length ? p.suppressed : p.requested);
  const forced = p.forced_by_package?.length ? names(p.forced_by_package) : [];
  const source =
    p.source === 'agent'
      ? 'informado pelo agente'
      : p.source === 'none'
        ? 'sem política'
        : p.applied === false
          ? 'pela política, aguardando o agente aplicar'
          : 'pela política enviada';
  return (
    <span className="prevention-status">
      <Badge tone={tone} title={title}>
        {label}
      </Badge>
      <span className="muted small">
        {' '}
        {p.state !== 'detect_only' && flags.length ? `${flags.join(', ')} · ` : ''}
        {source}
      </span>
      {forced.length ? (
        <>
          {' '}
          <Badge
            tone="danger"
            title={'O pacote local do agente força estas ações com "always", fora do aceite do cliente: pacote fora do padrão (o oficial nunca faz isso).'}
          >
            Pacote fora do padrão: {forced.join(', ')}
          </Badge>
        </>
      ) : null}
    </span>
  );
}

/** Agent contract §14.2: `<sensorMode state="degraded">` as the gateway stored it in the device's status. */
function sensorMode(status: Record<string, unknown> | null | undefined): { reasons: string[]; since: number | null } | null {
  const mode = status?.sensorMode as Record<string, unknown> | undefined;
  if (!mode || mode.state !== 'degraded') return null;
  const reasons = typeof mode.reasons === 'string' ? mode.reasons.split(',').filter(Boolean) : [];
  const since = typeof mode.since === 'string' && /^[0-9]{1,12}$/.test(mode.since) ? Number(mode.since) : null;
  return { reasons, since };
}

/**
 * The host at a glance: the facts an analyst needs first, in a grid; identifiers, MAC, cloud and
 * the agent's raw status stay under "Mais detalhes".
 */
export function DeviceSummaryCard({ device: d, onDiagnostics }: { device: ConsoleDevice; onDiagnostics: () => void }) {
  const tags = Object.entries(d.tags ?? {});
  const os = deviceOs(d);
  const caps = capabilities(os);
  // <sensorMode> is the Linux installer's (--allow-degraded without the eBPF minimum): never on Windows.
  const degraded = caps.degradedSensorMode ? sensorMode(d.status) : null;
  const protection = HostProtectionSummary({ status: d.status as Record<string, unknown> | null | undefined });
  return (
    <Card title="Identificação e estado" className="device-summary"
      actions={<Button size="sm" variant="ghost" icon="chevronRight" onClick={onDiagnostics}>Abrir diagnóstico</Button>}>
      <dl className="device-contact-strip">
        <Fact label="Último contato"><Time value={d.last_seen_at} fallback="Sem contato registrado" /></Fact>
        <Fact label="Último logon observado">
          <LastUser user={d.last_user} />
          <Link className="small last-user-more" to="?tab=users">ver usuários</Link>
        </Fact>
        <Fact label="Saúde do agente"><HealthBadge health={d.health} compact os={os} /></Fact>
        <Fact label="Detecções abertas">{d.open_alerts ? formatNumber(d.open_alerts.count) : '—'}</Fact>
      </dl>
      <dl className="fact-grid">
        <Fact label="Sistema operacional">
          {d.os_name || OS_LABEL[os]}
          {d.arch ? <span className="muted"> · {d.arch}</span> : null}
        </Fact>
        <Fact label="Versão do agente">{d.agent_version ? <Mono>{d.agent_version}</Mono> : null}</Fact>
        <Fact label="Função">
          {d.is_server === true || d.is_server === false ? (
            <span
              title={
                os === 'windows'
                  ? 'Pelo tipo de produto do Windows (Server ou estação de trabalho); o FIM só roda em servidores.'
                  : 'Informado pelo agente Linux (isServer do status).'
              }
            >
              {d.is_server ? 'Servidor' : 'Estação de trabalho'}
            </span>
          ) : null}
        </Fact>
        <Fact label="Endereços IP">{addresses(d.ip_addresses)}</Fact>
        <Fact label="Grupo">
          {d.group ? <Link to={`/devices?group=${encodeURIComponent(d.group)}`}>{d.group}</Link> : null}
        </Fact>
        {degraded ? (
          <Fact label={caps.sensorCheck} wide>
            <Badge tone="warning" title="Instalado com --allow-degraded: o sensor eBPF não roda neste host de propósito (não é sensor caído).">
              Modo degradado
            </Badge>
            <span className="muted small">
              {' '}
              {sensorModeReasons(degraded.reasons)}
              {degraded.since ? (
                <>
                  {' · desde '}
                  <Time value={degraded.since} />
                </>
              ) : null}
            </span>
          </Fact>
        ) : null}
        {d.prevention ? (
          <Fact label="Prevenção" wide>
            <PreventionStatus prevention={d.prevention} />
          </Fact>
        ) : null}
        {protection ? (
          <Fact label="Proteção do host" wide>
            {protection}
          </Fact>
        ) : null}
        {tags.length ? (
          <Fact label="Tags" wide>
            <span className="tag-list">
              {tags.map(([k, v]) => (
                <Link key={k} className="tag" to={`/devices?tag=${encodeURIComponent(`${k}:${v}`)}`}>
                  {k}={v}
                </Link>
              ))}
            </span>
          </Fact>
        ) : null}
      </dl>
      <details className="details device-more">
        <summary>Mais detalhes</summary>
        <KeyValue
          items={[
            ['ID', <Mono key="id">{d.id}</Mono>],
            [caps.kernelLabel, d.kernel_version],
            // The summary shows two addresses; the full list only when there are more.
            ...((d.ip_addresses?.length ?? 0) > 2
              ? [['Todos os endereços IP', <Mono key="ip">{d.ip_addresses!.join(', ')}</Mono>] as [string, ReactNode]]
              : []),
            ['Endereços MAC', d.mac_addresses?.length ? <Mono key="mac">{d.mac_addresses.join(', ')}</Mono> : null],
            ['Nuvem', [d.cloud_provider, d.instance_id].filter(Boolean).join(' · ')],
            ['Registrado em', <Time key="en" value={d.enrolled_at} />],
            ['Último status', <Time key="st" value={d.last_status_at} />],
            ['Última busca de comandos', <Time key="cp" value={d.last_command_poll_at} />],
            ['Isolamento alterado em', <Time key="iso" value={d.isolation_changed_at} />],
            [
              'Possível clone de',
              d.possible_clone_of ? <Link to={`/devices/${d.possible_clone_of}`}>{d.possible_clone_of}</Link> : null,
            ],
          ]}
        />
        <DeviceStatusDetails status={d.status} />
      </details>
    </Card>
  );
}

function IsolateDevice({ device, onCreated, caseId, defaultReason = '' }: { device: ConsoleDevice; onCreated: () => void; caseId?: string; defaultReason?: string }) {
  const notify = useNotify();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState(defaultReason);
  const [duration, setDuration] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>();
  const supportsExpiry = supportsIsolationExpiry(device);
  const close = () => {
    if (busy) return;
    setOpen(false); setReason(defaultReason); setDuration(''); setError(undefined);
  };
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || reason.trim().length < 4 || device.state !== 'active' || device.isolation_state !== 'not_isolated') return;
    setBusy(true);
    setError(undefined);
    try {
      await devicesApi.createAction(device.id, {
        app_id: 'ISOLATION', kind: 'Isolation', reason: actionReason('Isolation', reason.trim()), case_id: caseId,
        payload: { enabled: true, ...(supportsExpiry && duration ? { durationSeconds: Number(duration) } : {}) },
      });
      setOpen(false); setReason(defaultReason); setDuration('');
      notify('success', 'Isolamento pedido. O host aparece como isolado quando o agente confirmar.');
      onCreated();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button variant="danger" disabled={device.state !== 'active'} onClick={() => setOpen(true)}>Isolar host</Button>
      {open ? <Modal title={`Isolar ${device.hostname} da rede?`} onClose={close}>
        <form className="stack" onSubmit={(event) => void submit(event)}>
          <p>O agente corta o tráfego do host ({capabilities(device).isolationMechanism}), exceto o canal da plataforma e as exceções da política. O isolamento entra em vigor após confirmação do agente.</p>
          {supportsExpiry ? <Field label="Duração do isolamento">
            <select value={duration} onChange={(event) => setDuration(event.target.value)}>
              {ISOLATION_EXPIRY_CHOICES.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
            </select>
          </Field> : null}
          <Field label="Motivo (fica na auditoria)">
            <textarea required minLength={4} maxLength={500} rows={3} value={reason} onChange={(event) => setReason(event.target.value)} />
          </Field>
          <InlineError error={error} />
          <div className="modal-actions">
            <Button onClick={close} disabled={busy}>Voltar</Button>
            <Button type="submit" variant="danger" loading={busy} disabled={reason.trim().length < 4}>Isolar</Button>
          </div>
        </form>
      </Modal> : null}
    </>
  );
}

/**
 * Release of an isolated host: the same confirmation (reason for the audit) wherever it starts
 * from, the device action menu or the "host isolated" banner.
 */
export function ReleaseIsolationButton({ device: d, onCreated, caseId, defaultReason }: { device: ConsoleDevice; onCreated: () => void; caseId?: string; defaultReason?: string }) {
  const auth = useAuth();
  const notify = useNotify();
  if (!auth.can('responder') || d.isolation_state !== 'isolated') return null;
  const active = d.state === 'active';
  return (
    <ConfirmButton
      label="Liberar isolamento"
      title={`Liberar o isolamento de ${d.hostname}?`}
      description="Devolve a conectividade normal ao host depois que o agente confirmar."
      confirmLabel="Liberar"
      disabled={!active}
      disabledReason={active ? undefined : 'Ações só podem ser enviadas a dispositivos ativos.'}
      reason={{ label: 'Motivo (fica na auditoria)', minLength: 4, maxLength: 500, defaultValue: defaultReason }}
      onConfirm={(reason) =>
        devicesApi.createAction(d.id, {
          app_id: 'ISOLATION', kind: 'Isolation', payload: { enabled: false }, reason: actionReason('Isolation', reason), case_id: caseId,
        })
      }
      onDone={() => {
        notify('success', 'Liberação pedida. O host continua isolado até o agente confirmar.');
        onCreated();
      }}
    />
  );
}

/**
 * The response steps on the device header (scan, isolate):
 * a scan is a plain confirmation with an optional comment; isolation and its release ask for the
 * reason in a comment box (no typed hostname). Responder and above; the server checks again.
 */
export function DeviceQuickActions({
  device: d,
  onCreated,
  caseId,
  defaultReason,
}: {
  device: ConsoleDevice;
  onCreated: () => void;
  caseId?: string;
  /** Starts the reason of isolate/release (editable): the detection or case the action answers. */
  defaultReason?: string;
}) {
  const auth = useAuth();
  const notify = useNotify();
  if (!auth.can('responder')) return null;
  const active = d.state === 'active';
  const pending = d.isolation_state === 'isolation_pending' || d.isolation_state === 'release_pending';
  const isolated = d.isolation_state === 'isolated';
  const inactive = active ? undefined : 'Ações só podem ser enviadas a dispositivos ativos.';
  const caps = capabilities(d);
  const send = (kind: 'ScanNow', payload: Record<string, unknown>, reason: string) =>
    devicesApi.createAction(d.id, { app_id: 'AV', kind, payload, reason, case_id: caseId });

  return (
    <>
      {/* A Windows agent scans only when it announces it (capabilities scan=true); the platform refuses otherwise. */}
      {actionSupported(d, 'scan') ? (
        <ConfirmButton
          label="Varredura agora"
          title={`Varredura antivírus em ${d.hostname}?`}
          description={
            caps.scanPaths
              ? 'Inicia uma varredura sob demanda nos caminhos padrão do agente.'
              : 'Inicia uma varredura completa sob demanda.'
          }
          confirmLabel="Iniciar varredura"
          disabled={!active}
          disabledReason={inactive}
          reason={{ label: 'Comentário (opcional, fica na auditoria)', maxLength: MAX_COMMENT }}
          onConfirm={(comment) => send('ScanNow', {}, routineReason('ScanNow', comment))}
          onDone={() => {
            notify('success', `Varredura pedida ao agente de ${d.hostname}. Acompanhe no histórico de ações.`);
            onCreated();
          }}
        />
      ) : null}
      {pending ? <span className="muted small">Aguardando confirmação do isolamento pelo agente.</span> : isolated ? (
        <ReleaseIsolationButton device={d} caseId={caseId} onCreated={onCreated} defaultReason={defaultReason} />
      ) : <IsolateDevice device={d} caseId={caseId} onCreated={onCreated} defaultReason={defaultReason} />}

    </>
  );
}
