import { useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { consoleApi } from '../../api/console';
import { alertsApi } from '../../api/endpoints';
import type { AlertDetail, AlertStatus } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { useNotify } from '../../components/Notices';
import { DeleteItem } from '../../components/DeleteItem';
import { DeviceRef } from '../../components/DeviceRef';
import { AlertCaseControls } from '../cases/CaseDialogs';
import { DeviceQuickActions } from '../devices/DeviceOverview';
import { AssignDetection } from './AssignDetection';
import { AlertStoryCard, hasContext } from './DetectionContext';
import { SidePanel } from '../../components/SidePanel';
import { Confidence } from '../../components/Confidence';
import { AlertStatusBadge, Field, IconButton, InlineError, KeyValue, Loadable, Mono, SeverityBadge, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { shortId, stringify } from '../../lib/format';
import { ALERT_SOURCE_LABEL, CLOSING_STATUSES, label } from '../../lib/labels';
import { useGlobalShortcuts } from '../../components/Shortcuts';
import { ResolutionPresets } from './resolution';
import { liveResponseHref, processTreeHref } from '../../lib/routes';
import { mitreShown, mitreTitle } from '../../lib/mitre';
import { alertOs, fieldApplies, type DeviceOs } from '../../lib/deviceOs';
import { AgentTamperCard, AuthorizationBadge, CategoryBadge } from './AgentTamperCard';
import { PolicyCategoryBadge, PolicyEventCard } from './PolicyEventCard';

/** Pivots from a detection to the investigation and response tools the role allows. */
export function DetectionPivots({ alert }: { alert: AlertDetail }) {
  const auth = useAuth();
  const s = alert.summary ?? {};
  const pid = s.pid !== undefined && s.pid !== null && s.pid !== '' ? String(s.pid) : null;
  const at = alert.observed_at ?? alert.first_seen ?? '';
  const device = encodeURIComponent(alert.device_id);
  return (
    <div className="button-row">
      <Link className="btn btn-small btn-primary" to={`/alerts/${encodeURIComponent(alert.id)}`}>
        Abrir página inteira
      </Link>
      {/* A deleted device has no page, no process tree and no Live Response (its detections stay in the queue). */}
      {alert.device_deleted ? null : (
        <Link className="btn btn-small" to={`/devices/${device}`}>
          Dispositivo
        </Link>
      )}
      {pid && auth.can('analyst') && !alert.device_deleted ? (
        <Link
          className="btn btn-small"
          to={processTreeHref(alert.device_id, { pid, at })}
        >
          Árvore de processos
        </Link>
      ) : null}
      {alert.event_id && auth.can('analyst') ? (
        <Link className="btn btn-small" to={`/investigation/events/${encodeURIComponent(alert.event_id)}/related`}>
          Eventos relacionados
        </Link>
      ) : null}
      {auth.can('responder') && !alert.device_deleted ? (
        <Link className="btn btn-small" to={liveResponseHref(alert.device_id)}>
          Live Response
        </Link>
      ) : null}
    </div>
  );
}

function QuickTriage({
  alert,
  onChanged,
  onClosed,
}: {
  alert: AlertDetail;
  onChanged: () => void;
  /** After a closing status was saved: the queue moves on to the next detection. */
  onClosed: () => void;
}) {
  const auth = useAuth();
  const notify = useNotify();
  const [closing, setClosing] = useState<AlertStatus | null>(null);
  const [resolution, setResolution] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  if (!auth.can('analyst')) return null;

  const run = async (body: Parameters<typeof alertsApi.patch>[1], text: string, closed = false) => {
    setBusy(true);
    setError(null);
    try {
      await alertsApi.patch(alert.id, body);
      notify('success', text);
      setClosing(null);
      setResolution('');
      if (closed) onClosed();
      else onChanged();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const closeWith = (text: string) => {
    if (closing && text.trim()) void run({ status: closing, resolution: text.trim() }, 'Detecção encerrada.', true);
  };
  const close = (e: FormEvent) => {
    e.preventDefault();
    closeWith(resolution);
  };
  const me = auth.user?.id;

  return (
    <section className="preview-section" aria-label="Triagem rápida">
      <h3 className="h3">Triagem</h3>
      <div className="button-row">
        {alert.status === 'new' ? (
          <button type="button" className="btn btn-small" disabled={busy} onClick={() => void run({ status: 'in_progress' }, 'Detecção em andamento.')}>
            Iniciar investigação
          </button>
        ) : null}
        {me && alert.assignee_id !== me ? (
          <button type="button" className="btn btn-small" disabled={busy} onClick={() => void run({ assignee_id: me }, 'Detecção atribuída a você.')}>
            Atribuir a mim
          </button>
        ) : null}
        {CLOSING_STATUSES.filter((st) => st !== alert.status).map((st) => (
          <button
            key={st}
            type="button"
            className={`btn btn-small${closing === st ? ' btn-primary' : ''}`}
            aria-pressed={closing === st}
            disabled={busy}
            onClick={() => setClosing(closing === st ? null : st)}
          >
            {st === 'resolved' ? 'Resolver' : 'Falso positivo'}
          </button>
        ))}
      </div>
      {closing ? (
        <form className="stack preview-close" onSubmit={close} aria-label="Encerrar a detecção">
          {/* In the queue a classification is the whole answer: one click closes with it. */}
          <ResolutionPresets status={closing} onPick={closeWith} disabled={busy} />
          <p className="field-hint">Uma classificação acima já encerra a detecção. Para outro texto, escreva a resolução.</p>
          <Field label="Resolução (outro texto)">
            <textarea rows={2} value={resolution} onChange={(e) => setResolution(e.target.value)} maxLength={2000} />
          </Field>
          <div>
            <button type="submit" className="btn btn-primary btn-small" disabled={busy || !resolution.trim()}>
              {closing === 'resolved' ? 'Marcar como resolvida' : 'Marcar como falso positivo'}
            </button>
          </div>
        </form>
      ) : null}
      <InlineError error={error} />
    </section>
  );
}

/**
 * Containment from the queue: the same scan / isolate / release controls of the device page, with
 * the reason already naming the detection, so isolating the host does not need the device page.
 */
function HostResponse({ alert }: { alert: AlertDetail }) {
  const auth = useAuth();
  const canRespond = auth.can('responder') && !alert.device_deleted;
  const device = useAsync((signal) => consoleApi.device(alert.device_id, signal), [alert.device_id], { enabled: canRespond });
  if (!canRespond || (!device.data && !device.error)) return null;
  return (
    <section className="preview-section" aria-label="Resposta no host">
      <h3 className="h3">Resposta no host</h3>
      {device.data ? (
        <div className="button-row">
          <DeviceQuickActions
            device={device.data}
            onCreated={device.reload}
            defaultReason={`Detecção: ${alert.title || alert.id}`.slice(0, 400)}
          />
        </div>
      ) : null}
      <InlineError error={device.error} />
    </section>
  );
}

/** The third item ties a field to the system whose agent sends it (lib/deviceOs.ts `fieldApplies`). */
const PROCESS_FIELDS: [string, string, DeviceOs?][] = [
  ['exe', 'Executável'],
  ['cmdline', 'Linha de comando'],
  ['pid', 'PID'],
  ['ppid', 'PPID'],
  ['parent_exe', 'Executável pai'],
  ['user', 'Usuário'],
  ['sha256', 'SHA-256'],
  ['path', 'Caminho'],
  ['threat_name', 'Ameaça'],
  ['container_id', 'Contêiner', 'linux'],
  ['details', 'Detalhes'],
];

/** The slide-out of the detections queue: what happened, where, and the next step. */
export function AlertPreview({
  id,
  onClose,
  onChanged,
  onStep,
}: {
  id: string;
  onClose: () => void;
  onChanged: () => void;
  /** Previous/next detection of the queue page (null at the ends): buttons and the j/k keys. */
  onStep?: { previous: (() => void) | null; next: (() => void) | null };
}) {
  const auth = useAuth();
  const alert = useAsync((signal) => alertsApi.get(id, signal), [id]);
  const a = alert.data;
  const stepKeys = useMemo(
    () => ({
      k: () => onStep?.previous?.(),
      j: () => onStep?.next?.(),
    }),
    [onStep],
  );
  useGlobalShortcuts(stepKeys);
  const nav = onStep ? (
    <span className="preview-nav">
      <IconButton icon="chevronUp" size="sm" label="Detecção anterior (k)" disabled={!onStep.previous} onClick={() => onStep.previous?.()} />
      <IconButton icon="chevronDown" size="sm" label="Próxima detecção (j)" disabled={!onStep.next} onClick={() => onStep.next?.()} />
    </span>
  ) : null;
  return (
    <SidePanel
      label="Detecção"
      title={a ? a.title || '(sem título)' : alert.error ? 'Detecção indisponível' : 'Carregando…'}
      onClose={onClose}
      focusKey={id}
      actions={nav}
    >
      <Loadable state={alert} loadingText="Carregando a detecção…">
        {(d) => {
          const s = (d.summary ?? {}) as Record<string, unknown>;
          const sha = typeof s.sha256 === 'string' && /^[a-f0-9]{64}$/i.test(s.sha256) ? s.sha256 : null;
          return (
            <div className="stack">
              <div className="badge-row">
                <SeverityBadge severity={d.severity} />
                <Confidence value={d.summary?.behavior?.confidence} />
                <AlertStatusBadge status={d.status} />
                <CategoryBadge alert={d} />
                <PolicyCategoryBadge alert={d} />
                <AuthorizationBadge value={d.summary?.authorized} check={d.summary?.authorization_check} shutdown={d.summary?.host_shutdown} shutdownState={d.summary?.shutdown_state} />
                <span className="muted">{label(ALERT_SOURCE_LABEL, d.source)}</span>
              </div>
              <div className="detection-case-actions">
                <AssignDetection alert={d} onSaved={() => { alert.reload(); onChanged(); }} />
                <AlertCaseControls alert={d} stayHere onChanged={() => { alert.reload(); onChanged(); }} />
                <span className="detection-case-actions-end">
                  <DeleteItem
                    kind="alert"
                    id={d.id}
                    name={d.title || '(sem título)'}
                    onDeleted={() => {
                      // like closing it: the next one of the page opens, or the panel closes
                      const step = onStep?.next ?? onStep?.previous;
                      if (step) step();
                      else onClose();
                      onChanged();
                    }}
                  />
                </span>
              </div>
              <KeyValue
                items={[
                  ['Dispositivo', <DeviceRef key="d" deviceId={d.device_id} hostname={d.hostname} deleted={d.device_deleted} fallback={shortId(d.device_id)} />],
                  ['Última ocorrência', <Time key="l" value={d.last_seen} />],
                  ['Observado no host', <Time key="o" value={d.observed_at} />],
                  [
                    'MITRE ATT&CK',
                    d.mitre?.length ? (
                      <span className="tag-list">
                        {/* ATT&CK v20.1; the tooltip says which former id the agent sent (summary.mitre_received) */}
                        {mitreShown([...d.mitre, ...(d.summary?.mitre_received ?? [])]).map(({ id, from }) => (
                          <Link key={id} className="tag" title={mitreTitle(id, from)} to={`/alerts?status=&mitre=${encodeURIComponent(id)}`}>
                            {id}
                          </Link>
                        ))}
                      </span>
                    ) : null,
                  ],
                  [
                    'Regra / política',
                    d.policy_id ? (
                      <Link to={`/alerts?status=&policy_id=${encodeURIComponent(d.policy_id)}`}>
                        <Mono>{d.policy_id}</Mono>
                      </Link>
                    ) : null,
                  ],
                  ['Responsável', d.assignee_id ? (d.assignee_id === auth.user?.id ? 'Você' : d.assignee_name || shortId(d.assignee_id)) : null],
                  ['Resolução', d.resolution],
                ]}
              />
              {hasContext(d.context) ? <AlertStoryCard key={d.id} alert={d} ctx={d.context} os={alertOs(d)} /> : null}
              <AgentTamperCard alert={d} />
              <PolicyEventCard alert={d} />
              <DetectionPivots alert={d} />
              <HostResponse alert={d} />
              <QuickTriage
                alert={d}
                onChanged={() => {
                  alert.reload();
                  onChanged();
                }}
                onClosed={() => {
                  // The closed detection leaves the open views on the next reload: step first, so the
                  // analyst keeps triaging (and j/k keep working) instead of landing on an empty panel.
                  const step = onStep?.next ?? onStep?.previous;
                  if (step) step();
                  else alert.reload();
                  onChanged();
                }}
              />
              <section aria-label="Processo e artefatos">
                <h3 className="h3">Processo e artefatos</h3>
                <KeyValue
                  items={PROCESS_FIELDS.filter(
                    ([k, , owner]) => fieldApplies(owner, alertOs(d)) && s[k] !== undefined && s[k] !== null && s[k] !== '',
                  ).map(([k, text]) => [
                    text,
                    <span key={k} className="mono pre-wrap">
                      {stringify(s[k])}
                    </span>,
                  ])}
                />
                {sha && auth.can('analyst') ? (
                  <p>
                    <Link to={`/investigation?tab=ioc&type=sha256&value=${sha}`}>Caçar este hash em toda a frota</Link>
                  </p>
                ) : null}
              </section>
            </div>
          );
        }}
      </Loadable>
    </SidePanel>
  );
}
