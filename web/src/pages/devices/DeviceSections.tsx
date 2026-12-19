import { ContextLink } from '../../components/ContextLink';
import { useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { actionsApi, devicesApi } from '../../api/endpoints';
import type { Device, DeviceActivityItem, TimelineBucket } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { resolveRange, type RangePreset, PRESET_LABEL } from '../../components/TimeRange';
import {
  ActionStateBadge,
  Badge,
  Card,
  Field,
  InlineError,
  KeyValue,
  Loadable,
  Mono,
  Time,
} from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatLocal, formatNumber, formatTags, formatUtc, parseDate, parseTags, personLabel, stringify } from '../../lib/format';
import { AUTHORIZATION_CHECK_LABEL, DEVICE_STATE_LABEL, POLICY_KIND_LABEL, actionLabel, label } from '../../lib/labels';
import { actionHref, logsHref } from '../../lib/routes';
import { CardTable } from '../../components/CardTable';

// ------------------------------------------------------------------ policy: desired vs applied

export function DevicePolicyCard({ deviceId }: { deviceId: string }) {
  const policy = useAsync((signal) => devicesApi.policy(deviceId, signal), [deviceId]);
  return (
    <Card
      title="Política: desejada × aplicada"
      actions={
        <button type="button" className="btn btn-small" onClick={policy.reload}>
          Atualizar
        </button>
      }
    >
      <Loadable state={policy}>
        {(p) => {
          // The agent reports every computerStatus attribute as a string ("false", "1792667786").
          const raw = p.applied ?? { rev: null, has_error: null, rollbacks: null, last_check: null };
          const flag = (v: unknown) => (v === null || v === undefined || v === '' ? null : v === true || v === 'true');
          const epoch = (v: unknown) =>
            typeof v === 'string' && /^\d{9,12}$/.test(v) ? Number(v) : v === 0 || v === '0' ? null : (v as string | number | null);
          const applied = {
            rev: raw.rev,
            has_error: flag(raw.has_error),
            rollbacks: raw.rollbacks,
            last_check: epoch(raw.last_check),
          };
          const kinds = Array.isArray(p.announced_kinds) ? p.announced_kinds.join(', ') : p.announced_kinds;
          return (
            <>
              <p>
                {p.sync_state === 'received_not_enforced' ? (
                  <Badge tone="info">Recebida, não imposta neste sistema</Badge>
                ) : p.in_sync ? (
                  <Badge tone="success">Em sincronia</Badge>
                ) : (
                  <Badge tone="warning">Fora de sincronia</Badge>
                )}{' '}
                <span className="muted">
                  {p.sync_state === 'received_not_enforced'
                    ? `O agente verificou e guardou a revisão assinada mais recente, mas não impõe ${(p.enforcement?.not_enforced ?? []).join(', ')} neste sistema.`
                    : p.in_sync
                      ? 'O agente informou ter aplicado a revisão assinada mais recente.'
                      : 'A revisão aplicada informada pelo agente difere da revisão assinada (ou ainda não há revisão assinada).'}
                </span>
              </p>
              <div className="grid grid-2">
                <div>
                  <h3 className="h3">Desejada (assinada pela plataforma)</h3>
                  {p.desired ? (
                    <KeyValue
                      items={[
                        ['Status', <Badge key="s" tone={p.desired.status === 'signed' ? 'success' : p.desired.error ? 'danger' : 'pending'}>{p.desired.status}</Badge>],
                        ['Revisão', p.desired.rev === null ? null : <Mono>{String(p.desired.rev)}</Mono>],
                        ['Sequência', p.desired.seq === null ? null : String(p.desired.seq)],
                        ['Assinada em', <Time key="t" value={p.desired.signed_at} />],
                        ['Erro', p.desired.error ? <span className="text-danger">{p.desired.error}</span> : null],
                      ]}
                    />
                  ) : (
                    <p className="muted">Nenhum manifesto gerado para este dispositivo.</p>
                  )}
                </div>
                <div>
                  <h3 className="h3">Aplicada (informada pelo agente)</h3>
                  <KeyValue
                    items={[
                      ['Revisão', applied.rev === null || applied.rev === undefined ? null : <Mono>{String(applied.rev)}</Mono>],
                      [
                        'Erro na aplicação',
                        applied.has_error === null || applied.has_error === undefined ? null : applied.has_error ? (
                          <Badge tone="danger">Sim</Badge>
                        ) : (
                          <Badge tone="success">Não</Badge>
                        ),
                      ],
                      ['Rollbacks', applied.rollbacks === null || applied.rollbacks === undefined ? null : String(applied.rollbacks)],
                      ['Última verificação', applied.last_check === null || applied.last_check === undefined ? null : <Time value={applied.last_check} />],
                      ['Partes da política que o agente aceita', kinds || null],
                    ]}
                  />
                </div>
              </div>
              <h3 className="h3">Política efetiva por tipo</h3>
              {Object.keys(p.effective ?? {}).length === 0 ? (
                <p className="muted">Nenhuma política publicada se aplica a este dispositivo.</p>
              ) : (
                <table className="table table-compact">
                  <thead>
                    <tr>
                      <th scope="col">Tipo</th>
                      <th scope="col">Política</th>
                      <th scope="col">Versão</th>
                      <th scope="col">Atribuída por</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(p.effective ?? {}).map(([kind, r]) => (
                      <tr key={kind}>
                        <td>{label(POLICY_KIND_LABEL, kind)}</td>
                        <td>
                          <Link to={`/policies/${r.policy_id}`}>{r.policy}</Link>
                        </td>
                        <td>v{r.version}</td>
                        <td>{r.scope}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          );
        }}
      </Loadable>
    </Card>
  );
}

// ------------------------------------------------------------------ timeline

const TIMELINE: { preset: RangePreset; bucket: string }[] = [
  { preset: '6h', bucket: '5m' },
  { preset: '24h', bucket: '1h' },
  { preset: '7d', bucket: '1h' },
  { preset: '30d', bucket: '1d' },
];
const PALETTE = ['#2563eb', '#d97706', '#059669', '#9333ea', '#dc2626', '#0891b2', '#4d7c0f', '#db2777'];

export function DeviceTimelineCard({ deviceId }: { deviceId: string }) {
  const [choice, setChoice] = useState(1);
  const timeline = useAsync(
    (signal) => devicesApi.timeline(deviceId, { ...resolveRange({ preset: TIMELINE[choice].preset }), bucket: TIMELINE[choice].bucket }, signal),
    [deviceId, choice],
  );
  return (
    <Card
      title="Linha do tempo de telemetria"
      actions={
        <label className="inline-field">
          <span>Período</span>
          <select value={choice} onChange={(e) => setChoice(Number(e.target.value))}>
            {TIMELINE.map((t, i) => (
              <option key={t.preset} value={i}>
                {PRESET_LABEL[t.preset]} (blocos de {t.bucket})
              </option>
            ))}
          </select>
        </label>
      }
    >
      <Loadable state={timeline} isEmpty={(d) => d.buckets.length === 0} empty="Nenhum evento recebido deste dispositivo no período.">
        {(d) => <TimelineChart buckets={d.buckets} />}
      </Loadable>
    </Card>
  );
}

export function TimelineChart({ buckets }: { buckets: TimelineBucket[] }) {
  const { feeds, rows, max } = useMemo(() => {
    const feedSet = Array.from(new Set(buckets.map((b) => b.feed))).sort();
    const byTs = new Map<string, Map<string, number>>();
    for (const b of buckets) {
      const m = byTs.get(b.ts) ?? new Map<string, number>();
      m.set(b.feed, (m.get(b.feed) ?? 0) + b.count);
      byTs.set(b.ts, m);
    }
    const ordered = Array.from(byTs.entries()).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const totals = ordered.map(([, m]) => Array.from(m.values()).reduce((s, n) => s + n, 0));
    return { feeds: feedSet, rows: ordered, max: Math.max(1, ...totals) };
  }, [buckets]);
  const color = (feed: string) => PALETTE[feeds.indexOf(feed) % PALETTE.length];

  return (
    <div>
      <ul className="legend" aria-label="Legenda">
        {feeds.map((f) => (
          <li key={f}>
            <span className="swatch" style={{ background: color(f) }} aria-hidden="true" /> <span className="mono">{f}</span>
          </li>
        ))}
      </ul>
      <div className="chart" role="img" aria-label={`Gráfico de eventos por intervalo, ${rows.length} intervalos`}>
        {rows.map(([ts, m]) => {
          const total = Array.from(m.values()).reduce((s, n) => s + n, 0);
          const date = parseDate(ts);
          const tip = `${date ? `${formatLocal(date)} (${formatUtc(date)})` : ts}: ${Array.from(m.entries())
            .map(([f, n]) => `${f} ${formatNumber(n)}`)
            .join(', ')}`;
          return (
            <div key={ts} className="chart-col" title={tip}>
              <div className="chart-stack" style={{ height: `${(total / max) * 100}%` }}>
                {feeds
                  .filter((f) => m.has(f))
                  .map((f) => (
                    <span key={f} style={{ height: `${((m.get(f) ?? 0) / total) * 100}%`, background: color(f) }} />
                  ))}
              </div>
            </div>
          );
        })}
      </div>
      <details className="details">
        <summary>Ver dados em tabela</summary>
        <table className="table table-compact">
          <thead>
            <tr>
              <th scope="col">Início do intervalo</th>
              <th scope="col">Fonte</th>
              <th scope="col" className="num">
                Eventos
              </th>
            </tr>
          </thead>
          <tbody>
            {buckets.map((b, i) => (
              <tr key={`${b.ts}-${b.feed}-${i}`}>
                <td>
                  <Time value={b.ts} />
                </td>
                <td className="mono">{b.feed}</td>
                <td className="num">{formatNumber(b.count)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </div>
  );
}

// ------------------------------------------------------------------ agent lifecycle notices (device activity)

const ACTIVITY_PAGE = 50;
const ACTIVITY_KIND_LABEL: Record<string, string> = {
  install_window: 'Janela de instalação',
  authorized_stop: 'Parada autorizada',
};
const WINDOW_REASON_LABEL: Record<string, string> = {
  instalador_saiu: 'o instalador terminou',
  pedido_removido: 'pedido removido',
  expirada: 'prazo esgotado',
  substituida: 'substituída por outra janela',
};

function activityDetail(item: DeviceActivityItem): string {
  if (item.kind === 'install_window') {
    const w = item.window ?? {};
    const parts = [
      w.operation ? `operação ${w.operation}` : '',
      w.version ? `versão ${w.version}` : '',
      w.unit ?? '',
      w.reason ? `fechou: ${label(WINDOW_REASON_LABEL, w.reason)}` : '',
      item.update_in_progress === '' ? 'sem atualização da plataforma em andamento' : '',
    ];
    return parts.filter(Boolean).join(' · ');
  }
  const s = item.stop ?? {};
  return [s.component ? `componente ${s.component}` : '', s.authorization_check ? label(AUTHORIZATION_CHECK_LABEL, s.authorization_check) : '']
    .filter(Boolean)
    .join(' · ');
}

/** The agent's own lifecycle (lab 19/12/2026): the authorized install window and the stops the platform confirmed
 *  (a published update, a maintenance window of the console). The device's audit trail, never in the alert queue. */
export function DeviceAgentActivityCard({ deviceId }: { deviceId: string }) {
  const first = useAsync((signal) => devicesApi.activity(deviceId, { limit: ACTIVITY_PAGE }, signal), [deviceId]);
  const [older, setOlder] = useState<{ items: DeviceActivityItem[]; next: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const next = older ? older.next : (first.data?.next_cursor ?? null);
  const loadOlder = async () => {
    if (!next) return;
    setBusy(true);
    setError(null);
    try {
      const page = await devicesApi.activity(deviceId, { limit: ACTIVITY_PAGE, cursor: next });
      setOlder((prev) => ({ items: [...(prev?.items ?? []), ...page.items], next: page.next_cursor }));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card
      title="Atividade do agente"
      subtitle="Janela de instalação e paradas autorizadas confirmadas pela plataforma. Ficam aqui, não na fila de detecções."
    >
      <Loadable skeleton="table" state={first} isEmpty={(d) => d.items.length === 0} empty="Nenhuma atividade do agente registrada.">
        {(d) => (
          <>
            <div className="table-wrap">
              <CardTable className="table table-compact">
                <thead>
                  <tr>
                    <th scope="col">Quando</th>
                    <th scope="col">Tipo</th>
                    <th scope="col">Aviso</th>
                    <th scope="col">Detalhe</th>
                  </tr>
                </thead>
                <tbody>
                  {[...d.items, ...(older?.items ?? [])].map((item) => (
                    <tr key={item.id}>
                      <td>
                        <Time value={item.observed_at} />
                      </td>
                      <td>
                        <Badge tone="info">{label(ACTIVITY_KIND_LABEL, item.kind)}</Badge>
                      </td>
                      <td>{item.title}</td>
                      <td className="small" title={item.details || undefined}>
                        {activityDetail(item)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </CardTable>
            </div>
            <InlineError error={error} />
            {next ? (
              <p>
                <button type="button" className="btn btn-small" onClick={() => void loadOlder()} disabled={busy}>
                  {busy ? 'Carregando…' : 'Mostrar mais antigos'}
                </button>
              </p>
            ) : null}
          </>
        )}
      </Loadable>
    </Card>
  );
}

// ------------------------------------------------------------------ actions history

export function DeviceActionsCard({ deviceId, version }: { deviceId: string; version: number }) {
  const auth = useAuth();
  const actions = useAsync((signal) => actionsApi.list({ device_id: deviceId, limit: 20, offset: 0 }, signal), [deviceId, version]);
  return (
    <Card
      title="Histórico de ações"
      actions={
        <Link className="btn btn-small" to={logsHref('actions', { device_id: deviceId })}>
          Ver todas
        </Link>
      }
    >
      <Loadable skeleton="table" state={actions} isEmpty={(d) => d.items.length === 0} empty="Nenhuma ação enviada a este dispositivo.">
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-compact">
              <thead>
                <tr>
                  <th scope="col">Criada em</th>
                  <th scope="col">Ação</th>
                  <th scope="col">Estado</th>
                  <th scope="col">Motivo</th>
                  <th scope="col">Solicitante</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <ContextLink to={actionHref(a.id)}>
                        <Time value={a.created_at} />
                      </ContextLink>
                    </td>
                    <td>{actionLabel(a.app_id, a.kind, a.payload)}</td>
                    <td>
                      <ActionStateBadge state={a.state} />
                    </td>
                    <td className="truncate" title={a.reason}>
                      {a.reason}
                    </td>
                    <td title={a.requested_by ?? undefined}>{personLabel(a.requested_by, a.requested_by_name, auth.user?.id)}</td>
                  </tr>
                ))}
              </tbody>
            </CardTable>
            {d.total > d.items.length ? (
              <p className="muted">
                Mostrando {d.items.length} de {formatNumber(d.total)}.
              </p>
            ) : null}
          </div>
        )}
      </Loadable>
    </Card>
  );
}

// ------------------------------------------------------------------ administration

export function DeviceAdminCard({ device, onChange }: { device: Device; onChange: (d: Device) => void }) {
  const notify = useNotify();
  const [group, setGroup] = useState(device.group ?? '');
  const [tags, setTags] = useState(formatTags(device.tags));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [localError, setLocalError] = useState<string | null>(null);

  const save = async (e: FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setError(null);
    const parsed = parseTags(tags);
    if ('error' in parsed) {
      setLocalError(parsed.error);
      return;
    }
    const body: { group?: string; tags?: Record<string, string> } = { tags: parsed.tags };
    if (group.trim() && group.trim() !== (device.group ?? '')) body.group = group.trim();
    setBusy(true);
    try {
      const updated = await devicesApi.patch(device.id, body);
      onChange(updated);
      notify('success', 'Grupo e tags atualizados.');
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const stateAction = (fn: (id: string) => Promise<Device>, text: string) => async () => {
    const updated = await fn(device.id);
    onChange(updated);
    notify('success', text);
  };

  return (
    <Card title="Administração do dispositivo">
      <form onSubmit={save} className="stack" aria-label="Grupo e tags">
        <div className="grid grid-2">
          <Field label="Grupo" hint="Mudar o grupo recalcula a política efetiva do dispositivo.">
            <input value={group} onChange={(e) => setGroup(e.target.value)} maxLength={128} />
          </Field>
          <Field label="Tags (chave=valor, uma por linha)" hint="Até 32 tags; chaves com letras, dígitos, _ . -">
            <textarea className="mono" rows={4} value={tags} onChange={(e) => setTags(e.target.value)} />
          </Field>
        </div>
        {localError ? (
          <div className="inline-error" role="alert">
            {localError}
          </div>
        ) : null}
        <InlineError error={error} />
        <div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Salvando…' : 'Salvar grupo e tags'}
          </button>
        </div>
      </form>
      <hr />
      <div className="button-row">
        {device.state === 'active' ? (
          <ConfirmButton
            label="Bloquear"
            tone="danger"
            title={`Bloquear ${device.hostname}?`}
            description="O gateway passa a recusar o agente (403). O agente tolera por um tempo e depois encerra. Pode ser desfeito com Desbloquear."
            confirmLabel="Bloquear"
            onConfirm={stateAction(devicesApi.block, 'Dispositivo bloqueado.')}
          />
        ) : null}
        {device.state === 'blocked' ? (
          <ConfirmButton
            label="Desbloquear"
            title={`Desbloquear ${device.hostname}?`}
            description="O agente volta a ser aceito pelo gateway."
            confirmLabel="Desbloquear"
            onConfirm={stateAction(devicesApi.unblock, 'Dispositivo desbloqueado.')}
          />
        ) : null}
        {device.state === 'active' || device.state === 'blocked' ? (
          <ConfirmButton
            label="Revogar"
            tone="danger"
            title={`Revogar ${device.hostname}?`}
            description="IRREVERSÍVEL: todas as credenciais do agente passam a receber 401 e as sessões são encerradas. Para voltar, o host precisa ser registrado de novo."
            confirmLabel="Revogar definitivamente"
            typeToConfirm={device.hostname}
            onConfirm={stateAction(devicesApi.revoke, 'Dispositivo revogado.')}
          />
        ) : null}
        {device.state !== 'active' && device.state !== 'blocked' ? (
          <p className="muted">Nenhuma mudança de estado disponível para um dispositivo no estado “{label(DEVICE_STATE_LABEL, device.state)}”.</p>
        ) : null}
      </div>
    </Card>
  );
}

export function DeviceStatusDetails({ status }: { status: Record<string, unknown> | null | undefined }) {
  if (!status || Object.keys(status).length === 0) return <p className="muted">O agente ainda não enviou um computerStatus.</p>;
  return (
    <details className="details">
      <summary>Último computerStatus informado pelo agente</summary>
      <dl className="kv">
        {Object.entries(status).map(([k, v]) => (
          <div key={k} className="kv-row">
            <dt className="mono">{k}</dt>
            <dd className="mono pre-wrap">{typeof v === 'object' && v !== null ? JSON.stringify(v, null, 2) : stringify(v)}</dd>
          </div>
        ))}
      </dl>
    </details>
  );
}
