import { useState, type DragEvent, type FormEvent } from 'react';
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router';
import {
  POLICY_TYPES,
  policiesApi,
  type DeviceType,
  type PolicySummary,
  type PolicyType,
} from '../../api/policies';
import { useAuth } from '../../auth/AuthContext';
import { useNotify } from '../../components/Notices';
import { DEVICE_TYPE_LABEL, HostCounts } from '../../components/policy/PolicyBadges';
import { TabList, tabId } from '../../components/Tabs';
import { Badge, Card, Field, InlineError, Loadable, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import {
  DEVICE_CONTROL_PATH,
  ENCRYPTION_PATH,
  GROUPS_PATH,
  POLICY_SETTINGS_PATH,
  policyHref,
  policyListHref,
} from '../../lib/routes';
import { DeviceGroupsPanel } from '../groups/DeviceGroupsPanel';
import { PolicySettingsPanel } from './PolicySettingsPanel';
import {
  POLICY_TYPE_HINT,
  POLICY_TYPE_LABEL,
  POLICY_TYPE_SHORT,
  countsOf,
  deviceTypeOf,
  policyStatus,
  targetsSummary,
  typesFor,
} from './policyLabels';
import './policies.css';
import './policies-theme.css';
import { CardTable } from '../../components/CardTable';
import { plural } from '../../lib/format';
import { Icon } from '../../components/icons';

function isPolicyType(value: string | null): value is PolicyType {
  return !!value && (POLICY_TYPES as readonly string[]).includes(value);
}

const PAGE_TITLE: Record<DeviceType, string> = {
  workstation: 'Políticas de estações de trabalho',
  server: 'Políticas de servidores',
};

/** Where the fleet view of a control lives (the policy configures it; the area shows what happens on the hosts). */
const AREA_LINK: Partial<Record<PolicyType, { to: string; label: string }>> = {
  device_control: { to: DEVICE_CONTROL_PATH, label: 'Ver os dispositivos USB vistos na frota' },
  disk_encryption: { to: ENCRYPTION_PATH, label: 'Ver o estado da criptografia na frota' },
};

/**
 * `/policies`: the old single page. Its addresses keep working: `?view=groups|settings` and `?device=workstation` move
 * to their own pages; a bare `/policies` opens the workstations (most of a fleet), `?type=` alone the servers (what it
 * meant before the split).
 */
export function PoliciesIndexRedirect() {
  const [params] = useSearchParams();
  const view = params.get('view');
  if (view === 'groups') return <Navigate to={GROUPS_PATH} replace />;
  if (view === 'settings') return <Navigate to={POLICY_SETTINGS_PATH} replace />;
  const raw = params.get('type');
  const type = isPolicyType(raw) ? raw : undefined;
  const device: DeviceType =
    params.get('device') === 'workstation' || (!type && params.get('device') !== 'server') ? 'workstation' : 'server';
  return <Navigate to={policyListHref(device, type)} replace />;
}

/** One list of policies per device type (servers and workstations live apart, like Endpoint and Server elsewhere). */
export function PoliciesPage({ deviceType }: { deviceType: DeviceType }) {
  usePageTitle(PAGE_TITLE[deviceType]);
  const auth = useAuth();
  const isAdmin = auth.can('admin');
  const [params, setParams] = useSearchParams();
  const available = typesFor(deviceType);
  const raw = params.get('type');
  const type: PolicyType = isPolicyType(raw) && available.includes(raw) ? raw : 'threat_protection';
  const [creating, setCreating] = useState(false);
  const list = useAsync((signal) => policiesApi.list({ type, device_type: deviceType }, signal), [type, deviceType]);
  // Answers from before the device split carry no device type: they are the servers' policies.
  const items = (list.data?.items ?? []).filter((p) => deviceTypeOf(p) === deviceType);
  // Each active device has exactly one effective policy of a type: the list's counts add up to the fleet of this type.
  const fleet = items.reduce(
    (acc, p) => {
      const c = countsOf(p);
      return { total: acc.total + c.total, linux: acc.linux + c.linux, windows: acc.windows + c.windows };
    },
    { total: 0, linux: 0, windows: 0 },
  );
  const area = AREA_LINK[type];

  const onType = (t: PolicyType) => {
    setCreating(false);
    setParams(t === 'threat_protection' ? {} : { type: t });
  };

  return (
    <>
      <PageHeader
        title={PAGE_TITLE[deviceType]}
        icon="policies"
        meta={
          list.data ? (
            <span className="muted" aria-label="Dispositivos deste tipo">
              <HostCounts counts={fleet} />
            </span>
          ) : null
        }
        actions={
          <>
            {isAdmin ? (
              <Link className="btn btn-ghost" to={POLICY_SETTINGS_PATH}>
                Configurações
              </Link>
            ) : null}
            {isAdmin && !creating ? (
              <button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>
                Nova política
              </button>
            ) : null}
          </>
        }
      />
      <TabList
        label="Tipos de política"
        idBase="pol-type"
        panelId={() => 'pol-type-panel'}
        current={type}
        onChange={onType}
        tabs={available.map((t) => ({ key: t, label: POLICY_TYPE_SHORT[t] }))}
      />
      <div role="tabpanel" id="pol-type-panel" aria-labelledby={tabId('pol-type', type)} className="stack">
        <p className="pol-type-lead">
          {POLICY_TYPE_HINT[type]}
          {area ? (
            <>
              {' '}
              <Link to={area.to}>{area.label}</Link>
            </>
          ) : null}
        </p>
        {creating && list.data ? (
          <CreatePolicy type={type} deviceType={deviceType} policies={items} onCancel={() => setCreating(false)} />
        ) : null}
        <Loadable state={list} isEmpty={() => items.length === 0} empty="Nenhuma política deste tipo.">
          {() => (
            <OrderedList
              key={`${type}:${deviceType}:${items.map((p) => `${p.id}@${p.priority}:${p.enabled}`).join(',')}`}
              type={type}
              deviceType={deviceType}
              items={items}
              isAdmin={isAdmin}
              onSaved={list.reload}
            />
          )}
        </Loadable>
        <Archived type={type} deviceType={deviceType} />
      </div>
    </>
  );
}

export const WorkstationPoliciesPage = () => <PoliciesPage deviceType="workstation" />;
export const ServerPoliciesPage = () => <PoliciesPage deviceType="server" />;

/** `/policies/settings`: the tenant's policy settings (second administrator's approval). */
export function PolicySettingsPage() {
  usePageTitle('Configurações das políticas');
  return (
    <>
      <PageHeader title="Configurações das políticas" icon="settings" />
      <PolicySettingsPanel />
    </>
  );
}

/** `/groups`: the device groups the policies target (static or by rule). */
export function DeviceGroupsPage() {
  usePageTitle('Grupos de dispositivos');
  return (
    <>
      <PageHeader title="Grupos de dispositivos" icon="users" />
      <DeviceGroupsPanel />
    </>
  );
}

function OrderedList({
  type,
  deviceType,
  items,
  isAdmin,
  onSaved,
}: {
  type: PolicyType;
  deviceType: DeviceType;
  items: PolicySummary[];
  isAdmin: boolean;
  onSaved: () => void;
}) {
  const notify = useNotify();
  const base = items.filter((p) => p.is_base && !p.archived);
  const ordered = items
    .filter((p) => !p.is_base && !p.archived)
    .sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0) || a.name.localeCompare(b.name));
  const serverOrder = ordered.map((p) => p.id);
  const [order, setOrder] = useState<string[]>(serverOrder);
  const [dragging, setDragging] = useState<string | null>(null);
  // Reordering is an explicit mode ("Editar ordem"): the list stays read-only by default.
  const [editing, setEditing] = useState(false);
  const canReorder = isAdmin && editing;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const byId = new Map(ordered.map((p) => [p.id, p]));
  const rows = order.map((id) => byId.get(id)).filter((p): p is PolicySummary => !!p);
  const dirty = order.join() !== serverOrder.join();

  const move = (from: number, to: number) => {
    if (to < 0 || to >= order.length || from === to) return;
    const next = [...order];
    const [id] = next.splice(from, 1);
    next.splice(to, 0, id);
    setOrder(next);
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await policiesApi.order(type, order, deviceType);
      notify('success', `Ordem salva; ${plural(res.devices_changed, 'dispositivo', 'dispositivos')} com política alterada.`);
      setEditing(false);
      onSaved();
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  const toggle = async (p: PolicySummary) => {
    setError(null);
    try {
      await policiesApi.update(p.id, { enabled: !p.enabled });
      notify('success', p.enabled ? `Política ${p.name} desativada.` : `Política ${p.name} ativada.`);
      onSaved();
    } catch (err) {
      setError(err);
    }
  };

  const onDrop = (e: DragEvent<HTMLTableRowElement>, target: number) => {
    e.preventDefault();
    if (dragging) move(order.indexOf(dragging), target);
    setDragging(null);
  };

  return (
    <div className="stack">
      {isAdmin && rows.length > 1 ? (
        <div className="button-row pol-order-tools">
          {editing ? (
            <>
              <span className="field-hint">Arraste as linhas ou use as setas; depois salve. A política base fica sempre por último.</span>
              {!dirty ? (
                <button type="button" className="btn btn-small" onClick={() => setEditing(false)}>
                  Concluir
                </button>
              ) : null}
            </>
          ) : (
            <button type="button" className="btn btn-small" onClick={() => setEditing(true)}>
              Editar ordem
            </button>
          )}
        </div>
      ) : null}
      <div className="table-wrap">
        <CardTable className="table pol-list-table">
          <caption className="pol-caption">
            <span className="sr-only">
              Políticas de {POLICY_TYPE_LABEL[type]} para {DEVICE_TYPE_LABEL[deviceType].toLowerCase()}, na ordem em que são avaliadas.{' '}
            </span>
            Cada {deviceType === 'server' ? 'servidor' : 'estação'} segue a primeira política ativa da lista que o tem
            como alvo; a base vale para os demais.
          </caption>
          <thead>
            <tr>
              <th scope="col">Ordem</th>
              <th scope="col">Nome</th>
              <th scope="col">Situação</th>
              <th scope="col">Aplica-se a</th>
              <th scope="col">Dispositivos</th>
              <th scope="col">Última alteração</th>
              {canReorder ? (
                <th scope="col">
                  <span className="sr-only">Mover</span>
                </th>
              ) : null}
            </tr>
          </thead>
          <tbody>
            {rows.map((p, i) => (
              <tr
                key={p.id}
                draggable={canReorder}
                className={`${dragging === p.id ? 'pol-dragging' : ''} ${canReorder ? 'pol-draggable' : ''} ${p.enabled ? '' : 'pol-row-off'}`}
                onDragStart={(e) => {
                  setDragging(p.id);
                  e.dataTransfer?.setData('text/plain', p.id);
                }}
                onDragOver={(e) => e.preventDefault()}
                onDrop={(e) => onDrop(e, i)}
                onDragEnd={() => setDragging(null)}
              >
                <td className="pol-order">
                  {canReorder ? <span className="pol-grip" aria-hidden="true"><Icon name="grip" size={14} /></span> : null}
                  <span className="pol-rank">{i + 1}</span>
                </td>
                <PolicyCells policy={p} canToggle={isAdmin && !canReorder} onToggle={toggle} />
                {canReorder ? (
                  <td>
                    <span className="button-row pol-move">
                      <button
                        type="button"
                        className="btn btn-small btn-icon"
                        aria-label={`Mover ${p.name} para cima`}
                        disabled={i === 0}
                        onClick={() => move(i, i - 1)}
                      >
                        <Icon name="arrowUp" size={14} />
                      </button>
                      <button
                        type="button"
                        className="btn btn-small btn-icon"
                        aria-label={`Mover ${p.name} para baixo`}
                        disabled={i === rows.length - 1}
                        onClick={() => move(i, i + 1)}
                      >
                        <Icon name="arrowDown" size={14} />
                      </button>
                    </span>
                  </td>
                ) : null}
              </tr>
            ))}
            {base.map((p) => (
              <tr key={p.id} className="pol-base-row">
                <td className="pol-order">
                  <Badge tone="info" title="A política base é sempre a última e não se move">
                    Base
                  </Badge>
                </td>
                <PolicyCells policy={p} canToggle={false} onToggle={toggle} />
                {canReorder ? (
                  <td>
                    <span className="muted small">fixa</span>
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </CardTable>
      </div>
      {canReorder && dirty ? (
        <div className="button-row pol-order-bar" role="status">
          <span>A ordem mudou e ainda não foi salva.</span>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={save}>
            {busy ? 'Salvando…' : 'Salvar ordem'}
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy}
            onClick={() => {
              setOrder(serverOrder);
              setEditing(false);
            }}
          >
            Descartar
          </button>
        </div>
      ) : null}
      <InlineError error={error} />
    </div>
  );
}

function PolicyCells({
  policy: p,
  canToggle,
  onToggle,
}: {
  policy: PolicySummary;
  canToggle: boolean;
  onToggle: (p: PolicySummary) => void;
}) {
  const status = policyStatus(p);
  return (
    <>
      <td>
        <Link to={policyHref(p.id, deviceTypeOf(p))} className="pol-name">
          {p.name}
        </Link>
        {p.description ? <div className="muted small">{p.description}</div> : null}
      </td>
      <td>
        <span className="pol-status-cell">
          {p.is_base || p.archived ? null : (
            <span className="pol-switch pol-switch-inline">
              <input
                type="checkbox"
                role="switch"
                checked={p.enabled}
                disabled={!canToggle}
                aria-label={`${p.enabled ? 'Desativar' : 'Ativar'} ${p.name}`}
                onChange={() => onToggle(p)}
              />
            </span>
          )}
          <Badge tone={status.tone}>{status.text}</Badge>
        </span>
        {p.published_version !== null && p.latest_version > p.published_version && p.pending_approval === null ? (
          <div className="muted small">v{p.latest_version} em rascunho</div>
        ) : p.published_version !== null ? (
          <div className="muted small">em vigor: v{p.published_version}</div>
        ) : null}
        {p.deviations > 0 ? (
          <div className="pol-deviations small" title="Configurações publicadas fora dos valores recomendados">
            <Icon name="warning" size={14} /> {plural(p.deviations, 'ajuste fora do recomendado', 'ajustes fora do recomendado')}
          </div>
        ) : null}
      </td>
      <td>
        <span className="pol-applies">{targetsSummary(p)}</span>
      </td>
      <td>
        <HostCounts counts={countsOf(p)} />
      </td>
      <td className="small">
        {p.updated_at ? <Time value={p.updated_at} /> : '—'}
        <div className="muted">
          {p.updated_by ? `por ${p.updated_by.username ?? 'usuário removido'}` : 'pela plataforma'}
        </div>
      </td>
    </>
  );
}

function CreatePolicy({
  type,
  deviceType,
  policies,
  onCancel,
}: {
  type: PolicyType;
  deviceType: DeviceType;
  policies: PolicySummary[];
  onCancel: () => void;
}) {
  const navigate = useNavigate();
  const notify = useNotify();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [cloneFrom, setCloneFrom] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const created = await policiesApi.create({
        name: name.trim(),
        type,
        ...(deviceType !== 'server' ? { device_type: deviceType } : {}),
        description: description.trim() || undefined,
        clone_from: cloneFrom || undefined,
      });
      notify('success', 'Política criada com os valores recomendados. Escolha onde se aplica e publique.');
      navigate(policyHref(created.id, deviceType));
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  return (
    <Card title={`Nova política: ${POLICY_TYPE_LABEL[type]}`} subtitle={`Para ${DEVICE_TYPE_LABEL[deviceType].toLowerCase()}`}>
      <form onSubmit={submit} className="stack" aria-label="Nova política">
        <div className="grid grid-2">
          <Field label="Nome">
            <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={128} />
          </Field>
          <Field label="Descrição (opcional)">
            <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={2000} />
          </Field>
          <Field
            label="Copiar configurações de"
            hint="Sem cópia, a política nasce com os valores recomendados (padrões seguros). Ela entra no fim da lista, acima da base."
          >
            <select value={cloneFrom} onChange={(e) => setCloneFrom(e.target.value)}>
              <option value="">Valores recomendados</option>
              {policies
                .filter((p) => !p.archived)
                .map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
            </select>
          </Field>
        </div>
        <InlineError error={error} />
        <div className="button-row">
          <button type="submit" className="btn btn-primary" disabled={busy || !name.trim()}>
            {busy ? 'Criando…' : 'Criar política'}
          </button>
          <button type="button" className="btn" onClick={onCancel}>
            Cancelar
          </button>
        </div>
      </form>
    </Card>
  );
}

function Archived({ type, deviceType }: { type: PolicyType; deviceType: DeviceType }) {
  const [open, setOpen] = useState(false);
  const list = useAsync(
    (signal) => policiesApi.list({ type, device_type: deviceType, include_archived: true }, signal),
    [type, deviceType],
    { enabled: open },
  );
  return (
    <details className="details" onToggle={(e) => setOpen((e.target as HTMLDetailsElement).open)}>
      <summary>Políticas arquivadas</summary>
      {open ? (
        <Loadable
          state={list}
          isEmpty={(d) => !d.items.some((p) => p.archived && deviceTypeOf(p) === deviceType)}
          empty="Nenhuma política arquivada deste tipo."
        >
          {(d) => (
            <ul className="pol-archived">
              {d.items
                .filter((p) => p.archived && deviceTypeOf(p) === deviceType)
                .map((p) => (
                  <li key={p.id}>
                    <Link to={policyHref(p.id, deviceTypeOf(p))}>{p.name}</Link>{' '}
                    <span className="muted small">
                      {p.published_version !== null ? `última publicada v${p.published_version}` : 'nunca publicada'}
                    </span>
                  </li>
                ))}
            </ul>
          )}
        </Loadable>
      ) : null}
    </details>
  );
}
