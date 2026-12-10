import { useState, type FormEvent } from 'react';
import { Navigate, useLocation, useParams } from 'react-router';
import { policiesApi, type DeviceType, type PolicyDetail, type PolicyTypesResponse } from '../../api/policies';
import { useAuth } from '../../auth/AuthContext';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { TabList } from '../../components/Tabs';
import { DEVICE_TYPE_LABEL, HostCounts } from '../../components/policy/PolicyBadges';
import {
  Badge,
  Breadcrumbs,
  Field,
  IconButton,
  InlineError,
  Loadable,
  Loading,
  PageHeader,
  Time,
} from '../../components/ui';
import { policyClassFromSegment, policyHref, policyListHref } from '../../lib/routes';
import { useAsync, type AsyncState } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { AdvancedView } from './AdvancedView';
import { BehaviorPromotion } from './BehaviorPromotion';
import { BehaviorResponse } from './BehaviorResponse';
import { ALL_DEVICES_LABEL, POLICY_TYPE_LABEL, POLICY_TYPE_SHORT, countsOf, deviceTypeOf, policyStatus } from './policyLabels';
import { PolicyForm } from './PolicyForm';
import { TargetsPicker } from './TargetsPicker';
import { VersionHistory } from './VersionHistory';
import './policies.css';
import './policies-theme.css';
import { plural } from '../../lib/format';

const TABS = [
  { id: 'config', label: 'Configurações' },
  { id: 'targets', label: 'Aplica-se a' },
  { id: 'history', label: 'Histórico de versões' },
  { id: 'promotion', label: 'Promoção a alerta' },
  { id: 'response', label: 'Resposta automática' },
  { id: 'advanced', label: 'Avançado' },
] as const;
type TabId = (typeof TABS)[number]['id'];
/** The behavioural engine's screens: only in a threat protection policy (where `content.behavior` lives). */
const BEHAVIOR_TABS: readonly TabId[] = ['promotion', 'response'];

const LIST_LABEL: Record<DeviceType, string> = {
  workstation: 'Políticas de estações',
  server: 'Políticas de servidores',
};

export function PolicyDetailPage() {
  const { id = '', cls } = useParams();
  const location = useLocation();
  const policy = useAsync((signal) => policiesApi.get(id, signal), [id]);
  const types = useAsync((signal) => policiesApi.types(signal), []);
  usePageTitle(policy.data ? policy.data.name : 'Política');
  const deviceType = policy.data ? deviceTypeOf(policy.data) : policyClassFromSegment(cls);
  // Old links (`/policies/:id`, or a policy opened under the other list) settle on the address of its device type, so
  // the menu shows where the policy lives.
  if (policy.data && policyClassFromSegment(cls) !== deviceTypeOf(policy.data)) {
    return <Navigate to={`${policyHref(policy.data.id, deviceTypeOf(policy.data))}${location.search}`} replace />;
  }
  const crumbs = [
    ...(deviceType ? [{ label: LIST_LABEL[deviceType], to: policyListHref(deviceType) }] : []),
    ...(deviceType && policy.data
      ? [{ label: POLICY_TYPE_SHORT[policy.data.type] ?? policy.data.type, to: policyListHref(deviceType, policy.data.type) }]
      : []),
    { label: policy.data?.name || 'Política' },
  ];
  return (
    <>
      <Breadcrumbs items={crumbs} />
      <Loadable state={policy} loadingText="Carregando a política…" skeleton="page">
        {(p) => <PolicyView policy={p} types={types} reload={policy.reload} />}
      </Loadable>
    </>
  );
}


/** "Esta política se aplica a": groups, hosts and their systems, at a glance. */
function AppliesSummary({ policy: p, onTargets }: { policy: PolicyDetail; onTargets: () => void }) {
  const deviceType = deviceTypeOf(p);
  const counts = countsOf(p);
  const groups = p.targets.filter((t) => t.type === 'group').length;
  const direct = p.targets.filter((t) => t.type === 'device').length;
  const tags = p.targets.filter((t) => t.type === 'tag').length;
  const all = p.is_base || p.targets.some((t) => t.type === 'all');
  let scope: string;
  if (all) scope = ALL_DEVICES_LABEL[deviceType];
  else if (p.targets.length === 0) scope = 'nenhum alvo ainda';
  else
    scope = [
      groups ? plural(groups, 'grupo', 'grupos') : '',
      direct ? plural(direct, 'host atribuído diretamente', 'hosts atribuídos diretamente') : '',
      tags ? plural(tags, 'tag', 'tags') : '',
    ]
      .filter(Boolean)
      .join(', ');
  return (
    <section className="pol-summary" aria-label="Resumo da política">
      <div className="pol-summary-main">
        <span className="pol-summary-title">Esta política se aplica a</span>
        <span className="pol-summary-scope">
          <strong>{scope}</strong>
          {p.is_base ? <span className="muted"> — quando nenhuma outra política deste tipo se aplica</span> : null}
        </span>
        <span className="pol-summary-hosts">
          Em uso agora por <HostCounts counts={counts} />
        </span>
        {p.ransomguard_downgraded ? (
          <span className="state state-warning" role="status">
            RansomGuard: bloqueio desativado em {plural(p.ransomguard_downgraded, 'host Linux', 'hosts Linux')} até
            atualizar o agente (recebem auditar, só alerta, sem rollback).
          </span>
        ) : null}
        {p.reduced_version_devices ? (
          <span className="state state-warning" role="status">
            Versão reduzida (sem os itens da v2) em {plural(p.reduced_version_devices, 'dispositivo', 'dispositivos')}:
            o agente deles não anuncia a versão 2 da política.
          </span>
        ) : null}
        {!p.is_base && p.targets.length === 0 && !p.archived ? (
          <button type="button" className="link-button" onClick={onTargets}>
            Escolher grupos ou hosts
          </button>
        ) : null}
      </div>
      <dl className="pol-summary-facts">
        <div>
          <dt>Posição</dt>
          <dd>{p.is_base ? 'Base (sempre por último)' : p.priority !== null ? `${p.priority}ª na lista` : '—'}</dd>
        </div>
        <div>
          <dt>Em vigor</dt>
          <dd>{p.published_version ? `v${p.published_version}` : 'nenhuma versão publicada'}</dd>
        </div>
        <div>
          <dt>Última alteração</dt>
          <dd>
            <Time value={p.updated_at} />{' '}
            <span className="muted">
              {p.updated_by ? `por ${p.updated_by.username ?? 'usuário removido'}` : 'pela plataforma'}
            </span>
          </dd>
        </div>
      </dl>
    </section>
  );
}

function PolicyView({
  policy: p,
  types,
  reload,
}: {
  policy: PolicyDetail;
  types: AsyncState<PolicyTypesResponse>;
  reload: () => void;
}) {
  const auth = useAuth();
  const notify = useNotify();
  const isAdmin = auth.can('admin');
  const readOnly = !isAdmin || p.archived;
  const [tab, setTab] = useState<TabId>('config');
  const [unsaved, setUnsaved] = useState(false);
  const [renaming, setRenaming] = useState(false);
  const settings = useAsync((signal) => policiesApi.settings(signal), []);
  const meta = types.data?.types.find((t) => t.type === p.type);
  const status = policyStatus(p);
  const latest = p.versions[p.versions.length - 1];
  const deviceType = deviceTypeOf(p);
  const secondApproval = settings.data?.require_second_approval ?? false;

  return (
    <>
      <PageHeader
        title={p.name}
        subtitle={
          <span className="badge-row">
            <span>
              {POLICY_TYPE_LABEL[p.type] ?? p.type} · {DEVICE_TYPE_LABEL[deviceType].toLowerCase()}
            </span>
            {p.is_base ? <Badge tone="info">Política base</Badge> : null}
            <Badge tone={status.tone}>{status.text}</Badge>
          </span>
        }
        actions={
          <>
            <IconButton icon="refresh" label="Atualizar a política" onClick={reload} />
            {isAdmin && !p.archived ? (
              <button type="button" className="btn" onClick={() => setRenaming(!renaming)} aria-expanded={renaming}>
                Renomear
              </button>
            ) : null}
            {isAdmin && !p.archived && !p.is_base ? (
              <ConfirmButton
                label={p.enabled ? 'Desativar' : 'Ativar'}
                title={p.enabled ? `Desativar a política ${p.name}?` : `Ativar a política ${p.name}?`}
                description={
                  p.enabled
                    ? 'Desativada, a política é ignorada: cada dispositivo passa a usar a próxima política da lista que se aplica (ou a base).'
                    : 'Ativada, a política volta a valer para os alvos dela, na posição atual da lista.'
                }
                confirmLabel={p.enabled ? 'Desativar' : 'Ativar'}
                onConfirm={async () => {
                  await policiesApi.update(p.id, { enabled: !p.enabled });
                  notify('success', p.enabled ? 'Política desativada.' : 'Política ativada.');
                }}
                onDone={reload}
              />
            ) : null}
            {isAdmin && !p.archived && !p.is_base ? (
              <ConfirmButton
                label="Arquivar"
                tone="danger"
                quietTrigger
                title={`Arquivar a política ${p.name}?`}
                description="A política deixa de valer e sai da lista; os dispositivos passam para a próxima política que se aplica (ou a base)."
                confirmLabel="Arquivar"
                onConfirm={async () => {
                  const res = await policiesApi.archive(p.id);
                  notify('success', `Política arquivada; ${plural(res.devices_changed, 'dispositivo', 'dispositivos')} com política alterada.`);
                }}
                onDone={reload}
              />
            ) : null}
          </>
        }
      />
      {renaming ? (
        <Rename
          policy={p}
          onDone={() => {
            setRenaming(false);
            reload();
          }}
          onCancel={() => setRenaming(false)}
        />
      ) : null}
      {p.description ? <p className="pol-description">{p.description}</p> : null}
      <AppliesSummary policy={p} onTargets={() => setTab('targets')} />
      <TabList
        label="Seções da política"
        idBase="pol"
        panelId={(key) => `pol-panel-${key}`}
        current={tab}
        onChange={setTab}
        tabs={TABS.filter((t) => p.type === 'threat_protection' || !BEHAVIOR_TABS.includes(t.id)).map((t) => ({
          key: t.id,
          label: (
            <>
              {t.label}
              {t.id === 'history' && p.pending_approval !== null ? (
                <span className="pol-dot" aria-label="(aprovação pendente)" />
              ) : null}
              {t.id === 'config' && unsaved && tab !== 'config' ? (
                <span className="pol-dot" aria-label="(alterações não salvas)" />
              ) : null}
            </>
          ),
        }))}
      />
      {/* The settings form stays mounted (hidden) while another tab is open: switching tabs to check the
          targets or the history must not throw away what was being edited. */}
      <div role="tabpanel" id="pol-panel-config" aria-labelledby="pol-tab-config" hidden={tab !== 'config'}>
        {meta ? (
          <PolicyForm
            key={`${p.id}-${latest?.version ?? 0}`}
            policy={p}
            meta={meta}
            requires={types.data?.requires ?? {}}
            readOnly={readOnly}
            secondApproval={secondApproval}
            onDirtyChange={setUnsaved}
            onSaved={(_version, published) => {
              reload();
              if (!published) setTab('history');
            }}
          />
        ) : tab !== 'config' ? null : types.error ? (
          <InlineError error={types.error} />
        ) : (
          <Loading text="Carregando os campos da política…" />
        )}
      </div>
      {tab === 'config' ? null : (
      <div role="tabpanel" id={`pol-panel-${tab}`} aria-labelledby={`pol-tab-${tab}`}>
        {tab === 'targets' ? (
          <TargetsPicker key={JSON.stringify(p.targets)} policy={p} readOnly={readOnly} onSaved={reload} />
        ) : null}
        {tab === 'history' ? (
          <VersionHistory
            policy={p}
            meta={meta}
            readOnly={readOnly}
            secondApproval={secondApproval}
            onChange={reload}
          />
        ) : null}
        {tab === 'promotion' && p.type === 'threat_protection' ? (
          <BehaviorPromotion policy={p} readOnly={readOnly} secondApproval={secondApproval} onChange={reload} />
        ) : null}
        {tab === 'response' && p.type === 'threat_protection' ? (
          <BehaviorResponse policy={p} readOnly={readOnly} secondApproval={secondApproval} onChange={reload} />
        ) : null}
        {tab === 'advanced' ? <AdvancedView policy={p} /> : null}
      </div>
      )}
    </>
  );
}

function Rename({ policy, onDone, onCancel }: { policy: PolicyDetail; onDone: () => void; onCancel: () => void }) {
  const notify = useNotify();
  const [name, setName] = useState(policy.name);
  const [description, setDescription] = useState(policy.description ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await policiesApi.update(policy.id, { name: name.trim(), description: description.trim() || null });
      notify('success', 'Nome e descrição atualizados.');
      onDone();
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };
  return (
    <form className="card stack" onSubmit={submit} aria-label="Renomear política">
      <div className="grid grid-2">
        <Field label="Nome da política">
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={128} required />
        </Field>
        <Field label="Descrição">
          <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={2000} />
        </Field>
      </div>
      <InlineError error={error} />
      <div className="button-row">
        <button type="submit" className="btn btn-primary" disabled={busy || !name.trim()}>
          Salvar nome
        </button>
        <button type="button" className="btn" onClick={onCancel}>
          Cancelar
        </button>
      </div>
    </form>
  );
}

