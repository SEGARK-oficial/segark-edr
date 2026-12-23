import { useCallback, useMemo, useState } from 'react';
import { useLocation, useNavigate, useParams, useSearchParams } from 'react-router';
import { CASE_PRIORITIES, caseHref, casesApi, type CaseDetail, type CaseEvent, type CasePriority, type CaseStatus, type Classification } from '../../api/cases';
import { isApiError } from '../../api/client';
import { consoleApi } from '../../api/console';
import type { ActionState } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { AssigneePicker } from '../../components/AssigneePicker';
import { ContextLink } from '../../components/ContextLink';
import { DeleteItem } from '../../components/DeleteItem';
import { Tabs, type TabDef } from '../../components/Tabs';
import { Icon, type IconName } from '../../components/icons';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import {
  ActionStateBadge, Badge, Button, Card, CursorPager, Field, InlineError, KeyValue,
  Breadcrumbs, Loadable, PageHeader, SearchInput, Segmented, Select, SeverityBadge, Time,
} from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { usePolling } from '../../hooks/usePolling';
import { actionLabel, ACTION_STATE_LABEL, SEVERITY_LABEL } from '../../lib/labels';
import { actionHref, conversationHref, RESPONSE_PATH } from '../../lib/routes';
import { DeviceQuickActions } from '../devices/DeviceOverview';
import { CaseDetections } from './CaseDetections';
import { CaseNotes } from './CaseNotes';
import { CreateCaseDialog } from './CaseDialogs';
import { CardTable } from '../../components/CardTable';
import { rootCauseApi } from '../../api/rootCause';
import { RootCauseCard } from '../investigation/RootCause';
import { AlertPreview } from '../alerts/AlertPreview';
import { previewClick } from './previewClick';
import { RANSOMWARE_STATE_LABEL } from '../alerts/RansomwareCard';

const STATES = [
  { value: 'open', label: 'Em investigação' }, { value: 'closed', label: 'Encerrados' }, { value: 'all', label: 'Todos' },
] satisfies { value: CaseStatus | 'all'; label: string }[];
const CLASSIFICATION: Record<Classification, string> = {
  confirmed: 'Incidente confirmado', authorized: 'Atividade autorizada',
  false_positive: 'Falso positivo', inconclusive: 'Inconclusivo',
};

function CaseBadge({ status }: { status: CaseStatus }) {
  return <Badge tone={status === 'closed' ? 'success' : 'info'}>{status === 'closed' ? 'Encerrado' : 'Em investigação'}</Badge>;
}

export function CasesPage() {
  usePageTitle('Casos');
  const navigate = useNavigate();
  const location = useLocation();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const status = STATES.find((s) => s.value === params.get('status'))?.value ?? 'open';
  const query = params.get('q') ?? '';
  const [cursors, setCursors] = useState<string[]>([]);
  const [creating, setCreating] = useState(false);
  const cursor = cursors.at(-1);
  const list = useAsync((signal) => casesApi.list({ status, q: query, cursor }, signal), [status, query, cursor]);

  const change = (key: string, value: string) => {
    setCursors([]);
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next);
  };

  return (
    <>
      <PageHeader title="Casos" subtitle="Investigações compartilhadas com detecções, evidências e ações de resposta."
        actions={<Button variant="primary" icon="plus" onClick={() => setCreating(true)}>Criar caso</Button>} />
      <Card>
        <div className="case-toolbar">
          <Segmented legend="Status do caso" options={STATES} value={status} onChange={(v) => change('status', v)} />
          <form key={query} className="button-row" onSubmit={(e) => {
            e.preventDefault();
            change('q', String(new FormData(e.currentTarget).get('q') ?? '').trim());
          }}>
            <SearchInput name="q" label="Buscar casos" placeholder="Título do caso" defaultValue={query} maxLength={160} />
            <Button type="submit">Buscar</Button>
          </form>
        </div>
        <Loadable state={list} skeleton="table" isEmpty={(data) => !data.items.length && !cursor}
          empty={
            // what is empty, said for this view, with the one action that fits it
            query ? (
              <>
                Nenhum caso corresponde a “{query}”.{' '}
                <button type="button" className="btn-link" onClick={() => change('q', '')}>Limpar a busca</button>
              </>
            ) : status === 'open' ? (
              <>
                Nenhum caso aberto.{' '}
                <button type="button" className="btn-link" onClick={() => setCreating(true)}>Criar um caso</button>
              </>
            ) : status === 'closed' ? (
              'Nenhum caso encerrado.'
            ) : (
              'Nenhum caso ainda. Crie um a partir de uma detecção ou pelo botão acima.'
            )
          }>
          {(d) => (
            <>
              <div className="table-wrap" role="region" aria-label="Resultados dos casos" tabIndex={0}><CardTable className="table table-dense">
                <caption className="sr-only">Lista de casos</caption>
                <thead><tr><th scope="col">Caso</th><th scope="col">Prioridade</th><th scope="col">Status</th><th scope="col">Responsável</th><th scope="col">Última atividade</th></tr></thead>
                <tbody>{d.items.map((c) => (
                  <tr key={c.id}>
                    <td className="cell-main"><ContextLink to={caseHref(c.id)}>{c.title}</ContextLink>{c.auto ? <> <AutoBadge /></> : null}</td>
                    <td><SeverityBadge severity={c.priority} /></td>
                    <td><CaseBadge status={c.status} /></td>
                    <td>{c.assignee_name || 'Sem responsável'}</td>
                    <td><Time value={c.updated_at} /></td>
                  </tr>
                ))}</tbody>
              </CardTable></div>
              <CursorPager page={cursors.length} hasNext={!!d.next_cursor} onPrevious={() => setCursors((p) => p.slice(0, -1))}
                onNext={() => { if (d.next_cursor) setCursors((p) => [...p, d.next_cursor as string]); }} />
            </>
          )}
        </Loadable>
      </Card>
      {creating ? <CreateCaseDialog onClose={() => setCreating(false)} onCreated={(c) => {
        notify('success', 'Caso criado.');
        navigate(caseHref(c.id), { state: { returnTo: location.pathname + location.search } });
      }} /> : null}
    </>
  );
}

function describeEvent(event: CaseEvent): { title: string; text?: string; icon: IconName; to?: string } {
  const d = event.detail;
  switch (event.kind) {
    // the actor is said beside the time: the text names only the role it changed
    case 'created': return d.auto
      ? { title: 'Caso aberto automaticamente', text: d.title, icon: 'audit', to: d.alert_id ? `/alerts/${encodeURIComponent(d.alert_id)}` : undefined }
      : { title: 'Caso aberto', text: d.assignee ? `Responsável: ${d.assignee}` : undefined, icon: 'audit' };
    case 'auto_linked': return { title: 'Detecções correlacionadas', text: correlatedText(event), icon: 'detections' };
    case 'linked_alert': return { title: 'Detecção vinculada', text: d.title, icon: 'detections', to: `/alerts/${encodeURIComponent(d.id)}` };
    case 'unlinked_alert': return { title: 'Detecção desvinculada', text: d.title, icon: 'detections', to: `/alerts/${encodeURIComponent(d.id)}` };
    case 'linked_action': return { title: 'Ação solicitada', text: actionLabel(d.app_id, d.kind), icon: 'actions', to: actionHref(d.id) };
    case 'action_transition': return { title: ACTION_STATE_LABEL[d.state as ActionState] ?? d.state, text: actionLabel(d.app_id, d.kind), icon: 'actions', to: actionHref(d.id) };
    // backend auto_cases.escalate: a ransomware detection's containment was re-assessed, or the sensor went down
    case 'containment_changed': return {
      title: RANSOMWARE_STATE_LABEL[String(d.state)] ? `Ransomware: ${RANSOMWARE_STATE_LABEL[String(d.state)].toLowerCase()}` : 'Estado da contenção mudou',
      text: Array.isArray(d.why) ? (d.why as unknown as string[]).join('\n') : d.title,
      icon: 'warning',
      to: d.alert_id ? `/alerts/${encodeURIComponent(d.alert_id)}` : undefined,
    };
    case 'sensor_out': return { title: 'Sensor fora durante o incidente', text: d.title, icon: 'warning', to: d.alert_id ? `/alerts/${encodeURIComponent(d.alert_id)}` : undefined };
    case 'priority_changed': return { title: 'Prioridade alterada', text: SEVERITY_LABEL[d.priority as CasePriority], icon: 'warning' };
    case 'assigned': return { title: 'Responsável alterado', text: d.assignee ? `Novo responsável: ${d.assignee}` : 'Sem responsável', icon: 'users' };
    case 'note': return { title: 'Nota adicionada', text: 'Ver notas da investigação', icon: 'audit', to: '?tab=notes' };
    case 'closed': return { title: 'Caso encerrado', text: d.resolution, icon: 'success' };
    case 'reopened': return { title: 'Caso reaberto', icon: 'refresh' };
    // backend routes_ai_conversations.to_case: metadados e hashes da sessão de IA; o conteúdo fica na sessão (permissão)
    case 'ai_session': return {
      title: 'Sessão de IA juntada',
      text: [d.client, d.user, d.hostname].filter(Boolean).join(' · ') || undefined,
      icon: 'audit',
      to: d.session_key ? conversationHref(String(d.session_key)) : undefined,
    };
    default: return { title: event.kind, icon: 'audit' };
  }
}

/** ``auto_linked`` (backend openedr/auto_cases.py): each detection the correlation linked and why. */
export function correlatedText(event: CaseEvent): string {
  const detail = event.detail as unknown as { alerts?: { title: string; reasons?: string[] }[]; total?: number };
  const alerts = detail.alerts ?? [];
  const lines = alerts.map((a) => `${a.title} — ${(a.reasons ?? []).join(', ')}`);
  const more = (detail.total ?? alerts.length) - alerts.length;
  return [...lines, ...(more > 0 ? [`e mais ${more}`] : [])].join('\n');
}

function AutoBadge() {
  return <Badge tone="info" title="Aberto pela correlação automática das detecções">Automático</Badge>;
}

function eventActor(event: CaseEvent): string {
  if (event.kind !== 'action_transition') return event.actor;
  if (event.actor.startsWith('device:')) return 'Agente';
  if (event.actor.startsWith('system:')) return 'Plataforma';
  if (event.actor.startsWith('user:')) return 'Operador';
  return event.actor;
}

const ALERT_PATH = '/alerts/';

function CaseWorkspace({ data, reload }: { data: CaseDetail; reload: () => void }) {
  const auth = useAuth();
  const notify = useNotify();
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const tabs: TabDef<string>[] = [
    { key: 'activity', label: 'Linha do tempo' },
    { key: 'notes', label: `Evidências e notas (${data.note_total ?? 0})` },
    { key: 'detections', label: `Detecções (${data.alert_total})` },
    { key: 'response', label: `Resposta (${data.action_total})` },
  ];
  const section = tabs.find(({ key }) => key === params.get('tab')) ?? tabs[0];
  // The detection opened beside the case (the lab, 2026-12-05: going to each detection's page and back was slow).
  const preview = params.get('det');
  const [stepIds, setStepIds] = useState<string[]>([]);
  const openAlert = useCallback((id: string | null, ids?: string[]) => {
    if (ids) setStepIds(ids);
    setParams((current) => {
      const next = new URLSearchParams(current);
      if (id) next.set('det', id);
      else next.delete('det');
      return next;
    }, { replace: true });
  }, [setParams]);
  const onStep = useMemo(() => {
    const ids = stepIds.length ? stepIds : data.alerts.map((a) => a.id);
    const at = preview ? ids.indexOf(preview) : -1;
    if (at < 0) return undefined;
    return {
      previous: at > 0 ? () => openAlert(ids[at - 1]) : null,
      next: at < ids.length - 1 ? () => openAlert(ids[at + 1]) : null,
    };
  }, [data.alerts, openAlert, preview, stepIds]);
  const tab = section.key;
  const breadcrumbs = [{ label: 'Casos', to: '/cases' }, { label: data.title, to: caseHref(data.id) }, { label: section.label }];
  const [dialog, setDialog] = useState<'assign' | 'priority' | 'close' | null>(null);
  const [target, setTarget] = useState('');
  const [priority, setPriority] = useState(data.priority);
  const [owner, setOwner] = useState(data.assignee_id ?? '');
  const [classification, setClassification] = useState<Classification>('confirmed');
  const [resolution, setResolution] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const closed = data.status === 'closed';
  const devices = [...new Map(data.alerts.map((a) => [a.device_id, a.hostname])).entries()];
  const device = useAsync((signal) => consoleApi.device(target, signal), [target], { enabled: !!target && auth.can('responder') && !closed });
  const mutate = async (request: () => Promise<unknown>, message: string, done?: () => void) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await request();
      done?.();
      setDialog(null);
      reload();
      notify('success', message);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  const closeDialog = () => { if (!busy) { setDialog(null); setError(null); } };
  // The case says what it is missing, in the order an investigation fills it: a signal, evidence, a response.
  const next: { text: string; action: string; tab: string } | null = closed
    ? null
    : data.alert_total === 0
      ? { text: 'o caso ainda não tem detecção vinculada.', action: 'Vincular detecção', tab: 'detections' }
      : (data.note_total ?? 0) === 0
        ? { text: 'nenhuma evidência ou nota registrada.', action: 'Ver evidências', tab: 'notes' }
        : data.action_total === 0 && auth.can('responder')
          ? { text: 'nenhuma ação de resposta nos dispositivos do caso.', action: 'Planejar resposta', tab: 'response' }
          : null;


  return (
    <>
      <PageHeader title={data.title} breadcrumbs={breadcrumbs} backTo="/cases"
        meta={<><CaseBadge status={data.status} /><SeverityBadge severity={data.priority} />{data.auto ? <AutoBadge /> : null}<span>{data.assignee_name || 'Sem responsável'}</span></>}
        actions={<>
          {closed
            ? <Button loading={busy} onClick={() => void mutate(() => casesApi.reopen(data.id), 'Caso reaberto.')}>Reabrir caso</Button>
            : <Button onClick={() => { setError(null); setDialog('close'); }}>Encerrar caso</Button>}
          <DeleteItem kind="case" id={data.id} name={data.title} />
        </>} />
      {!dialog ? <InlineError error={error} /> : null}
      {next ? (
        <p className="state state-info case-next" role="status">
          <strong>Próximo passo:</strong> {next.text}{' '}
          <button type="button" className="btn btn-small" onClick={() => setParams({ tab: next.tab }, { state })}>
            {next.action}
          </button>
        </p>
      ) : null}
      <Tabs tabs={tabs} current={tab} label="Seções do caso" onChange={(key) =>
        setParams(key === 'activity' ? {} : { tab: key }, { state })
      }>
        <div className={`case-workspace${preview ? ' has-side-panel' : ''}`}>
          <div className="stack">
            {tab === 'activity' ? <Card title="Trilha da investigação">
              <ol className="evidence-trace">
                {[...data.events].reverse().map((event) => {
                  const entry = describeEvent(event);
                  return (
                    <li key={`${event.kind}:${event.id}`} className={event.kind === 'linked_alert' ? 'evidence-signal' : undefined}>
                      <span className="evidence-marker"><Icon name={entry.icon} size={15} /></span>
                      <div><strong>{entry.title}</strong>
                        <span className="muted small evidence-time"><Time value={event.at} /> · {eventActor(event)}</span>
                        {entry.text ? <div className="pre-wrap">{entry.to ? (
                          <ContextLink
                            to={entry.to}
                            onClick={entry.to.startsWith(ALERT_PATH)
                              ? previewClick((id) => openAlert(id), decodeURIComponent(entry.to.slice(ALERT_PATH.length)))
                              : undefined}
                          >{entry.text}</ContextLink>
                        ) : entry.text}</div> : null}
                      </div>
                    </li>
                  );
                })}
              </ol>
              {data.events_truncated ? <p className="muted small">São exibidos os 100 registros mais recentes.</p> : null}
            </Card> : null}
            {tab === 'notes' ? <CaseNotes caseId={data.id} closed={closed} onSaved={reload} /> : null}
            {tab === 'detections' ? <CaseDetections caseId={data.id} open={!closed} onChanged={reload} onOpen={openAlert} /> : null}
            {tab === 'response' ? <Card title="Resposta" actions={<ContextLink className="btn btn-small" to={`${RESPONSE_PATH}?case_id=${encodeURIComponent(data.id)}`}>Acompanhar</ContextLink>}>
              {data.actions.length ? <ul className="case-action-list">{data.actions.map((a) => (
                <li key={a.id}><div><ContextLink to={actionHref(a.id)}>{actionLabel(a.app_id, a.kind)}</ContextLink><div className="muted small">
                  {a.hostname} · <Time value={a.completed_at ?? a.created_at} />
                </div></div><ActionStateBadge state={a.state} /></li>
              ))}</ul> : <p className="muted">Nenhuma ação vinculada ao caso.</p>}
              {data.action_total > data.actions.length ? <p className="muted small">Exibindo {data.actions.length} de {data.action_total} ações.</p> : null}
              {!closed && auth.can('responder') && devices.length ? (
                <div className="stack-tight case-note">
                  <Field label="Dispositivo para resposta">
                    <Select value={target} onChange={(e) => setTarget(e.target.value)}>
                      <option value="">Selecione o dispositivo…</option>
                      {devices.map(([id, host]) => <option key={id} value={id}>{host}</option>)}
                    </Select>
                  </Field>
                  {target ? <Loadable state={device}>{(d) => (
                    <div className="button-row">
                      <DeviceQuickActions device={d} caseId={data.id} onCreated={() => { reload(); device.reload(); }} />
                    </div>
                  )}</Loadable> : null}
                </div>
              ) : null}
            </Card> : null}
          </div>
          <div className="stack">
            <Card title="Resumo do caso" className="case-summary" actions={!closed ? <Button size="sm" onClick={() => {
              setOwner(data.assignee_id ?? ''); setError(null); setDialog('assign');
            }}>Atribuir</Button> : undefined}>
              <KeyValue items={[
                ['Responsável', data.assignee_name || 'Sem responsável'], ['Abertura', <Time key="opened" value={data.created_at} />],
                ['Prioridade', <span key="priority" className="button-row">
                  <SeverityBadge severity={data.priority} />
                  {!closed ? <Button size="sm" onClick={() => { setPriority(data.priority); setError(null); setDialog('priority'); }}>Alterar prioridade</Button> : null}
                </span>],
                ['Detecções', data.alert_total], ['Última atividade', <Time key="updated" value={data.updated_at} />],
                ['Classificação', data.classification ? CLASSIFICATION[data.classification] : null],
                ['Resolução', data.resolution],
              ]} />
            </Card>
            {data.alert_total ? <RootCauseCard load={(signal) => rootCauseApi.case(data.id, signal)} deps={[data.id, data.alert_total]} /> : null}

          </div>
        </div>
      </Tabs>
      {dialog ? (
        <Modal title={dialog === 'close' ? 'Encerrar caso' : dialog === 'priority' ? 'Alterar prioridade' : 'Atribuir caso'} onClose={closeDialog}>
          <form className="stack" onSubmit={(e) => {
            e.preventDefault();
            if (dialog === 'assign' && owner) void mutate(() => casesApi.assign(data.id, owner), 'Responsável atualizado.');
            if (dialog === 'priority') void mutate(() => casesApi.prioritize(data.id, priority), 'Prioridade atualizada.');
            if (dialog === 'close' && resolution.trim()) {
              void mutate(() => casesApi.close(data.id, { classification, resolution: resolution.trim() }), 'Caso encerrado.', () => setResolution(''));
            }
          }}>
            {dialog === 'assign' ? (
              <AssigneePicker value={owner} onChange={setOwner} disabled={busy}
                initial={data.assignee_id && data.assignee_name ? { id: data.assignee_id, name: data.assignee_name } : undefined} />
            ) : dialog === 'priority' ? (
              <Field label="Prioridade">
                <Select value={priority} onChange={(e) => setPriority(e.target.value as CasePriority)}>
                  {CASE_PRIORITIES.map((key) => <option key={key} value={key}>{SEVERITY_LABEL[key]}</option>)}
                </Select>
              </Field>
            ) : (
              <>
                <p className="muted">As detecções e as ações mantêm os estados atuais.</p>
                <Field label="Classificação"><Select value={classification} onChange={(e) => setClassification(e.target.value as Classification)}>
                  {Object.entries(CLASSIFICATION).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
                </Select></Field>
                <Field label="Justificativa"><textarea rows={3} required maxLength={4000} value={resolution} onChange={(e) => setResolution(e.target.value)} /></Field>
              </>
            )}
            <InlineError error={error} />
            <div className="modal-actions">
              <Button onClick={closeDialog} disabled={busy}>Cancelar</Button>
              <Button type="submit" variant="primary" loading={busy} disabled={dialog === 'assign' ? !owner : dialog === 'priority' ? priority === data.priority : !resolution.trim()}>
                {dialog === 'assign' ? 'Salvar responsável' : dialog === 'priority' ? 'Salvar prioridade' : 'Encerrar caso'}
              </Button>
            </div>
          </form>
        </Modal>
      ) : null}
      {preview ? <AlertPreview id={preview} onClose={() => openAlert(null)} onChanged={reload} onStep={onStep} /> : null}
    </>
  );
}

export function CaseDetailPage() {
  const { id = '' } = useParams();
  const detail = useAsync((signal) => casesApi.get(id, signal), [id]);
  usePageTitle(detail.data?.title ?? 'Caso');
  usePolling(detail.reload, 30_000);
  return <>
    {!detail.data || isApiError(detail.error, 403) || isApiError(detail.error, 404)
      ? <Breadcrumbs items={[{ label: 'Casos', to: '/cases' }, { label: 'Caso' }]} /> : null}
    <Loadable state={detail} skeleton="page">{(data) => <CaseWorkspace key={data.id} data={data} reload={detail.reload} />}</Loadable>
  </>;
}
