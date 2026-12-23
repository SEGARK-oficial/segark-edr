import { ContextLink } from '../../components/ContextLink';
import { useEffect, useState, type FormEvent, type ReactNode } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import { consoleApi } from '../../api/console';
import { alertsApi, usersApi } from '../../api/endpoints';
import type { AlertDetail, AlertHistoryEntry, AlertNote, AlertStatus, User } from '../../api/types';
import { AlertCaseControls } from '../cases/CaseDialogs';
import { AssignDetection } from './AssignDetection';
import { useAuth } from '../../auth/AuthContext';
import { useNotify } from '../../components/Notices';
import { DeleteItem } from '../../components/DeleteItem';
import { DeviceRef } from '../../components/DeviceRef';
import { roleHint } from '../../components/RoleGate';
import {
  MenuDisclosure,
  Button,
  AlertStatusBadge,
  Breadcrumbs,
  Card,
  Field,
  IconButton,
  InlineError,
  JsonBlock,
  KeyValue,
  Loadable,
  Mono,
  PageHeader,
  SeverityBadge,
  Time,
} from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { DeviceQuickActions } from '../devices/DeviceOverview';
import { SendForAnalysis } from '../intel/IntelSharingPage';
import { ResolutionPresets } from './resolution';
import { repeatLabel, repeatTargets, updateAuthorizedLabel } from './repeats';
import { AffectedAssetsCard, AlertStoryCard, CONTEXT_SHOWN_KEYS, TargetCard, hasContext } from './DetectionContext';
import { RansomwareCard } from './RansomwareCard';
import { PolicyCategoryBadge, PolicyEventCard } from './PolicyEventCard';
import { QuarantineFileCard } from './QuarantineFileCard';
import { AgentTamperCard, AuthorizationBadge, CategoryBadge } from './AgentTamperCard';
import { shortId, stringify } from '../../lib/format';
import { scoreBand, type AlertReputation, type HashEntry, type ReputationOrigin } from '../../api/reputation';
import {
  ALERT_SOURCE_LABEL,
  ALERT_STATUSES,
  ALERT_STATUS_LABEL,
  CLOSING_STATUSES,
  DETECT_ONLY_LABEL,
  HASH_LIST_LABEL,
  HASH_STATE_LABEL,
  REPUTATION_ORIGIN_LABEL,
  SCAN_TYPE_LABEL,
  SCORE_BAND_LABEL,
  THREAT_SOURCE_LABEL,
  THREAT_TYPE_LABEL,
  VERDICT_SOURCE_LABEL,
  label,
} from '../../lib/labels';
import { alertOs, fieldApplies, OS_LABEL, type DeviceOs } from '../../lib/deviceOs';
import { liveResponseHref, processTreeHref } from '../../lib/routes';
import { catalogHref } from '../investigation/datalakeDefinition';
import { TabList, tabId } from '../../components/Tabs';
import { AlertInvestigation } from '../investigation/IncidentStoryPage';
import { Confidence } from '../../components/Confidence';
import { ChainSteps } from '../devices/DeviceBehaviorCard';
import { AiInstanceLineage } from '../ai/AiInstanceLineage';
import { ContainInstanceButton, CoordinatedResponseLink } from '../ai/ContainInstance';
import { liveResponseBlocker } from '../devices/liveResponseAccess';
import { isProtectedRule } from '../../api/detectionExceptions';
import { CreateExceptionDialog } from './DetectionExceptions';
import { ResponseActionCard } from './ResponseActionCard';
import { CommandLine } from '../../components/CommandLine';
import { rootCauseApi } from '../../api/rootCause';
import { RootCauseCard } from '../investigation/RootCause';

/** Shown first in "O que aconteceu"; the other summary fields follow. */
const LEAD_FIELDS = new Set(['exe', 'cmdline', 'user', 'parent_exe', 'sha256', 'path', 'threat_name']);

/** Fields of "O que aconteceu"; the third item ties a field to the system whose agent sends it (a systemd unit,
 *  a container: Linux), so it never shows for a device of the other one (lib/deviceOs.ts `fieldApplies`). */
const SUMMARY_FIELDS: [keyof NonNullable<AlertDetail['summary']>, string, DeviceOs?][] = [
  ['exe', 'Executável'],
  ['cmdline', 'Linha de comando'],
  ['pid', 'PID'],
  ['ppid', 'PPID'],
  ['parent_exe', 'Executável pai'],
  ['user', 'Usuário'],
  ['sha256', 'SHA-256'],
  ['path', 'Caminho'],
  ['threat_name', 'Ameaça'],
  ['threat_type', 'Tipo de ameaça'],
  ['subject', 'Assunto'],
  ['source_ip', 'IP de origem'],
  ['failures', 'Falhas na janela'],
  ['window_seconds', 'Janela em segundos'],
  ['details', 'Detalhes'],
  // The same rule on the children of this process, folded into this alert (openedr/alerts.py `_fold_chains`).
  ['occurrences', 'Ocorrências'],
  ['chain_repeats', 'Também na mesma cadeia de processos'],
  ['container_id', 'Contêiner', 'linux'],
  // SENSOR-ALERTS-DROPPED (contract §12.4): the sensor's own health alert.
  ['dropped', 'Alertas descartados'],
  ['dropped_high', 'Descartados HIGH/CRITICAL'],
  ['dropped_rules', 'Regras mais descartadas'],
  // Agent self-protection (contract §14.4): SENSOR-STOPPING, SENSOR-DOWN, SENSOR-TAMPER-INTEGRITY.
  ['sender_comm', 'Quem mandou parar (processo)'],
  ['sender_pid', 'PID de quem mandou parar'],
  ['sender_uid', 'UID de quem mandou parar', 'linux'],
  ['sender_exe', 'Executável de quem mandou parar'],
  ['via_systemd', 'Parada pelo systemd', 'linux'],
  ['down_reason', 'Motivo da queda', 'linux'],
  ['unit', 'Unit do systemd', 'linux'],
  ['silent_s', 'Segundos sem sinal do sensor'],
  ['systemd_result', 'Resultado no systemd', 'linux'],
  ['manifest_version', 'Versão do manifesto assinado'],
  ['deviations', 'Arquivos divergentes'],
  ['deviated_paths', 'Arquivos (até 5)'],
  ['integrity_error', 'Erro da verificação'],
  // Agent K5 (docs/contratos/autorreparo-autoprotecao.md): SENSOR-SELF-HEALED, SENSOR-SELF-HEAL-FAILED.
  ['self_heal_result', 'Resultado do autorreparo'],
  ['self_heal_reason', 'Motivo'],
  ['self_heal_attempt', 'Tentativa (contador do host)'],
  ['repaired', 'Arquivos reparados'],
  ['count_24h', 'Tentativas nas últimas 24 horas'],
  ['max_24h', 'Máximo em 24 horas'],
  // SENSOR-TAMPER-BLOCKED (kernel anti-tamper).
  ['tamper_action', 'Ação (denied = negada, audited = só registrada)'],
  ['tamper_operation', 'Operação'],
  ['tamper_target', 'Alvo'],
  ['tamper_signal', 'Sinal', 'linux'],
  ['actor_comm', 'Processo que tentou'],
  ['actor_pid', 'PID de quem tentou'],
  ['actor_uid', 'UID de quem tentou', 'linux'],
  ['suppressed', 'Repetições suprimidas na janela'],
];

function pick(entry: Record<string, unknown>, keys: string[]): unknown {
  for (const k of keys) if (entry[k] !== undefined && entry[k] !== null && entry[k] !== '') return entry[k];
  return undefined;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Actor/author shown as "você", a known username, a short id, or the text itself ("system", a username). */
export function who(value: unknown, me: User | null, users: User[]): string {
  if (value === undefined || value === null || value === '') return '—';
  const s = String(value);
  const id = s.startsWith('user:') ? s.slice(5) : s;
  if (me && (id === me.id || s === me.username)) return 'você';
  const u = users.find((x) => x.id === id);
  if (u) return u.username;
  return UUID_RE.test(id) ? shortId(id) : s;
}

type DetailTab = 'summary' | 'investigation';
const TAB_ID = 'deteccao';
const panelId = (key: DetailTab) => `${TAB_ID}-painel-${key}`;

export function AlertDetailPage() {
  const { id = '' } = useParams();
  const auth = useAuth();
  const [params, setParams] = useSearchParams();
  const alert = useAsync((signal) => alertsApi.get(id, signal), [id]);
  // Only administrators can list users (assignment to someone else).
  const users = useAsync((signal) => usersApi.list({ limit: 200, offset: 0 }, signal), [], { enabled: auth.can('admin') });
  usePageTitle(alert.data ? alert.data.title : 'Detecção');
  const userList = users.data?.items ?? [];
  const notify = useNotify();
  const [excepting, setExcepting] = useState(false);

  return (
    <>
      <Breadcrumbs items={[{ label: 'Detecções', to: '/alerts' }, { label: alert.data?.title || 'Detecção' }]} />
      <Loadable state={alert} loadingText="Carregando a detecção…" skeleton="page">
        {(a) => {
          const s = a.summary ?? {};
          const os = alertOs(a);
          const pid = s.pid !== undefined && s.pid !== null && s.pid !== '' ? String(s.pid) : null;
          const at = a.observed_at ?? a.first_seen ?? '';
          const ctx = hasContext(a.context) ? a.context : null;
          const guid = ctx?.process.guid ?? '';
          // The story needs the actor's guid (contract deteccao-contexto): from the parsed context or the flat column.
          const storyGuid = guid || (typeof s.process_guid === 'string' ? s.process_guid : '');
          // With the context, the process, parent and user live in their own cards (never twice on the page).
          const shown = (k: string, owner?: DeviceOs) =>
            fieldApplies(owner, os) && present(s[k as keyof typeof s]) && !(ctx && CONTEXT_SHOWN_KEYS.has(k));
          const treeHref = processTreeHref(a.device_id, { pid, guid, alert: guid ? a.id : null, at });
          // "Who wrote this file": the av quarantine row has no process; the data lake has the writer (whoWroteHref).
          const writerHref = !a.device_deleted ? whoWroteHref(a) : null;
          // The investigation (who started whom, what each process did) is a tab of the detection, not another page:
          // offered for every detection an analyst can open, even without the actor's guid (the tab says why).
          const canInvestigate = auth.can('analyst') && (!!storyGuid || a.source === 'detection');
          const tab: DetailTab = canInvestigate && params.get('tab') === 'investigation' ? 'investigation' : 'summary';
          const openTab = (key: DetailTab) => {
            const next = new URLSearchParams(params);
            if (key === 'summary') {
              // the graph's own state (view, reading, selected node) belongs to the investigation tab
              for (const k of ['tab', 'view', 'mode', 'node']) next.delete(k);
            } else next.set('tab', key);
            setParams(next, { replace: true });
          };
          return (
            <>
              <PageHeader
                title={a.title || '(sem título)'}
                meta={
                  <>
                    <SeverityBadge severity={a.severity} />
                    <Confidence value={s.behavior?.confidence} />
                    <AlertStatusBadge status={a.status} />
                    <CategoryBadge alert={a} />
                    <PolicyCategoryBadge alert={a} />
                    <AuthorizationBadge value={a.summary?.authorized} check={a.summary?.authorization_check} shutdown={a.summary?.host_shutdown} shutdownState={a.summary?.shutdown_state} />
                    <span>{label(ALERT_SOURCE_LABEL, a.source)}</span>
                    <span>
                      em <DeviceRef deviceId={a.device_id} hostname={a.hostname} deleted={a.device_deleted} />
                      {os ? <span className="muted"> ({OS_LABEL[os]})</span> : null}
                    </span>
                    {a.case_deleted ? <span className="muted">· Caso excluído</span> : null}
                    <span>· Responsável: {a.assignee_id ? a.assignee_name || who(a.assignee_id, auth.user, userList) : 'Sem responsável'}</span>
                    <span>
                      · Última ocorrência <Time value={a.last_seen} />
                    </span>
                  </>
                }
                actions={
                  <>
                    {/* One primary action: investigate (or come back to it); the case and the pivots are secondary. */}
                    {canInvestigate && tab === 'summary' ? (
                      <Button variant="primary" icon="target" onClick={() => openTab('investigation')}>
                        {a.status === 'in_progress' || a.case_id ? 'Retomar investigação' : 'Investigar'}
                      </Button>
                    ) : null}
                    <AlertCaseControls alert={a} compact />
                    {((pid || guid || a.event_id || writerHref) && auth.can('analyst')) ||
                    (blockHref(a) && auth.can('admin')) ||
                    (auth.can('admin') && a.policy_id && !isProtectedRule(a.policy_id)) ? (
                      <MenuDisclosure label="Mais">
                        {(pid || guid) && auth.can('analyst') && !a.device_deleted ? <ContextLink to={treeHref}>Árvore de processos</ContextLink> : null}
                        {a.event_id && auth.can('analyst') ? (
                          <ContextLink to={`/investigation/events/${encodeURIComponent(a.event_id)}/related`}>Eventos relacionados</ContextLink>
                        ) : null}
                        {writerHref && auth.can('analyst') ? <ContextLink to={writerHref}>Quem gravou este arquivo</ContextLink> : null}
                        {blockHref(a) && auth.can('admin') ? (
                          <Link className="is-danger" to={blockHref(a) as string}>
                            Bloquear este hash…
                          </Link>
                        ) : null}
                        {auth.can('admin') && a.policy_id && !isProtectedRule(a.policy_id) ? (
                          <button type="button" onClick={() => setExcepting(true)}>
                            Criar exceção (falso positivo conhecido)…
                          </button>
                        ) : null}
                      </MenuDisclosure>
                    ) : null}
                    <DeleteItem kind="alert" id={a.id} name={a.title || '(sem título)'} />
                    <IconButton icon="refresh" label="Atualizar a detecção" onClick={alert.reload} />
                  </>
                }
              />
              {excepting ? (
                <CreateExceptionDialog
                  draft={{
                    policy_id: a.policy_id ?? "",
                    title: a.title,
                    process_path: typeof s.exe === 'string' ? s.exe : null,
                    parent_path: typeof s.parent_exe === 'string' && s.parent_exe.startsWith('/') ? s.parent_exe : null,
                    cmdline: typeof s.cmdline === 'string' ? s.cmdline : null,
                    file_path: typeof s.target_path === 'string' && s.target_path ? s.target_path : typeof s.path === 'string' ? s.path : null,
                    device_id: a.device_id,
                    hostname: a.hostname,
                    source_alert_id: a.id,
                  }}
                  onClose={() => setExcepting(false)}
                  onCreated={(e) => {
                    setExcepting(false);
                    notify('success', `Exceção “${e.name}” criada: as próximas detecções que casarem chegam encerradas.`);
                  }}
                />
              ) : null}
              {s.incident_alert_id ? (
                <p className="state state-error" role="alert">
                  <strong>Durante incidente aberto</strong>
                  {s.incident_kind ? ` (${s.incident_kind})` : ''}: o sensor fora deixa o host sem detecção nem contenção.{' '}
                  <Link to={`/alerts/${encodeURIComponent(s.incident_alert_id)}`}>{s.incident_title || 'Ver o incidente'}</Link>
                </p>
              ) : null}
              {s.ransomware_alert_id ? (
                <p className={s.response_outcome === 'killed' ? 'state state-info' : 'state state-error'} role="status">
                  Relatório de encerramento do sensor para uma detecção de ransomware.{' '}
                  <Link to={`/alerts/${encodeURIComponent(s.ransomware_alert_id)}`}>Ver a detecção e o estado da contenção</Link>
                </p>
              ) : null}
              {updateAuthorizedLabel(s) ? (
                <p className="state state-info" role="status" data-testid="update-authorized">
                  <strong>{updateAuthorizedLabel(s)}</strong>: o instalador do agente
                  {s.update_installer ? (
                    <>
                      {' '}
                      (<span className="mono">{s.update_installer}</span>)
                    </>
                  ) : null}{' '}
                  reiniciou as units do agente durante uma atualização registrada pela plataforma. Chegou encerrada,
                  informativa; o evento segue no data lake.
                </p>
              ) : null}
              {repeatLabel(s, a.first_seen, a.last_seen) ? (
                <div className="state state-info" role="status" data-testid="repeat-group">
                  <p>
                    <strong>{repeatLabel(s, a.first_seen, a.last_seen)}</strong> da mesma regra, no mesmo dispositivo e a
                    partir do mesmo processo pai: agrupadas neste alerta (cada evento segue no data lake).
                  </p>
                  {repeatTargets(s).listed.length ? (
                    <>
                      <p className="small">Alvos:</p>
                      <ul className="small mono">
                        {repeatTargets(s).listed.map((t) => (
                          <li key={t}>{t}</li>
                        ))}
                      </ul>
                      {repeatTargets(s).omitted ? (
                        <p className="small muted">e mais {repeatTargets(s).omitted} alvo(s) diferente(s) não listado(s)</p>
                      ) : null}
                    </>
                  ) : null}
                </div>
              ) : null}
              {s.suppressed_by ? (
                <p className="state state-info" role="status">
                  Encerrada ao chegar pela exceção <strong>{s.suppressed_name || 'de detecção'}</strong> (falso positivo
                  conhecido). <Link to="/alerts/exceptions">Ver exceções</Link>
                </p>
              ) : null}
              {canInvestigate ? (
                <TabList<DetailTab>
                  tabs={[
                    { key: 'summary', label: 'Resumo' },
                    { key: 'investigation', label: 'Investigação' },
                  ]}
                  current={tab}
                  onChange={openTab}
                  label="Seções da detecção"
                  idBase={TAB_ID}
                  panelId={panelId}
                />
              ) : null}
              {tab === 'investigation' ? (
                <div role="tabpanel" id={panelId('investigation')} aria-labelledby={tabId(TAB_ID, 'investigation')} className="tab-panel">
                  <AlertInvestigation
                    alertId={a.id}
                    caseId={a.case_id}
                    fallback={
                      pid ? (
                        <ContextLink className="btn" to={treeHref}>
                          Abrir a árvore de processos pelo PID {pid}
                        </ContextLink>
                      ) : null
                    }
                  />
                </div>
              ) : (
              <div
                role={canInvestigate ? 'tabpanel' : undefined}
                id={canInvestigate ? panelId('summary') : undefined}
                aria-labelledby={canInvestigate ? tabId(TAB_ID, 'summary') : undefined}
                className={canInvestigate ? 'tab-panel stack' : 'stack'}
              >
              <div className="detection-layout">
                <div className="stack">
                  <Card title="O que aconteceu">
                    <KeyValue
                      items={[
                        ...SUMMARY_FIELDS.filter(([k, , owner]) => LEAD_FIELDS.has(k) && shown(k, owner)).map(
                          ([k, text]) =>
                            [
                              text,
                              k === 'cmdline' ? (
                                <CommandLine key={k} value={stringify(s[k])} />
                              ) : (
                                <span key={k} className="mono pre-wrap">{stringify(s[k])}</span>
                              ),
                            ] as [ReactNode, ReactNode],
                        ),
                        // The host is in "Ativos afetados" when the detection has its context.
                        ...(ctx
                          ? []
                          : ([
                              ['Onde', <DeviceRef key="host" deviceId={a.device_id} hostname={a.hostname} deleted={a.device_deleted} />],
                            ] as [ReactNode, ReactNode][])),
                        ['Quando', <Time key="o" value={a.observed_at ?? a.first_seen} />],
                        [
                          'MITRE ATT&CK',
                          a.mitre && a.mitre.length ? (
                            <span className="tag-list">
                              {a.mitre.map((m) => (
                                <Link key={m} className="tag" to={`/alerts?status=&mitre=${encodeURIComponent(m)}`}>
                                  {m}
                                </Link>
                              ))}
                            </span>
                          ) : null,
                        ],
                        ...SUMMARY_FIELDS.filter(([k, , owner]) => !LEAD_FIELDS.has(k) && shown(k, owner)).map(
                          ([k, text]) => [text, <span key={k} className="mono pre-wrap">{stringify(s[k])}</span>] as [ReactNode, ReactNode],
                        ),
                      ]}
                    />
                    <details className="details">
                      <summary>Detalhes da detecção</summary>
                      <KeyValue
                        items={[
                          ['Política / regra', a.policy_id ? <Mono>{a.policy_id}</Mono> : null],
                          ['Primeira ocorrência', <Time key="f" value={a.first_seen} />],
                          ['Última ocorrência', <Time key="l" value={a.last_seen} />],
                          ['Observado no host', <Time key="ob" value={a.observed_at} />],
                          ['Encerrado em', a.closed_at ? <Time key="c" value={a.closed_at} /> : null],
                          ['ID externo (agente)', a.external_id ? <Mono>{a.external_id}</Mono> : null],
                          ['Agrupamento', a.group_key ? <Mono>{a.group_key}</Mono> : null],
                          ['Resolução', a.resolution],
                        ]}
                      />
                    </details>
                  </Card>
                  {ctx ? <RootCauseCard load={(signal) => rootCauseApi.alert(a.id, signal)} deps={[a.id]} /> : null}
                  <BehaviorChainCard alert={a} />
                  <AgentTamperCard alert={a} />
                  <PolicyEventCard alert={a} />
                  <ResponseActionCard alert={a} />
                  {a.ransomware ? <RansomwareCard alert={a} onActed={alert.reload} /> : null}
                  <QuarantineFileCard alert={a} />
                  {ctx ? (
                    <>
                      <AffectedAssetsCard alert={a} ctx={ctx} os={os} />
                      <AlertStoryCard alert={a} ctx={ctx} os={os} />
                      <TargetCard ctx={ctx} />
                    </>
                  ) : a.context?.target ? (
                    // Varredura sem processo ator (memória/boot do Windows): só o alvo.
                    <TargetCard ctx={a.context} />
                  ) : null}
                  <OriginCard alert={a} />
                  <NotesCard alert={a} me={auth.user} users={userList} onAdded={alert.reload} />
                </div>
                <div className="stack">
                  {/* triage of the detection first, then what can be done on the host */}
                  <TriageCard alert={a} onChange={alert.reload} />
                  {a.device_deleted ? null : <NextSteps alert={a} onActed={alert.reload} />}
                </div>
              </div>
              <Card title="Histórico">
                <HistoryList entries={a.history ?? []} me={auth.user} users={userList} />
              </Card>
              <details className="details card">
                <summary>Linha original do agente</summary>
                {a.raw ? <JsonBlock value={a.raw} label="Linha original do agente" /> : <p className="muted">Sem dados brutos.</p>}
              </details>
              </div>
              )}
            </>
          );
        }}
      </Loadable>
    </>
  );
}

/**
 * L2/W2 (agent contract comportamental.md §3.4): the behavioral rule promoted to alert, its confidence (apart from the
 * severity) and the explainable chain the platform re-validated (`summary.behavior.chain`), step by step.
 */
function BehaviorChainCard({ alert }: { alert: AlertDetail }) {
  const b = alert.summary?.behavior;
  if (!b) return null;
  return (
    <Card title="Cadeia comportamental">
      <KeyValue
        items={[
          ['Regra', alert.policy_id ? <Mono>{`${alert.policy_id}${b.rule_version ? ` v${b.rule_version}` : ''}`}</Mono> : null],
          ['Título', b.rule_title || null],
          ['Gravidade', <SeverityBadge key="s" severity={alert.severity} />],
          ['Confiança', <Confidence key="c" value={b.confidence} />],
          ['Primeiro e último evento', b.behavior_first_ts ? `${b.behavior_first_ts} → ${b.behavior_last_ts || '?'}` : null],
          ['Pacote de regras', b.behavior_pack ? <Mono>{b.behavior_pack}</Mono> : null],
        ]}
      />
      {b.chain ? (
        <ChainSteps chain={b.chain} rejected="" />
      ) : (
        <p className="muted small">Sem cadeia: o agente não a mandou ou a plataforma a recusou (inválida); o alerta foi mantido.</p>
      )}
      {b.behavior_ai_instance && b.detection_id ? (
        <>
          <AiInstanceLineage instance={b.behavior_ai_instance} chain={b.chain} ruleId={alert.policy_id ?? ''} confidence={b.confidence} />
          <div className="button-row">
            <ContainInstanceButton
              deviceId={alert.device_id}
              detectionId={b.detection_id}
              instance={b.behavior_ai_instance}
              hostname={alert.hostname}
              ruleTitle={b.rule_title}
            />
            <CoordinatedResponseLink
              from={{ device: alert.device_id, detection: b.detection_id, instance: b.behavior_ai_instance, host: alert.hostname }}
            />
          </div>
        </>
      ) : null}
    </Card>
  );
}

function present(value: unknown): boolean {
  return value !== undefined && value !== null && value !== '';
}

/**
 * The response steps next to the detection, so the analyst acts without leaving it: isolate or scan the host, open a Live Response session, open the
 * host. Same components and rules as the device page.
 */
function NextSteps({ alert, onActed }: { alert: AlertDetail; onActed: () => void }) {
  const auth = useAuth();
  const device = useAsync((signal) => consoleApi.device(alert.device_id, signal), [alert.device_id], {
    enabled: auth.can('responder'),
  });
  return (
    <Card title="Resposta no dispositivo" className="next-steps">
      <div className="button-row">
        {device.data ? <DeviceQuickActions device={device.data} onCreated={onActed} /> : null}
        {auth.can('responder') && !(device.data && liveResponseBlocker(device.data)) ? (
          <ContextLink className="btn" to={liveResponseHref(alert.device_id)}>
            Live Response
          </ContextLink>
        ) : null}
        <Link className="btn btn-ghost" to={`/devices/${encodeURIComponent(alert.device_id)}`}>
          Abrir o dispositivo
        </Link>
      </div>
      {!auth.can('responder') ? <p className="muted small">{roleHint('responder', 'para isolar, varrer ou abrir o Live Response')}</p> : null}
    </Card>
  );
}

function TriageCard({ alert, onChange }: { alert: AlertDetail; onChange: () => void }) {
  const auth = useAuth();
  const notify = useNotify();
  const [status, setStatus] = useState<AlertStatus>(alert.status);
  const [resolution, setResolution] = useState(alert.resolution ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    setStatus(alert.status);
    setResolution(alert.resolution ?? '');
  }, [alert.status, alert.resolution]);

  if (!auth.can('analyst')) {
    return (
      <Card title="Triagem">
        <p className="muted">{roleHint('analyst')}</p>
      </Card>
    );
  }

  const closing = CLOSING_STATUSES.includes(status);
  const run = async (body: Parameters<typeof alertsApi.patch>[1], text: string) => {
    setBusy(true);
    setError(null);
    try {
      await alertsApi.patch(alert.id, body);
      notify('success', text);
      onChange();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const saveStatus = (e: FormEvent) => {
    e.preventDefault();
    if (closing && !resolution.trim()) return;
    void run(closing ? { status, resolution: resolution.trim() } : { status }, 'Status da detecção atualizado.');
  };

  const me = auth.user?.id;
  return (
    <Card title="Triagem">
      <form onSubmit={saveStatus} className="stack" aria-label="Status da detecção">
        <Field label="Status">
          <select value={status} onChange={(e) => setStatus(e.target.value as AlertStatus)}>
            {ALERT_STATUSES.map((s) => (
              <option key={s} value={s}>
                {ALERT_STATUS_LABEL[s]}
              </option>
            ))}
          </select>
        </Field>
        {closing ? (
          <>
            <Field label="Resolução (obrigatória ao encerrar)">
              <textarea rows={3} value={resolution} onChange={(e) => setResolution(e.target.value)} required maxLength={2000} />
            </Field>
            <ResolutionPresets status={status} onPick={setResolution} />
          </>
        ) : null}
        <div>
          <button type="submit" className="btn btn-primary" disabled={busy || (closing && !resolution.trim())}>
            Salvar status
          </button>
        </div>
      </form>
      <hr />
      <div className="stack">
        <span className="field-label">Atribuição</span>
        <div className="button-row">
          <button
            type="button"
            className="btn"
            disabled={busy || !me || alert.assignee_id === me}
            onClick={() => void run({ assignee_id: me }, 'Detecção atribuída a você.')}
          >
            Atribuir a mim
          </button>
          <button
            type="button"
            className="btn"
            disabled={busy || !alert.assignee_id}
            onClick={() => void run({ assignee_id: null, unassign: true }, 'Atribuição removida.')}
          >
            Remover atribuição
          </button>
        </div>
        <AssignDetection alert={alert} onSaved={onChange} />
      </div>
      <InlineError error={error} />
    </Card>
  );
}

function NotesCard({ alert, me, users, onAdded }: { alert: AlertDetail; me: User | null; users: User[]; onAdded: () => void }) {
  const auth = useAuth();
  const [body, setBody] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const notes: AlertNote[] = alert.notes ?? [];

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!body.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await alertsApi.addNote(alert.id, body.trim());
      setBody('');
      onAdded();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card title={`Notas (${notes.length})`}>
      {notes.length === 0 ? <p className="muted">Nenhuma nota ainda.</p> : null}
      <ol className="notes">
        {notes.map((n, i) => (
          <li key={String(n.id ?? i)} className="note">
            <div className="note-meta">
              <strong>{who(pick(n, ['author_username', 'author', 'author_id', 'created_by', 'user_id']), me, users)}</strong>{' '}
              <Time value={pick(n, ['created_at', 'at']) as string | undefined} />
            </div>
            <p className="pre-wrap">{stringify(n.body)}</p>
          </li>
        ))}
      </ol>
      {auth.can('analyst') ? (
        <form onSubmit={submit} className="stack" aria-label="Adicionar nota">
          <Field label="Nova nota">
            <textarea rows={3} value={body} onChange={(e) => setBody(e.target.value)} maxLength={10000} />
          </Field>
          <InlineError error={error} />
          <div>
            <button type="submit" className="btn btn-primary" disabled={busy || !body.trim()}>
              {busy ? 'Adicionando…' : 'Adicionar nota'}
            </button>
          </div>
        </form>
      ) : (
        <p className="muted">{roleHint('analyst')}</p>
      )}
    </Card>
  );
}

const KNOWN_HISTORY_KEYS = ['at', 'created_at', 'actor', 'actor_id', 'user_id', 'field', 'from', 'to', 'action', 'change'];

const FIELD_LABEL: Record<string, string> = { status: 'status', assignee_id: 'responsável', resolution: 'resolução' };

function changeValue(field: string, value: unknown, me: User | null, users: User[]): string {
  if (value === null || value === undefined || value === '') return '∅';
  if (field === 'status') return label(ALERT_STATUS_LABEL, String(value));
  if (field === 'assignee_id') return who(value, me, users);
  return stringify(value);
}

function describeChange(change: unknown, me: User | null, users: User[]): string {
  if (!change || typeof change !== 'object') return stringify(change);
  return Object.entries(change as Record<string, unknown>)
    .map(([field, v]) => {
      const name = FIELD_LABEL[field] ?? field;
      if (Array.isArray(v) && v.length === 2) {
        return `${name}: ${changeValue(field, v[0], me, users)} → ${changeValue(field, v[1], me, users)}`;
      }
      return v === true ? `${name} alterado(a)` : `${name}: ${stringify(v)}`;
    })
    .join('; ');
}

export function HistoryList({ entries, me, users }: { entries: AlertHistoryEntry[]; me: User | null; users: User[] }) {
  if (entries.length === 0) return <p className="muted">Sem histórico.</p>;
  return (
    <ol className="history">
      {entries.map((h, i) => {
        const rest = Object.fromEntries(Object.entries(h).filter(([k]) => !KNOWN_HISTORY_KEYS.includes(k)));
        const field = pick(h, ['field']);
        const action = pick(h, ['action']);
        return (
          <li key={i}>
            <Time value={pick(h, ['at', 'created_at']) as string | undefined} /> ·{' '}
            <strong>{who(pick(h, ['actor', 'actor_id', 'user_id']), me, users)}</strong>
            {h.change !== undefined ? <> · {describeChange(h.change, me, users)}</> : null}
            {action ? <> · {stringify(action)}</> : null}
            {field ? (
              <>
                {' '}
                · {describeChange({ [String(field)]: [h.from, h.to] }, me, users)}
              </>
            ) : null}
            {Object.keys(rest).length ? <span className="mono muted"> {stringify(rest)}</span> : null}
          </li>
        );
      })}
    </ol>
  );
}

// ------------------------------------------------------------------ detection origin (W3.7)

const ORIGIN_KEYS: (keyof ReputationOrigin)[] = [
  'threat_source',
  'threat_type',
  'rule_id',
  'reputation_score',
  'reputation_origin',
  'engine_generation',
  'scan_type',
];

function text(value: unknown): string {
  return value === null || value === undefined ? '' : String(value).trim();
}

/** The §7.6 columns: from the reputation block, else from the summary (older API answers). */
function originOf(alert: AlertDetail): ReputationOrigin {
  const s = (alert.summary ?? {}) as Record<string, unknown>;
  const from = (alert.reputation?.origin ?? {}) as Record<string, unknown>;
  return Object.fromEntries(ORIGIN_KEYS.map((k) => [k, text(from[k]) || text(s[k])])) as ReputationOrigin;
}

function alertSha256(alert: AlertDetail): string {
  const sha = text(alert.reputation?.sha256) || text(alert.summary?.sha256);
  return /^[0-9a-fA-F]{64}$/.test(sha) ? sha.toLowerCase() : '';
}

function liveEntry(rep: AlertReputation | null | undefined): HashEntry | null {
  const e = rep?.entry;
  return e && (e.state === 'active' || e.state === 'pending_approval') ? e : null;
}

/** The data lake search for the process that wrote this detection's file, on its device: the on-access detection
 *  of the file carries the writer (with its command line, user and parent) even where the file activity table does
 *  not look. Null without a file path. */
export function whoWroteHref(a: Pick<AlertDetail, 'source' | 'device_id' | 'summary'>): string | null {
  const s = a.summary ?? {};
  const str = (v: unknown) => (typeof v === 'string' ? v.trim() : '');
  const path = str(s.target_path) || (a.source === 'av' ? str(s.path) : '');
  if (!path.startsWith('/') && !/^[A-Za-z]:[\\/]/.test(path)) return null;
  const sha = str(s.sha256).toLowerCase();
  const href = catalogHref('file_writer_from_detections', { path, sha256: /^[0-9a-f]{64}$/.test(sha) ? sha : '' }, { run: true });
  return `${href}&device_id=${encodeURIComponent(a.device_id)}`;
}

/** "Bloquear este hash": the block form of the reputation page, pre-filled (confirmed there). */
export function blockHref(alert: AlertDetail): string | null {
  const sha = alertSha256(alert);
  if (!sha || liveEntry(alert.reputation)) return null;
  const name = (text(alert.summary?.threat_name) || alert.title || '').slice(0, 128);
  const p = new URLSearchParams({ new: 'block', sha256: sha });
  if (name) p.set('name', name);
  p.set('comment', `Detecção ${alert.id.slice(0, 8)}`);
  return `/reputation?${p.toString()}`;
}

function scoreLabel(value: unknown): string {
  const raw = text(value);
  if (!raw) return '';
  const n = Number(raw);
  return Number.isNaN(n) ? raw : `${n} · ${label(SCORE_BAND_LABEL, scoreBand(n))}`;
}

function OriginCard({ alert }: { alert: AlertDetail }) {
  const auth = useAuth();
  const o = originOf(alert);
  const sha = alertSha256(alert);
  const hasOrigin = ORIGIN_KEYS.some((k) => text(o[k]) !== '');
  if (!hasOrigin && !sha) return null;
  const rep = alert.reputation;
  const current = rep?.current ?? null;
  const entry = rep?.entry ?? null;
  return (
    <Card title="Origem da detecção">
      {rep?.silent ? (
        <p className="state state-info">
          Detecção silenciosa: a reputação do arquivo (nota ≥ 70) fez o agente apenas registrar, sem bloquear nem
          colocar em quarentena.
        </p>
      ) : null}
      {rep?.detect_only ? (
        <p className="state state-warning" role="note">
          <strong>{label(DETECT_ONLY_LABEL, rep.detect_only)}.</strong> Só a nuvem condenou este arquivo e o agente apenas
          registrou: não matou o processo, não bloqueou o acesso nem pôs o arquivo em quarentena. Confirme antes de agir.
        </p>
      ) : null}
      {rep?.circuit_open ? (
        <p className="state state-warning" role="note">
          <strong>Disjuntor de reputação aberto.</strong> Num minuto, o agente recebeu mais vereditos de malware só da nuvem
          do que o teto de remediações (padrão 10 por minuto); as seguintes viraram somente detecção até a janela virar.
          Pode ser um surto real ou um agentd comprometido enviando notas falsas: confira as detecções deste dispositivo e o
          veredito da plataforma para os hashes.
        </p>
      ) : null}
      {hasOrigin ? (
        <KeyValue
          items={[
            ['Fonte', o.threat_source ? label(THREAT_SOURCE_LABEL, String(o.threat_source)) : null],
            ['Tipo', o.threat_type ? label(THREAT_TYPE_LABEL, String(o.threat_type)) : null],
            ['Regra / identidade', o.rule_id ? <Mono>{String(o.rule_id)}</Mono> : null],
            ['Nota de reputação', scoreLabel(o.reputation_score) || null],
            ['Origem da reputação', o.reputation_origin ? label(REPUTATION_ORIGIN_LABEL, String(o.reputation_origin)) : null],
            ['Varredura', o.scan_type ? label(SCAN_TYPE_LABEL, String(o.scan_type)) : null],
            ['Geração do motor', o.engine_generation ? <Mono>{String(o.engine_generation)}</Mono> : null],
          ]}
        />
      ) : (
        <p className="muted">Origem não informada pelo agente.</p>
      )}
      {sha ? (
        <div className="origin-verdict">
          <span className="field-label">Veredito atual da plataforma</span>
          {current ? (
            <p>
              {label(VERDICT_SOURCE_LABEL, current.source)}: nota {current.score} (
              {label(SCORE_BAND_LABEL, current.band ?? scoreBand(current.score))})
              {current.name ? <> · {current.name}</> : null}
            </p>
          ) : (
            <p className="muted">Sem veredito disponível.</p>
          )}
          {entry ? (
            <p>
              {label(HASH_LIST_LABEL, entry.list)} · {label(HASH_STATE_LABEL, entry.state)}
              {entry.expired ? ' (expirado)' : ''} por {entry.created_by?.username ?? '—'} em <Time value={entry.created_at} />
              {entry.comment ? <>: {entry.comment}</> : null}
            </p>
          ) : null}
          {auth.can('analyst') ? (
            <Link to={`/reputation?sha256=${encodeURIComponent(sha)}`}>Ver a reputação deste hash</Link>
          ) : null}
          {auth.can('analyst') ? <SendForAnalysis alertId={alert.id} /> : null}
        </div>
      ) : null}
    </Card>
  );
}
