import { useRef, type ReactNode } from 'react';
import { useParams } from 'react-router';
import { aiApi, type ContainmentOrder, type KillProcessEntry } from '../../api/ai';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { ContextLink } from '../../components/ContextLink';
import { DeviceRef } from '../../components/DeviceRef';
import { Icon } from '../../components/icons';
import { roleHint } from '../../components/RoleGate';
import { Badge, Card, IconButton, KeyValue, Loadable, Mono, OnlineBadge, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { MIN_POLL_MS, usePolling } from '../../hooks/usePolling';
import { formatNumber, plural } from '../../lib/format';
import { aiHref } from '../../lib/routes';
import { CoordinatedResponseLink } from './ContainInstance';
import { LiveAnnouncer, useChangeAnnouncement, useFocusRescue } from './LiveAnnouncer';
import { CATEGORY_LABEL, STATE_LABEL, STATE_TONE, STEPS, parseInstance, receiptText, shortPrint, stepOf } from './aiLabels';
import './ai.css';

/**
 * One AI instance containment order (governança de IA, fase 2B), in its five steps: prepare (the agent's dryRun
 * plan), authorize (a second operator, on the very target and plan), execute, confirm (the agent's receipt per
 * process) and recover (repeat for what survived). Each step shows its proof; the page asks again by itself while
 * the host has something pending.
 */
export function ContainmentPage() {
  const { id = '' } = useParams();
  const order = useAsync((signal) => aiApi.containment(id, signal), [id]);
  const state = order.data?.state;
  usePageTitle(order.data ? `Contenção · ${order.data.device.hostname ?? 'host'} · PID ${order.data.pid}` : 'Contenção da instância de IA');
  usePolling(order.reload, MIN_POLL_MS, state === 'planning' || state === 'executing');
  return (
    <div className="ai-containment">
      <Loadable state={order} skeleton="page" loadingText="Carregando a ordem de contenção…">
        {(o) => <OrderView order={o} onChange={(next) => order.setData(() => next)} reload={order.reload} />}
      </Loadable>
    </div>
  );
}

function OrderView({ order: o, onChange, reload }: { order: ContainmentOrder; onChange: (o: ContainmentOrder) => void; reload: () => void }) {
  const host = o.device.hostname ?? o.device.id;
  // O plano e o recibo do agente chegam pela atualização automática: o estado e o recibo são anunciados.
  const announced = useChangeAnnouncement(
    `${o.state}|${o.receipt ? `${o.receipt.confirmed}/${o.receipt.processes_total}` : ''}`,
    `Contenção: ${STATE_LABEL[o.state]}.` +
      (o.receipt ? ` Recibo do agente: ${receiptText(o.receipt)}.` : ''),
  );
  return (
    <>
      <LiveAnnouncer text={announced} label="Mudanças da contenção" />
      <PageHeader
        title={
          <>
            Contenção da instância de IA <span className="ai-title-target">PID {o.pid} em {host}</span>
          </>
        }
        breadcrumbs={[
          { label: 'Governança de IA', to: aiHref() },
          { label: 'Contenções', to: aiHref('contencoes') },
          { label: `PID ${o.pid} · ${host}` },
        ]}
        meta={
          <>
            <Badge tone={STATE_TONE[o.state]}>{STATE_LABEL[o.state]}</Badge>
            {o.device.online !== null ? <OnlineBadge online={o.device.online} /> : null}
          </>
        }
        actions={
          <>
            <CoordinatedResponseLink
              small
              from={{ device: o.device.id, detection: o.detection.id, instance: o.instance, host: o.device.hostname }}
            />
            <IconButton icon="refresh" label="Atualizar a ordem" onClick={reload} />
          </>
        }
      />
      <Stepper order={o} />
      <NextStep order={o} onChange={onChange} />
      <div className="ai-order-grid">
        <div className="stack">
          <PlanCard order={o} />
          {o.receipt ? <ReceiptCard order={o} /> : null}
        </div>
        <div className="stack">
          <TargetCard order={o} />
          <SafeguardsCard order={o} />
          <HistoryCard order={o} />
        </div>
      </div>
    </>
  );
}

// ----------------------------------------------------------------------------- the five steps

/** Os que deviam ter terminado e continuam vivos: o protegido foi poupado de propósito, não escapou. */
const aliveOf = (r: NonNullable<ContainmentOrder['receipt']>) => Math.max(0, r.survivors - (r.spared ?? 0));

function survivorsText(r: NonNullable<ContainmentOrder['receipt']>): string {
  const alive = aliveOf(r);
  return [
    alive || !r.spared ? plural(alive, 'processo sobreviveu', 'processos sobreviveram') : '',
    r.spared ? plural(r.spared, 'processo protegido foi poupado', 'processos protegidos foram poupados') : '',
  ]
    .filter(Boolean)
    .join(' e ');
}

function stepNote(o: ContainmentOrder, i: number): ReactNode {
  switch (i) {
    case 0:
      if (o.state === 'planning') return 'O agente está simulando.';
      if (o.state === 'plan_failed') return 'O agente recusou a simulação.';
      if (o.state === 'plan_expired') return 'O plano venceu antes da autorização.';
      return o.plan.ready ? <>Plano com {plural(o.plan.processes.length, 'processo', 'processos')}.</> : null;
    case 1:
      if (o.approval.by) {
        return (
          <>
            Por {o.approval.by.name ?? 'outro operador'} {o.approval.valid ? <>até <Time value={o.approval.expires_at} /></> : '(vencida)'}
          </>
        );
      }
      return o.state === 'awaiting_approval' ? 'Falta um segundo operador.' : null;
    case 2:
      if (!o.execution.attempts) return null;
      return o.execution.attempts > 1 ? `${formatNumber(o.execution.attempts)} tentativas.` : '1 tentativa.';
    case 3:
      return o.receipt ? `Recibo: ${receiptText(o.receipt)}.` : null;
    case 4:
      return o.receipt && o.receipt.survivors > 0 ? `${survivorsText(o.receipt)}.` : null;
    default:
      return null;
  }
}

function Stepper({ order: o }: { order: ContainmentOrder }) {
  const current = stepOf(o.state);
  const done = (i: number) => (o.state === 'confirmed' ? i <= 3 : i < current);
  const failed = ['plan_failed', 'partial', 'failed'].includes(o.state);
  return (
    <nav className="ai-stepper" aria-label="Etapas da contenção">
      <ol>
        {STEPS.map((label, i) => {
          // "Recuperar" only applies when something survived or the order never reached the host.
          if (i === 4 && current !== 4) {
            return (
              <li key={label} className="ai-step is-idle">
                <span className="ai-step-mark" aria-hidden="true">
                  {i + 1}
                </span>
                <span className="ai-step-label">{label}</span>
                <span className="ai-step-note">Só se algo sobreviver.</span>
              </li>
            );
          }
          const status = i === current ? (failed && i !== 4 ? 'is-failed' : 'is-current') : done(i) ? 'is-done' : 'is-todo';
          return (
            <li key={label} className={`ai-step ${status}`} aria-current={i === current ? 'step' : undefined}>
              <span className="ai-step-mark" aria-hidden="true">
                {status === 'is-done' ? <Icon name="success" size={14} /> : status === 'is-failed' ? <Icon name="error" size={14} /> : i + 1}
              </span>
              <span className="ai-step-label">
                {label}
                <span className="sr-only">
                  {status === 'is-done' ? ' (concluída)' : status === 'is-current' ? ' (etapa atual)' : status === 'is-failed' ? ' (falhou)' : ''}
                </span>
              </span>
              <span className="ai-step-note">{stepNote(o, i)}</span>
            </li>
          );
        })}
      </ol>
      {o.state === 'cancelled' ? (
        <p className="state state-info" role="status">
          Ordem cancelada por {o.cancelled?.by?.name ?? 'um operador'} em <Time value={o.cancelled?.at} />. Nada foi executado no host depois disso.
        </p>
      ) : null}
    </nav>
  );
}

// ----------------------------------------------------------------------------- the one next step

function NextStep({ order: o, onChange }: { order: ContainmentOrder; onChange: (o: ContainmentOrder) => void }) {
  const auth = useAuth();
  const region = useRef<HTMLElement>(null);
  useFocusRescue(o.state, region);
  const responder = auth.can('responder');
  const procs = o.plan.processes.length;
  const app = o.plan.app?.name ? `${o.plan.app.name}${o.plan.app.category ? ` (${CATEGORY_LABEL[o.plan.app.category] ?? o.plan.app.category})` : ''}` : 'a instância';
  const host = o.device.hostname ?? o.device.id;
  const target = (
    <ul className="ai-confirm-target">
      <li>
        Host: <strong>{host}</strong>
      </li>
      <li>
        Raiz: <strong>PID {o.pid}</strong> · {app}
      </li>
      <li>
        Processos no plano: <strong>{formatNumber(procs)}</strong>
        {o.plan.protected ? `, ${plural(o.plan.protected, 'protegido', 'protegidos')} (não serão encerrados)` : ''}
      </li>
      {o.plan.digest ? (
        <li>
          Plano: <Mono title={o.plan.digest}>{shortPrint(o.plan.digest)}</Mono>
        </li>
      ) : null}
    </ul>
  );
  const cancel = o.permissions.cancel ? (
    <ConfirmButton
      label="Cancelar a ordem"
      title="Cancelar esta ordem de contenção"
      description="Cancela o que ainda não chegou ao host. O que o agente já executou não é desfeito."
      confirmLabel="Cancelar a ordem"
      onConfirm={() => aiApi.cancel(o.id)}
      onDone={(r) => onChange(r as ContainmentOrder)}
    />
  ) : null;
  let tone: 'info' | 'warning' | 'success' | 'error' = 'info';
  let text: ReactNode = null;
  let action: ReactNode = null;
  switch (o.state) {
    case 'planning':
      text = o.device.online === false ? (
        <>
          <strong>Pendente: o host está offline.</strong> A simulação é entregue quando ele voltar, até{' '}
          <Time value={o.plan.action?.expires_at} />. Nada foi feito no host.
        </>
      ) : (
        <>
          <strong>O agente está simulando.</strong> Ele confere a instância e devolve o plano; nada é encerrado nesta etapa.
        </>
      );
      break;
    case 'plan_failed':
      tone = 'error';
      text = (
        <>
          <strong>O agente recusou a simulação.</strong> {o.plan.action?.result_message || 'Sem motivo informado.'} Nada foi feito no host.
          Uma raiz que não é agente de IA pelo catálogo (shell, IDE, serviço) é sempre recusada.
        </>
      );
      break;
    case 'plan_expired':
      tone = 'warning';
      text = (
        <>
          <strong>O plano venceu</strong> ({o.validity.plan_minutes} min sem autorização) ou não chegou ao host. Prepare de novo a partir da
          detecção para ver o estado atual da árvore.
        </>
      );
      break;
    case 'awaiting_approval':
    case 'approval_expired':
      tone = 'warning';
      text =
        o.state === 'approval_expired' ? (
          <>
            <strong>A autorização venceu</strong> antes da execução. Um segundo operador precisa autorizar de novo o mesmo plano.
          </>
        ) : (
          <>
            <strong>Falta a autorização de um segundo operador.</strong> Confira o alvo e o plano abaixo. O plano vale até{' '}
            <Time value={o.plan.expires_at} />.
          </>
        );
      action = o.permissions.approve ? (
        <ConfirmButton
          label="Autorizar esta contenção…"
          tone="primary"
          title="Autorizar a contenção da instância de IA"
          confirmLabel="Autorizar"
          description={
            <>
              <p>Você autoriza exatamente este alvo e este plano. Se o alvo ou o plano mudarem, a autorização é recusada.</p>
              {target}
              <p>
                A autorização vale {o.validity.approval_minutes} min. Quem pediu ({o.requested_by?.name ?? 'outro operador'}) ou você pode
                executar depois.
              </p>
            </>
          }
          onConfirm={() => aiApi.approve(o.id, { device_id: o.device.id, instance: o.instance, plan_digest: o.plan.digest ?? '' })}
          onDone={(r) => onChange(r as ContainmentOrder)}
        />
      ) : (
        <p className="muted small">
          {o.permissions.approve_blocker === 'requester'
            ? 'Você pediu esta ordem: outra pessoa com papel de responder precisa autorizar.'
            : roleHint('responder') + ' para autorizar.'}
        </p>
      );
      break;
    case 'approved':
      text = (
        <>
          <strong>Autorizada por {o.approval.by?.name ?? 'outro operador'}.</strong> Pronta para executar até <Time value={o.approval.expires_at} />.
        </>
      );
      action = o.permissions.execute ? <ExecuteButton order={o} target={target} onChange={onChange} /> : responder ? null : <p className="muted small">{roleHint('responder', 'para executar')}</p>;
      break;
    case 'executing':
      text = o.device.online === false || !o.execution.action?.delivered_at ? (
        <>
          <strong>Pendente{o.device.online === false ? ': o host está offline' : ''}.</strong> A ordem é entregue quando o agente buscar,
          até <Time value={o.execution.action?.expires_at} />. Nada foi confirmado ainda.
        </>
      ) : (
        <>
          <strong>O agente recebeu a ordem.</strong> Aguardando o recibo por processo.
        </>
      );
      break;
    case 'confirmed':
      tone = 'success';
      text = (
        <>
          <strong>Contida e confirmada pelo agente.</strong> {plural(o.receipt?.confirmed ?? 0, 'processo deixou', 'processos deixaram')} de existir.
        </>
      );
      break;
    case 'partial':
    case 'failed':
    case 'expired': {
      tone = o.state === 'expired' ? 'warning' : 'error';
      text =
        o.state === 'expired' ? (
          <>
            <strong>A ordem não chegou ao host</strong> antes de vencer: nada foi executado.
          </>
        ) : o.state === 'partial' ? (
          <>
            <strong>Contenção parcial:</strong> {o.receipt ? survivorsText(o.receipt) : 'algo sobreviveu'}.{' '}
            {o.receipt && !aliveOf(o.receipt) ? 'Repetir não os alcança: a proteção é do agente.' : 'Repita a ordem para o que sobrou.'}
          </>
        ) : (
          <>
            <strong>A execução falhou.</strong> {o.execution.action?.result_message || ''} Se a raiz já terminou, os filhos foram
            reparentados e repetir não os alcança: use “Encerrar processo” para cada um.
          </>
        );
      action = o.permissions.execute ? (
        <ExecuteButton order={o} target={target} onChange={onChange} retry />
      ) : o.permissions.approve ? (
        <ConfirmButton
          label="Autorizar de novo…"
          tone="primary"
          title="Autorizar de novo a contenção"
          confirmLabel="Autorizar"
          description={
            <>
              <p>A autorização anterior venceu. Você autoriza repetir a ordem para o que sobreviveu, no mesmo alvo.</p>
              {target}
            </>
          }
          onConfirm={() => aiApi.approve(o.id, { device_id: o.device.id, instance: o.instance, plan_digest: o.plan.digest ?? '' })}
          onDone={(r) => onChange(r as ContainmentOrder)}
        />
      ) : o.permissions.approve_blocker === 'requester' ? (
        <p className="muted small">A autorização venceu e você pediu a ordem: outra pessoa precisa autorizar de novo.</p>
      ) : null;
      break;
    }
    case 'cancelled':
      return null;
  }
  return (
    <section className={`ai-next ai-next-${tone}`} aria-labelledby="ai-next-title" role="region" tabIndex={-1} ref={region}>
      <h2 id="ai-next-title" className="sr-only">
        Próximo passo
      </h2>
      <div className="ai-next-text" role="status">
        {text}
      </div>
      {action || cancel ? (
        <div className="button-row">
          {action}
          {cancel}
        </div>
      ) : null}
    </section>
  );
}

function ExecuteButton({ order: o, target, onChange, retry }: { order: ContainmentOrder; target: ReactNode; onChange: (o: ContainmentOrder) => void; retry?: boolean }) {
  return (
    <ConfirmButton
      label={retry ? 'Repetir para os sobreviventes…' : 'Executar a contenção…'}
      tone="danger"
      title={retry ? 'Repetir a contenção' : 'Executar a contenção da instância de IA'}
      confirmLabel={retry ? 'Repetir agora' : 'Encerrar a instância'}
      description={
        <>
          <p>
            O agente encerra a árvore da instância{retry ? ' que ainda existir' : ''}, depois de conferir de novo a identidade e a imagem da
            raiz. O processo pai e o que está fora da árvore não são tocados.
          </p>
          {target}
          {o.device.online === false ? <p className="state state-warning">O host está offline: a ordem fica pendente até ele voltar.</p> : null}
        </>
      }
      onConfirm={() => aiApi.execute(o.id)}
      onDone={(r) => onChange(r as ContainmentOrder)}
    />
  );
}

// ----------------------------------------------------------------------------- plan and receipt

/** Processes in tree order (root first, each child under its parent), with the depth. */
export function treeOrder(processes: KillProcessEntry[], rootPid: number): { p: KillProcessEntry; depth: number }[] {
  const children = new Map<number, KillProcessEntry[]>();
  for (const p of processes) {
    const list = children.get(p.ppid ?? -1) ?? [];
    list.push(p);
    children.set(p.ppid ?? -1, list);
  }
  const out: { p: KillProcessEntry; depth: number }[] = [];
  const seen = new Set<number>();
  const walk = (p: KillProcessEntry, depth: number) => {
    if (seen.has(p.pid)) return;
    seen.add(p.pid);
    out.push({ p, depth });
    for (const c of (children.get(p.pid) ?? []).sort((a, b) => a.pid - b.pid)) walk(c, depth + 1);
  };
  const root = processes.find((p) => p.pid === rootPid);
  if (root) walk(root, 0);
  // anything the agent listed outside the walk (should not happen): at the end, flat
  for (const p of processes) if (!seen.has(p.pid)) walk(p, 0);
  return out;
}

function ProcessName({ p, depth }: { p: KillProcessEntry; depth: number }) {
  return (
    <span className="ai-proc" style={{ paddingInlineStart: `${Math.min(depth, 6) * 1.1}rem` }}>
      {depth > 0 ? <span className="ai-proc-branch" aria-hidden="true">└</span> : null}
      <span className="ai-proc-name">{p.comm || 'processo'}</span>
      {p.root ? <span className="ai-proc-root">raiz</span> : null}
      {depth > 0 ? <span className="sr-only">, nível {depth} da árvore</span> : null}
    </span>
  );
}

function PlanCard({ order: o }: { order: ContainmentOrder }) {
  const rows = treeOrder(o.plan.processes, o.pid);
  const app = o.plan.app;
  return (
    <Card
      title="Plano do agente"
      subtitle={o.plan.action?.completed_at ? <>Simulado em <Time value={o.plan.action.completed_at} /></> : 'Ainda não chegou'}
      flush
    >
      {app?.name ? (
        <p className="ai-plan-app">
          {app.name}
          {app.category ? <span className="muted"> · {CATEGORY_LABEL[app.category] ?? app.category}</span> : null}
          {app.appId ? <span className="muted small"> · <Mono>{app.appId}</Mono></span> : null}
        </p>
      ) : null}
      {rows.length === 0 ? (
        <p className="ai-card-pad muted">
          {o.state === 'planning' ? 'O plano aparece aqui quando o agente responder.' : 'Sem plano: o agente não devolveu processos.'}
        </p>
      ) : (
        <div className="table-wrap">
          <CardTable className="table table-dense">
            <caption className="sr-only">Processos que a contenção encerra, em ordem de árvore</caption>
            <thead>
              <tr>
                <th scope="col">Processo</th>
                <th scope="col" className="num">PID</th>
                <th scope="col">Imagem</th>
                <th scope="col">No plano</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ p, depth }) => (
                <tr key={p.pid}>
                  <td>
                    <ProcessName p={p} depth={depth} />
                  </td>
                  <td className="num mono">{p.pid}</td>
                  <td className="mono ai-exe" title={p.exe}>
                    {p.exe || <span className="muted">desconhecida</span>}
                  </td>
                  <td>{p.protected ? <Badge tone="info">Protegido: {p.protected}</Badge> : 'será encerrado'}</td>
                </tr>
              ))}
            </tbody>
          </CardTable>
        </div>
      )}
      {o.plan.processes_total > o.plan.processes.length ? (
        <p className="ai-card-pad muted small">
          A plataforma mostra {formatNumber(o.plan.processes.length)} de {formatNumber(o.plan.processes_total)} processos do plano.
        </p>
      ) : null}
    </Card>
  );
}

function ReceiptCard({ order: o }: { order: ContainmentOrder }) {
  const r = o.receipt!;
  const rows = treeOrder(r.processes, o.pid);
  return (
    <Card
      title="Recibo do agente"
      subtitle={
        <>
          {receiptText(r)}
          {o.execution.action?.completed_at ? <> · <Time value={o.execution.action.completed_at} /></> : null}
          {o.execution.attempts > 1 ? ` · tentativa ${o.execution.attempts}` : ''}
        </>
      }
      flush
    >
      <div className="table-wrap">
        <CardTable className="table table-dense">
          <caption className="sr-only">Resultado por processo</caption>
          <thead>
            <tr>
              <th scope="col">Processo</th>
              <th scope="col" className="num">PID</th>
              <th scope="col">Resultado</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ p, depth }) => (
              <tr key={p.pid}>
                <td>
                  <ProcessName p={p} depth={depth} />
                </td>
                <td className="num mono">{p.pid}</td>
                <td>
                  <ReceiptResult p={p} />
                </td>
              </tr>
            ))}
          </tbody>
        </CardTable>
      </div>
      {r.processes_total > r.processes.length ? (
        <p className="ai-card-pad muted small">
          O agente listou {formatNumber(r.processes.length)} de {formatNumber(r.processes_total)} processos: a raiz e os que continuam vivos vêm primeiro.
        </p>
      ) : null}
      {r.complete === false ? (
        <p className="ai-card-pad state state-warning">O agente não terminou de percorrer a árvore: pode haver processo fora deste recibo.</p>
      ) : null}
    </Card>
  );
}

function ReceiptResult({ p }: { p: KillProcessEntry }) {
  if (p.confirmed) {
    return (
      <span className="ai-result ai-result-ok">
        <Icon name="success" size={14} /> Confirmado: deixou de existir
      </span>
    );
  }
  if (p.protected) return <span>Protegido ({p.protected}): não encerrado</span>;
  return (
    <span className="ai-result ai-result-bad">
      <Icon name="error" size={14} /> {p.killed ? 'Sinal aceito, mas sobreviveu' : 'Não encerrado'}
      {p.error ? <span className="cell-sub">{p.error}</span> : null}
    </span>
  );
}

// ----------------------------------------------------------------------------- context

function TargetCard({ order: o }: { order: ContainmentOrder }) {
  const inst = parseInstance(o.instance);
  return (
    <Card title="Alvo e origem">
      <KeyValue
        items={[
          ['Host', <DeviceRef key="h" deviceId={o.device.id} hostname={o.device.hostname} />],
          ['Raiz da instância', <span key="r">PID {o.pid} · início {o.start_time}</span>],
          ['Identidade', <Mono key="i" title="Partida do sistema, PID e início do processo">{o.instance}</Mono>],
          [
            'Detecção',
            o.detection.alert_id ? (
              <ContextLink key="d" to={`/alerts/${encodeURIComponent(o.detection.alert_id)}`}>
                {o.detection.rule_title || o.detection.rule_id}
              </ContextLink>
            ) : (
              <span key="d">
                {o.detection.rule_title || o.detection.rule_id} <span className="muted small">(observação em sombra)</span>
              </span>
            ),
          ],
          ['Regra', <Mono key="ru">{o.detection.rule_id}</Mono>],
          ['Motivo', o.reason],
          ['Pedida por', <span key="p">{o.requested_by?.name ?? '—'} · <Time value={o.created_at} /></span>],
        ]}
      />
      {inst ? null : <p className="muted small">Identidade fora do formato conhecido.</p>}
    </Card>
  );
}

function SafeguardsCard({ order: o }: { order: ContainmentOrder }) {
  const parent = o.plan.processes.find((p) => p.root)?.ppid;
  return (
    <Card title="O que não será tocado">
      <ul className="ai-guard-list">
        <li>
          <strong>O processo pai{parent ? ` (PID ${parent})` : ''}</strong>, que costuma ser o terminal ou a IDE do usuário.
        </li>
        <li>
          <strong>Tudo fora desta árvore</strong>, inclusive outros agentes de IA e o terminal irmão do agente.
        </li>
        <li>
          <strong>Processos protegidos</strong>: init, threads do kernel, init de contêiner, o próprio agente de segurança e serviços críticos.
        </li>
      </ul>
      <h3 className="ai-guard-title">Conferências do agente antes de agir</h3>
      <ul className="ai-guard-list">
        <li>A raiz tem de ser agente, chat, runtime local ou servidor MCP de IA pelo catálogo; shell, IDE e serviço compartilhado são recusados.</li>
        <li>PID, início e boot iguais aos da detecção: o host reiniciado ou o PID reutilizado fazem o agente recusar.</li>
        <li>
          Na execução, a imagem da raiz tem de ser a do plano
          {o.approval.expect_exe ? (
            <>
              : <Mono>{o.approval.expect_exe}</Mono>
            </>
          ) : null}
          .
        </li>
      </ul>
      <p className="muted small">
        Limite conhecido: um processo que se desligou da árvore (daemonizado, reparentado no init) não faz parte da instância e não é
        contido.
      </p>
    </Card>
  );
}

const ACTION_STATE_TEXT: Record<string, string> = {
  requested: 'pedida',
  queued: 'na fila',
  delivered: 'entregue',
  accepted: 'aceita',
  succeeded: 'concluída',
  failed: 'falhou',
  rejected: 'recusada',
  expired: 'venceu',
  cancelled: 'cancelada',
};

/** The order's events in the order they happened: request, simulation, authorization, executions. */
export function trailEntries(o: ContainmentOrder): { key: string; at: string; body: ReactNode }[] {
  const out: { key: string; at: string; body: ReactNode }[] = [
    { key: 'req', at: o.created_at, body: <>pedida por {o.requested_by?.name ?? 'operador'}</> },
  ];
  let runs = 0;
  for (const h of o.history) {
    const what = h.dry_run ? 'Simulação' : runs++ > 0 ? 'Nova tentativa' : 'Execução';
    out.push({
      key: h.id,
      at: h.created_at ?? o.created_at,
      body: (
        <>
          {what}: {ACTION_STATE_TEXT[h.state] ?? h.state} · <ContextLink to={`/response/actions/${encodeURIComponent(h.id)}`}>ação</ContextLink>
          {h.result_message ? <span className="ai-trail-detail">{h.result_message}</span> : null}
        </>
      ),
    });
  }
  if (o.approval.at) out.push({ key: 'approval', at: o.approval.at, body: <>autorizada por {o.approval.by?.name ?? 'operador'}</> });
  // stable: same instant keeps the order above (request, then simulation, then authorization)
  return out
    .map((e, i) => ({ e, i }))
    .sort((x, y) => Date.parse(x.e.at) - Date.parse(y.e.at) || x.i - y.i)
    .map(({ e }) => e);
}

function HistoryCard({ order: o }: { order: ContainmentOrder }) {
  return (
    <Card title="Trilha da ordem" subtitle="Cada passo é uma ação assinada no histórico de ações do host.">
      <ol className="ai-trail">
        {trailEntries(o).map((e) => (
          <li key={e.key}>
            <Time value={e.at} /> · {e.body}
          </li>
        ))}
      </ol>
    </Card>
  );
}
