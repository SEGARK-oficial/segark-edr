import { useRef, useState, type ReactNode } from 'react';
import { useNavigate, useParams } from 'react-router';
import {
  aiResponseApi,
  newOrderId,
  type EndpointReceipt,
  type GatewayReceipt,
  type IdentityReceipt,
  type LayerName,
  type ResponseLayer,
  type ResponseOrder,
} from '../../api/aiResponse';
import { useAuth } from '../../auth/AuthContext';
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
import { aiHref, containmentHref, identityHref, responseOrderHref, responseOrdersHref } from '../../lib/routes';
import { receiptText, shortPrint } from './aiLabels';
import { LiveAnnouncer, useChangeAnnouncement, useFocusRescue } from './LiveAnnouncer';
import {
  ACTION_LABEL,
  GATEWAY_SCOPE_LABEL,
  LAYER_LABEL,
  LAYER_STATE_LABEL,
  LAYER_STATE_TONE,
  ORDER_STATE_LABEL,
  ORDER_STATE_TONE,
  RESPONSE_STEPS,
  codeText,
  formatDuration,
  formatMs,
  responseStepOf,
} from './responseLabels';
import './ai.css';

/**
 * Uma ordem central da resposta coordenada (governança de IA, fase 3C): conter um agente de IA no gateway MCP, no
 * endpoint e na identidade, em cinco etapas (preparar, autorizar, executar, confirmar, recuperar). Um próximo passo
 * por vez; o recibo de cada camada ao lado; o global só fica "confirmado" com prova em todas as camadas exigidas.
 */
export function ResponseOrderPage() {
  const { id = '' } = useParams();
  const order = useAsync((signal) => aiResponseApi.get(id, signal), [id]);
  const state = order.data?.state;
  const kind = order.data?.kind === 'release' ? 'Liberação' : 'Resposta coordenada';
  usePageTitle(order.data ? `${kind} #${order.data.sequence}` : 'Resposta coordenada');
  usePolling(order.reload, MIN_POLL_MS, state === 'preparing' || state === 'pending' || state === 'partial');
  return (
    <div className="ai-containment ai-response">
      <Loadable state={order} skeleton="page" loadingText="Carregando a ordem…">
        {(o) => <OrderView order={o} onChange={(next) => order.setData(() => next)} reload={order.reload} />}
      </Loadable>
    </div>
  );
}

function targetTitle(o: ResponseOrder): string {
  const host = o.source.hostname;
  const identity = o.layers.find((l) => l.layer === 'identity');
  const name = (identity?.preview.principal as { display_name?: string } | undefined)?.display_name;
  if (host && name) return `${host} · ${name}`;
  return host || name || o.order_id;
}

function OrderView({ order: o, onChange, reload }: { order: ResponseOrder; onChange: (o: ResponseOrder) => void; reload: () => void }) {
  const release = o.kind === 'release';
  // O estado da ordem e de cada camada (com a chegada do recibo) muda pela atualização automática: anunciado.
  const key = [o.state, ...o.layers.map((l) => `${l.layer}:${l.state}:${l.receipt ? 1 : 0}`)].join('|');
  const announced = useChangeAnnouncement(
    key,
    `${release ? 'Liberação' : 'Resposta coordenada'}: ${ORDER_STATE_LABEL[o.state]}. ` +
      o.layers.map((l) => `${LAYER_LABEL[l.layer]}: ${LAYER_STATE_LABEL[l.state]}${l.receipt ? ', recibo recebido' : ''}.`).join(' '),
  );
  return (
    <>
      <LiveAnnouncer text={announced} label="Mudanças da ordem" />
      <PageHeader
        title={
          <>
            {release ? 'Liberação' : 'Resposta coordenada'} <span className="ai-title-target">#{o.sequence} · {targetTitle(o)}</span>
          </>
        }
        breadcrumbs={[
          { label: 'Governança de IA', to: aiHref() },
          { label: 'Resposta coordenada', to: responseOrdersHref() },
          { label: `#${o.sequence}` },
        ]}
        meta={
          <>
            <Badge tone={ORDER_STATE_TONE[o.state]}>{ORDER_STATE_LABEL[o.state]}</Badge>
            <span className="muted small">
              <Mono title="Identificador da ordem (chave de repetição)">{o.order_id}</Mono>
              {o.revision > 1 ? ` · revisão ${o.revision}` : ''}
            </span>
            {o.releases ? (
              <span className="small">
                Libera a ordem <ContextLink to={responseOrderHref(o.releases.id)}>{o.releases.order_id}</ContextLink>
              </span>
            ) : null}
          </>
        }
        actions={<IconButton icon="refresh" label="Atualizar a ordem" onClick={reload} />}
      />
      <Stepper order={o} />
      <NextStep order={o} onChange={onChange} />
      <GlobalProof order={o} />
      <section aria-labelledby="ai-layers-title" className="ai-layers">
        <h2 id="ai-layers-title" className="ai-section-title">
          Camadas
        </h2>
        <div className="ai-layer-grid">
          {o.layers.map((l) => (
            <LayerCard key={l.id} order={o} layer={l} />
          ))}
        </div>
      </section>
      <div className="ai-order-grid">
        <div className="stack">
          <UntouchedCard order={o} />
          {o.shared_impact.length ? <SharedCard order={o} /> : null}
        </div>
        <div className="stack">
          <SourceCard order={o} />
          <AuthorizationCard order={o} />
        </div>
      </div>
    </>
  );
}

// ----------------------------------------------------------------------------- etapas

function stepNote(o: ResponseOrder, i: number): ReactNode {
  const required = o.layers.filter((l) => l.required);
  switch (i) {
    case 0:
      if (o.state === 'preparing') return 'O agente está simulando o endpoint.';
      if (o.state === 'prepare_failed') return 'Uma camada não simulou.';
      return `${plural(required.length, 'camada', 'camadas')} com suporte.`;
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
      return o.executed ? <>Por {o.executed.by?.name ?? 'operador'}</> : null;
    case 3: {
      if (!o.executed) return null;
      const ok = required.filter((l) => l.state === 'confirmed').length;
      return `${formatNumber(ok)} de ${formatNumber(required.length)} com prova.`;
    }
    case 4:
      return o.state === 'partial' || o.state === 'failed' || o.state === 'expired' ? 'Há camada sem prova.' : null;
    default:
      return null;
  }
}

function Stepper({ order: o }: { order: ResponseOrder }) {
  const current = responseStepOf(o.state);
  const done = (i: number) => (o.state === 'confirmed' ? i <= 3 : i < current);
  const failed = ['prepare_failed', 'failed', 'order_expired'].includes(o.state);
  return (
    <nav className="ai-stepper" aria-label="Etapas da resposta coordenada">
      <ol>
        {RESPONSE_STEPS.map((label, i) => {
          if (i === 4 && current !== 4) {
            return (
              <li key={label} className="ai-step is-idle">
                <span className="ai-step-mark" aria-hidden="true">
                  {i + 1}
                </span>
                <span className="ai-step-label">{label}</span>
                <span className="ai-step-note">Só se uma camada ficar sem prova.</span>
              </li>
            );
          }
          const status = i === current ? (failed ? 'is-failed' : 'is-current') : done(i) ? 'is-done' : 'is-todo';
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
          Ordem cancelada por {o.cancelled?.by?.name ?? 'um operador'} em <Time value={o.cancelled?.at} />. Nada foi executado.
        </p>
      ) : null}
    </nav>
  );
}

// ----------------------------------------------------------------------------- o próximo passo (um por vez)

/** O alvo exato por camada, repetido em cada confirmação. */
function TargetList({ order: o }: { order: ResponseOrder }) {
  return (
    <ul className="ai-confirm-target">
      {o.layers
        .filter((l) => l.required)
        .map((l) => (
          <li key={l.id}>
            {LAYER_LABEL[l.layer]}: <strong>{l.allowed_actions.map((a) => ACTION_LABEL[a] ?? a).join(', ')}</strong> · {layerTarget(l)}
          </li>
        ))}
      {o.digest ? (
        <li>
          Resumo: <Mono title={o.digest}>{shortPrint(o.digest)}</Mono> · revisão {o.revision}
        </li>
      ) : null}
    </ul>
  );
}

function layerTarget(l: ResponseLayer): string {
  if (l.layer === 'gateway') {
    const scope = GATEWAY_SCOPE_LABEL[l.target.scope ?? ''] ?? l.target.scope;
    return `${scope}${l.target.target ? ` (${l.target.target})` : ''} em ${l.device?.hostname ?? 'host'}`;
  }
  if (l.layer === 'endpoint') return `instância ${l.target.instance ?? ''} em ${l.device?.hostname ?? 'host'}`;
  const p = l.preview.principal as { display_name?: string } | undefined;
  const grant = l.target.permission ? ` · ${l.target.permission}` : '';
  return `${p?.display_name ?? l.target.principal_external_id}${grant}`;
}

function NextStep({ order: o, onChange }: { order: ResponseOrder; onChange: (o: ResponseOrder) => void }) {
  const auth = useAuth();
  const navigate = useNavigate();
  const responder = auth.can('responder');
  const [ack, setAck] = useState(false);
  const region = useRef<HTMLElement>(null);
  useFocusRescue(o.state, region);
  const pendingOffline = o.layers.filter((l) => l.required && l.state === 'pending' && l.device?.online === false);
  const acceptedIdentity = o.layers.find((l) => l.layer === 'identity' && (l.receipt as IdentityReceipt | null)?.state === 'accepted');
  const retryLayer = (['gateway', 'endpoint', 'identity'] as LayerName[]).find((n) => o.permissions.retry[n]);
  const cancel = o.permissions.cancel ? (
    <ConfirmButton
      label="Cancelar a ordem"
      quietTrigger
      title="Cancelar esta ordem"
      description="Cancela a ordem antes da execução (e a simulação do endpoint). Nada é feito nas camadas."
      confirmLabel="Cancelar a ordem"
      onConfirm={() => aiResponseApi.cancel(o.id)}
      onDone={(r) => onChange(r as ResponseOrder)}
    />
  ) : null;
  const approveButton = (again: boolean) =>
    o.permissions.approve ? (
      <>
        {o.shared_impact.length ? (
          <label className="ai-ack">
            <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} />
            <span>
              Entendo que {plural(o.shared_impact.length, 'outro agente usa', 'outros agentes usam')} esta identidade e{' '}
              {o.shared_impact.length > 1 ? 'serão interrompidos' : 'será interrompido'}: {o.shared_impact.map((a) => a.name).join(', ')}.
            </span>
          </label>
        ) : null}
        <ConfirmButton
          label={again ? 'Autorizar de novo…' : 'Autorizar esta ordem…'}
          tone="primary"
          disabled={o.shared_impact.length > 0 && !ack}
          disabledReason="Reconheça antes quem mais usa a identidade."
          title={again ? 'Autorizar de novo a ordem' : 'Autorizar a resposta coordenada'}
          confirmLabel="Autorizar"
          description={
            <>
              <p>
                {again
                  ? 'A autorização anterior venceu. Você autoriza repetir as camadas sem prova, no mesmo alvo.'
                  : 'Você autoriza exatamente estes alvos e estas ações. Se o conteúdo mudar, a autorização é recusada.'}
              </p>
              <TargetList order={o} />
              <p>
                A autorização vale {o.validity.approval_minutes} min e fica assinada na ordem. Quem pediu ({o.requested_by?.name ?? 'outro operador'})
                ou você pode executar.
              </p>
            </>
          }
          onConfirm={() => aiResponseApi.approve(o.id, { revision: o.revision, digest: o.digest ?? '', ack_shared_impact: ack })}
          onDone={(r) => onChange(r as ResponseOrder)}
        />
      </>
    ) : (
      <p className="muted small">
        {o.permissions.approve_blocker === 'requester'
          ? 'Você pediu esta ordem: outra pessoa com papel de responder precisa autorizar.'
          : o.permissions.approve_blocker === 'escalation'
            ? 'A trava do host inteiro é uma escalada: só um administrador autoriza.'
            : roleHint('responder') + ' para autorizar.'}
      </p>
    );

  let tone: 'info' | 'warning' | 'success' | 'error' = 'info';
  let text: ReactNode = null;
  let action: ReactNode = null;
  switch (o.state) {
    case 'preparing':
      text = (
        <>
          <strong>O agente está simulando o endpoint.</strong> A autorização fica disponível quando o plano chegar. Nada foi feito em nenhuma camada.
        </>
      );
      break;
    case 'prepare_failed':
      tone = 'error';
      text = (
        <>
          <strong>Uma camada exigida não simulou.</strong> Prepare uma nova ordem sem ela ou a partir da detecção atual. Nada foi feito.
        </>
      );
      break;
    case 'awaiting_approval':
      tone = 'warning';
      text = (
        <>
          <strong>Falta a autorização de um segundo operador.</strong> Confira as camadas, o que não será tocado e as dependências. A ordem vale até{' '}
          <Time value={o.expires_at} />.
        </>
      );
      action = approveButton(false);
      break;
    case 'approval_expired':
      tone = 'warning';
      text = (
        <>
          <strong>A autorização venceu</strong> antes da execução. Um segundo operador autoriza de novo o mesmo conteúdo.
        </>
      );
      action = approveButton(true);
      break;
    case 'order_expired':
      tone = 'warning';
      text = (
        <>
          <strong>A ordem venceu</strong> ({o.validity.order_minutes} min) antes de ser executada. Nada foi feito; prepare uma nova a partir do estado atual.
        </>
      );
      break;
    case 'approved':
      text = (
        <>
          <strong>Autorizada por {o.approval.by?.name ?? 'outro operador'}.</strong> Pronta para executar até <Time value={o.approval.expires_at} />.
          As camadas agem em paralelo; a falha de uma não impede as outras.
        </>
      );
      action = o.permissions.execute ? (
        <ConfirmButton
          label="Executar em todas as camadas…"
          tone="danger"
          title="Executar a resposta coordenada"
          confirmLabel="Executar agora"
          description={
            <>
              <p>Cada camada confere o alvo de novo antes de agir. Uma camada recusada fica registrada e não bloqueia as outras.</p>
              <TargetList order={o} />
            </>
          }
          onConfirm={() => aiResponseApi.execute(o.id)}
          onDone={(r) => onChange(r as ResponseOrder)}
        />
      ) : responder ? null : (
        <p className="muted small">{roleHint('responder', 'para executar')}</p>
      );
      break;
    case 'pending':
      text = pendingOffline.length ? (
        <>
          <strong>Pendente: o host {pendingOffline[0].device?.hostname ?? ''} está offline.</strong> A ordem é entregue quando ele voltar; nada é
          dado como confirmado antes do recibo.
        </>
      ) : (
        <>
          <strong>Aguardando os recibos.</strong> Cada camada só conta quando houver prova do efeito.
        </>
      );
      break;
    case 'confirmed':
      tone = 'success';
      text = (
        <>
          <strong>{o.kind === 'release' ? 'Liberada' : 'Contida'} e confirmada em todas as camadas.</strong>{' '}
          {o.latency.order_to_effect_ms !== null ? <>Do clique ao último efeito: {formatMs(o.latency.order_to_effect_ms)}.</> : null}
        </>
      );
      action = o.permissions.release ? (
        <ConfirmButton
          label="Preparar a liberação…"
          quietTrigger
          title="Preparar a ordem de liberação"
          confirmLabel="Preparar a liberação"
          description={
            <>
              <p>
                Cria uma <strong>nova ordem</strong> que destrava o gateway e reabilita a identidade suspensa. Ela passa pelas mesmas etapas: um
                segundo operador autoriza antes.
              </p>
              <p>Processos encerrados não voltam. Concessões revogadas não voltam pela plataforma.</p>
            </>
          }
          reason={{ label: 'Motivo da liberação', minLength: 4, maxLength: 500 }}
          onConfirm={(reason) => aiResponseApi.release(o.id, { order_id: newOrderId(), reason })}
          onDone={(r) => navigate(responseOrderHref((r as ResponseOrder).id))}
        />
      ) : null;
      break;
    case 'partial':
    case 'failed':
    case 'expired': {
      tone = o.state === 'partial' || o.state === 'expired' ? 'warning' : 'error';
      const open = o.layers.filter((l) => l.required && l.state !== 'confirmed');
      const missing = open.map((l) => LAYER_LABEL[l.layer]);
      if (open.length && open.every((l) => l.state === 'pending') && !(o.permissions.reconcile && acceptedIdentity)) {
        // only waiting (host offline, receipt on the way): no action to take yet, and nothing is "confirmed"
        text = (
          <>
            <strong>Parcial: aguardando {missing.join(', ')}</strong>
            {pendingOffline.length ? <> (o host {pendingOffline[0].device?.hostname ?? ''} está offline; a ordem é entregue quando ele voltar)</> : null}. As
            outras camadas já têm prova; a ordem só fica confirmada com todas.
          </>
        );
        break;
      }
      text = (
        <>
          <strong>{o.state === 'partial' ? 'Contenção parcial' : o.state === 'expired' ? 'A ordem não chegou' : 'A execução falhou'}:</strong> sem prova
          em {missing.join(', ')}. O que já foi aplicado continua aplicado; o vencimento não libera nada.
        </>
      );
      if (o.permissions.reconcile && acceptedIdentity) {
        action = (
          <ConfirmButton
            label="Reler o provedor"
            tone="primary"
            title="Reler o provedor de identidade"
            confirmLabel="Reler agora"
            description="O provedor aceitou o pedido, mas ainda não mostrou o efeito. A releitura confirma só o que aparecer."
            onConfirm={() => aiResponseApi.reconcile(o.id)}
            onDone={(r) => onChange(r as ResponseOrder)}
          />
        );
      } else if (retryLayer) {
        action = (
          <ConfirmButton
            label={`Repetir ${LAYER_LABEL[retryLayer]}…`}
            tone="primary"
            title={`Repetir a camada ${LAYER_LABEL[retryLayer]}`}
            confirmLabel="Repetir agora"
            description={
              <p>
                A camada confere o alvo de novo e repete a ação, sob a mesma autorização (válida até <Time value={o.approval.expires_at} />).
              </p>
            }
            onConfirm={() => aiResponseApi.retry(o.id, retryLayer)}
            onDone={(r) => onChange(r as ResponseOrder)}
          />
        );
      } else if (o.permissions.approve) {
        action = approveButton(true);
      } else if (o.permissions.release) {
        action = (
          <ConfirmButton
            label="Preparar a liberação…"
            quietTrigger
            title="Preparar a ordem de liberação"
            confirmLabel="Preparar a liberação"
            description="Cria uma nova ordem que libera o que ainda está aplicado; um segundo operador autoriza antes."
            reason={{ label: 'Motivo da liberação', minLength: 4, maxLength: 500 }}
            onConfirm={(reason) => aiResponseApi.release(o.id, { order_id: newOrderId(), reason })}
            onDone={(r) => navigate(responseOrderHref((r as ResponseOrder).id))}
          />
        );
      } else if (o.permissions.approve_blocker === 'requester') {
        action = <p className="muted small">A autorização venceu e você pediu a ordem: outra pessoa precisa autorizar de novo.</p>;
      }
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

// ----------------------------------------------------------------------------- prova global e camadas

function GlobalProof({ order: o }: { order: ResponseOrder }) {
  if (!o.executed) return null;
  const required = o.layers.filter((l) => l.required);
  const ok = required.filter((l) => l.state === 'confirmed').length;
  return (
    <p className="ai-global-proof" role="note">
      <strong>
        {formatNumber(ok)} de {formatNumber(required.length)} camadas com prova.
      </strong>{' '}
      A ordem só fica “confirmada” quando todas as camadas exigidas têm o recibo que prova o efeito; “pedido aceito” não conta.
    </p>
  );
}

function LayerCard({ order: o, layer: l }: { order: ResponseOrder; layer: ResponseLayer }) {
  const title = (
    <span className="ai-layer-title">
      {LAYER_LABEL[l.layer]} <Badge tone={LAYER_STATE_TONE[l.state]}>{LAYER_STATE_LABEL[l.state]}</Badge>
    </span>
  );
  if (!l.required) {
    return (
      <Card title={title} className="ai-layer is-unsupported">
        <p className="muted">{l.unsupported?.text || codeText(l.unsupported?.code)}</p>
        <p className="small">Esta camada fica fora do estado global da ordem e aparece em “O que não será tocado”.</p>
      </Card>
    );
  }
  const facts: [ReactNode, ReactNode][] = [['Ação', l.allowed_actions.map((a) => ACTION_LABEL[a] ?? a).join(', ')]];
  if (l.device) {
    facts.push([
      'Host',
      <span key="h" className="ai-inline">
        <DeviceRef deviceId={l.device.id} hostname={l.device.hostname} /> <OnlineBadge online={l.device.online} />
      </span>,
    ]);
  }
  facts.push(['Alvo', layerTarget(l)]);
  if (l.attempts > 1) facts.push(['Tentativas', formatNumber(l.attempts)]);
  if (l.latency_ms !== null) facts.push(['Do clique ao efeito', formatMs(l.latency_ms)]);
  return (
    <Card title={title} className={`ai-layer is-${l.state}`}>
      <KeyValue items={facts} />
      {l.error ? (
        <p className="state state-error small">
          Recusada: {codeText(l.error.code, l.error.message)}
        </p>
      ) : null}
      {l.layer === 'gateway' ? <GatewayDetail order={o} layer={l} /> : null}
      {l.layer === 'endpoint' ? <EndpointDetail layer={l} /> : null}
      {l.layer === 'identity' ? <IdentityDetail layer={l} /> : null}
    </Card>
  );
}

function Delivery({ layer: l }: { layer: ResponseLayer }) {
  const d = l.delivery;
  if (!d) return null;
  if (d.completed_at) return <p className="small muted">Recibo do agente em <Time value={d.completed_at} />.</p>;
  if (d.state === 'expired') return <p className="small">A entrega venceu sem chegar ao host: nada foi feito nele.</p>;
  if (d.delivered_at) return <p className="small muted">Entregue em <Time value={d.delivered_at} />; aguardando o recibo.</p>;
  return (
    <p className="small muted">
      Na fila até <Time value={d.expires_at} />
      {l.device?.online === false ? ' (host offline)' : ''}.
    </p>
  );
}

function GatewayDetail({ order: o, layer: l }: { order: ResponseOrder; layer: ResponseLayer }) {
  const r = l.receipt as GatewayReceipt | null;
  const p = l.preview as { active_locks?: number; pending_approvals?: number | null; unmediated?: { name: string; client: string }[]; lake_available?: boolean };
  if (!o.executed || !r) {
    return (
      <div className="ai-layer-section">
        <h3 className="ai-guard-title">Simulação</h3>
        <ul className="ai-guard-list">
          <li>Travas ativas no host agora: {formatNumber(p.active_locks ?? 0)}.</li>
          {p.lake_available === false ? (
            <li>Cobertura do gateway indisponível (data lake fora do ar): os servidores sem mediação não foram listados.</li>
          ) : (
            <>
              <li>Aprovações pendentes no host: {formatNumber(p.pending_approvals ?? 0)} (serão recusadas pela trava).</li>
              <li>
                Servidores MCP sem mediação: {formatNumber(p.unmediated?.length ?? 0)}
                {p.unmediated?.length ? ' (a trava não os alcança)' : ''}.
              </li>
            </>
          )}
        </ul>
        <Delivery layer={l} />
      </div>
    );
  }
  const probe = r.probe ?? {};
  const proven = r.applied === true && probe.decision === 'deny' && probe.forwarded === false;
  return (
    <div className="ai-layer-section">
      <h3 className="ai-guard-title">Recibo do agente</h3>
      <ul className="ai-guard-list">
        <li>
          {r.applied ? 'Trava aplicada' : r.applied === false ? 'Trava não aplicada' : 'Sem resposta do agente ainda'} · <Mono>{r.lock_id}</Mono>
        </li>
        <li className={proven ? 'ai-result ai-result-ok' : undefined}>
          Chamada de teste: {probe.decision ? `${probe.decision === 'deny' ? 'recusada' : probe.decision}${probe.reason ? ` (${probe.reason})` : ''}` : '—'}
          {probe.forwarded === false ? ', não encaminhada ao destino' : probe.forwarded ? ', encaminhada (sem prova)' : ''}
        </li>
        {r.invalidated_approvals !== null ? <li>Aprovações invalidadas: {formatNumber(r.invalidated_approvals)}</li> : null}
        {r.refused_pending ? <li>Pedidos pendentes recusados: {formatNumber(r.refused_pending)}</li> : null}
        {r.in_flight_unknown.length ? (
          <li>
            Chamadas em curso de resultado desconhecido: {r.in_flight_unknown.join(', ')} (a trava não desfaz o que já saiu).
          </li>
        ) : null}
      </ul>
      <Delivery layer={l} />
    </div>
  );
}

function EndpointDetail({ layer: l }: { layer: ResponseLayer }) {
  const p = l.preview as { ready?: boolean; processes?: { pid: number; comm?: string; protected?: string | null; root?: boolean }[]; protected?: number; digest?: string | null };
  const r = l.receipt as EndpointReceipt | null;
  return (
    <div className="ai-layer-section">
      {r ? (
        <>
          <h3 className="ai-guard-title">Recibo do agente</h3>
          <p>
            {receiptText(r)}
            {r.survivors ? `; ${plural(r.survivors, 'sobreviveu', 'sobreviveram')}` : ''}.
          </p>
        </>
      ) : (
        <>
          <h3 className="ai-guard-title">Plano (simulação do agente)</h3>
          {p.ready ? (
            <p>
              {plural(p.processes?.length ?? 0, 'processo', 'processos')} na árvore da instância
              {p.protected ? `, ${plural(p.protected, 'protegido', 'protegidos')} (não serão encerrados)` : ''}.
              {p.digest ? (
                <>
                  {' '}
                  Plano <Mono title={p.digest}>{shortPrint(p.digest)}</Mono>.
                </>
              ) : null}
            </p>
          ) : (
            <p className="muted">O plano aparece aqui quando o agente responder.</p>
          )}
        </>
      )}
      <Delivery layer={l} />
      {l.links.containment_id ? (
        <p className="small">
          <ContextLink to={containmentHref(l.links.containment_id)}>Processos e trilha da contenção</ContextLink>
        </p>
      ) : null}
    </div>
  );
}

function IdentityDetail({ layer: l }: { layer: ResponseLayer }) {
  const r = l.receipt as IdentityReceipt | null;
  const p = l.preview as {
    principal?: { id: string; display_name?: string; account_enabled?: boolean | null; dedicated?: boolean };
    connector?: { name: string; mode: string } | null;
    residual_validity?: string;
    still_possible?: string[];
  };
  return (
    <div className="ai-layer-section">
      {r ? (
        <>
          <h3 className="ai-guard-title">Recibo do provedor</h3>
          <ul className="ai-guard-list">
            <li className={r.state === 'confirmed' ? 'ai-result ai-result-ok' : undefined}>
              {r.state === 'confirmed'
                ? `Confirmado pela ${r.confirmed_by ?? 'releitura'}`
                : r.state === 'accepted'
                  ? 'Pedido aceito pelo provedor, sem efeito visível na releitura ainda: não conta como prova.'
                  : r.state === 'pending'
                    ? 'Pedido em curso.'
                    : r.state === 'expired'
                      ? 'Sem confirmação em 24 h: nada foi desfeito.'
                      : 'Falhou.'}
            </li>
            {r.provider_request_id ? (
              <li>
                Requisição no provedor: <Mono>{r.provider_request_id}</Mono>
              </li>
            ) : null}
            {r.residual_validity ? <li>Tokens já emitidos podem valer até {formatDuration(r.residual_validity)}.</li> : null}
          </ul>
        </>
      ) : (
        <>
          <h3 className="ai-guard-title">Simulação</h3>
          <ul className="ai-guard-list">
            <li>
              Hoje: {p.principal?.account_enabled === false ? 'desabilitada' : 'habilitada'}
              {p.principal?.dedicated ? ', identidade dedicada' : ''}
              {p.connector ? ` · conector ${p.connector.name}${p.connector.mode === 'simulated' && !/simulad/i.test(p.connector.name) ? ' (simulado)' : ''}` : ''}.
            </li>
            {p.residual_validity ? <li>Validade residual dos tokens: até {formatDuration(p.residual_validity)}.</li> : null}
          </ul>
        </>
      )}
      {(r?.still_possible.length ? r.still_possible : (p.still_possible ?? [])).length ? (
        <>
          <h3 className="ai-guard-title">Ainda possível depois</h3>
          <ul className="ai-guard-list">
            {(r?.still_possible.length ? r.still_possible : (p.still_possible ?? [])).map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ul>
        </>
      ) : null}
      {p.principal?.id ? (
        <p className="small">
          <ContextLink to={identityHref('principal', p.principal.id)}>Autoridade e estados da identidade</ContextLink>
        </p>
      ) : null}
    </div>
  );
}

// ----------------------------------------------------------------------------- contexto

function UntouchedCard({ order: o }: { order: ResponseOrder }) {
  return (
    <Card title="O que não será tocado">
      <ul className="ai-guard-list">
        {o.untouched.map((u, i) => (
          <li key={i}>
            <strong>{LAYER_LABEL[u.layer]}:</strong> {u.text}
          </li>
        ))}
      </ul>
      {o.kind === 'contain' ? (
        <p className="muted small">O vencimento da ordem ou da autorização nunca libera o que já foi aplicado: liberar é uma nova ordem.</p>
      ) : null}
    </Card>
  );
}

function SharedCard({ order: o }: { order: ResponseOrder }) {
  return (
    <Card title="Dependências compartilhadas">
      <p>Estes agentes rodam com a mesma identidade e também serão interrompidos na camada de identidade:</p>
      <ul className="ai-guard-list">
        {o.shared_impact.map((a) => (
          <li key={a.id}>
            <ContextLink to={identityHref('agent', a.id)}>{a.name}</ContextLink>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function SourceCard({ order: o }: { order: ResponseOrder }) {
  const s = o.source;
  const items: [ReactNode, ReactNode][] = [['Motivo', o.reason]];
  if (s.device_id) items.push(['Host', <DeviceRef key="h" deviceId={s.device_id} hostname={s.hostname} />]);
  if (s.instance) items.push(['Instância', <Mono key="i" title="Partida do sistema, PID e início do processo">{s.instance}</Mono>]);
  if (s.rule_title || s.rule_id) {
    items.push([
      'Detecção',
      s.alert_id ? (
        <ContextLink key="d" to={`/alerts/${encodeURIComponent(s.alert_id)}`}>
          {s.rule_title || s.rule_id}
        </ContextLink>
      ) : (
        <span key="d">
          {s.rule_title || s.rule_id} <span className="muted small">(observação em sombra)</span>
        </span>
      ),
    ]);
  }
  if (s.principal_id && !s.device_id) items.push(['Partiu da identidade', <ContextLink key="p" to={identityHref('principal', s.principal_id)}>abrir</ContextLink>]);
  items.push(['Pedida por', <span key="p">{o.requested_by?.name ?? '—'} · <Time value={o.created_at} /></span>]);
  items.push(['Vale até', <Time key="v" value={o.expires_at} />]);
  const ev = o.evidence as { captured_at?: string };
  return (
    <Card title="Origem e evidência" subtitle={ev.captured_at ? <>Evidência congelada em <Time value={ev.captured_at} /></> : undefined}>
      <KeyValue items={items} />
    </Card>
  );
}

function AuthorizationCard({ order: o }: { order: ResponseOrder }) {
  const a = o.approval;
  if (!a.by) {
    return (
      <Card title="Autorização">
        <p className="muted">
          Quatro olhos: quem pediu não autoriza.{a.needs_admin ? ' Trava do host inteiro: um administrador autoriza.' : ''}
        </p>
      </Card>
    );
  }
  return (
    <Card title="Autorização">
      <KeyValue
        items={[
          ['Por', <span key="b">{a.by.name ?? '—'} · <Time value={a.at} /></span>],
          ['Válida até', <span key="v"><Time value={a.expires_at} />{a.valid ? '' : ' (vencida)'}</span>],
          ['Resumo aprovado', a.digest ? <Mono key="d" title={a.digest}>{shortPrint(a.digest)}</Mono> : '—'],
          [
            'Assinatura',
            a.signature_valid ? (
              <span key="s" className="ai-result ai-result-ok">
                <Icon name="success" size={14} /> confere
              </span>
            ) : (
              <span key="s" className="ai-result ai-result-bad">
                <Icon name="error" size={14} /> não confere: a ordem não executa
              </span>
            ),
          ],
          ['Executada', o.executed ? <span key="e">{o.executed.by?.name ?? '—'} · <Time value={o.executed.at} /></span> : 'ainda não'],
        ]}
      />
      {o.release_orders.length ? (
        <p className="small">
          Liberação:{' '}
          {o.release_orders.map((r, i) => (
            <span key={r.id}>
              {i ? ', ' : ''}
              <ContextLink to={responseOrderHref(r.id)}>{r.order_id}</ContextLink> ({ORDER_STATE_LABEL[r.state]})
            </span>
          ))}
        </p>
      ) : null}
    </Card>
  );
}
