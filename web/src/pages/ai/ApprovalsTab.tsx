import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { govApi, type ApprovalView, type ChangedTool, type PendingCall } from '../../api/aiGovernance';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { DeviceRef } from '../../components/DeviceRef';
import { Icon } from '../../components/icons';
import { roleHint } from '../../components/RoleGate';
import { Badge, Button, Card, Loadable, Mono, OffsetPager, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { MIN_POLL_MS, usePolling } from '../../hooks/usePolling';
import { formatNumber, remainingText } from '../../lib/format';
import { aiHref, conversationHref } from '../../lib/routes';
import { LiveAnnouncer, useChangeAnnouncement, useFocusRescue } from './LiveAnnouncer';
import { ACTION_TITLE, APPROVAL_STATE_LABEL, APPROVAL_STATE_TONE, CLIENT_LABEL, EFFECTIVE_LABEL, VIA_LABEL, duration, reasonText } from './governanceLabels';
import { LakeDown } from './LakeDown';
import { ArgNames, TechFacts, ToolName } from './toolParts';
import './ai.css';

/** Menos que isto para o prazo: em destaque de alerta. */
const SOON_MS = 2 * 60_000;

export function ApprovalsTab() {
  // the deadline is the server's: a wrong clock on this computer must neither hide the buttons nor show them late
  const pending = useAsync(async (signal) => {
    const page = await govApi.pending({}, signal);
    const server = Date.parse(page.now ?? '');
    return { ...page, skew: Number.isNaN(server) ? 0 : server - Date.now() };
  }, []);
  const now = useNow(5_000) + (pending.data?.skew ?? 0);
  const [offset, setOffset] = useState(0);
  const history = useAsync((signal) => govApi.approvals({ limit: 20, offset }, signal), [offset]);
  const reload = () => {
    pending.reload();
    history.reload();
  };
  usePolling(reload, MIN_POLL_MS, (history.data?.items ?? []).some((a) => a.state === 'sending'));
  const decided = history.data?.items ?? [];
  const announced = useChangeAnnouncement(
    history.data ? decided.map((a) => `${a.id}:${a.state}`).join('|') : null,
    decided
      .slice(0, 5)
      .map((a) => `Aprovação de ${a.summary.tool} em ${a.hostname ?? 'host'}: ${APPROVAL_STATE_LABEL[a.state]}.`)
      .join(' '),
  );
  const over = (pending.data?.items ?? []).filter((p) => Date.parse(p.expires_at) <= now);
  const closed = useChangeAnnouncement(
    pending.data ? over.map((p) => p.pending_id).join('|') : null,
    over.length ? `Prazo vencido: ${over.map((p) => `${p.summary.tool} em ${p.hostname ?? 'host'}`).join(', ')}.` : '',
  );
  return (
    <>
      <LiveAnnouncer text={announced} label="Mudanças das aprovações" />
      <LiveAnnouncer text={closed} label="Prazos vencidos" />
      <Card
        title="Chamadas retidas à espera de decisão"
        subtitle="A regra pediu aprovação. O agente de IA espera até o prazo da regra; depois, uma chamada idêntica usa a aprovação."
        actions={<Button size="sm" onClick={reload}>Atualizar</Button>}
        flush
      >
        <Loadable state={pending} skeleton="table">
          {(d) =>
            !d.available ? (
              <div className="ai-card-pad">
                <LakeDown what="a caixa de aprovações" />
              </div>
            ) : d.items.length === 0 ? (
              <p className="ai-card-pad muted">Nenhuma chamada retida agora. Elas aparecem quando uma regra da política pede aprovação.</p>
            ) : (
              <>
                {d.total > d.items.length ? (
                  <p className="ai-card-pad state state-warning">
                    Mostrando {formatNumber(d.items.length)} de {formatNumber(d.total)}: são as que vencem primeiro. Decida estas e atualize para ver as outras.
                  </p>
                ) : null}
                <ul className="ai-inbox" aria-label="Chamadas retidas">
                  {byDeadline(d.items, now).map((p) => (
                    <PendingItem key={`${p.device_id}:${p.pending_id}`} p={p} now={now} conversationsDown={d.conversations_available === false} onDone={reload} />
                  ))}
                </ul>
                {d.items.some((p) => p.conversation?.has_content) ? (
                  <p className="ai-inbox-note muted small">Ver os argumentos pede a permissão “Ver conteúdo de IA” e uma justificativa; a leitura fica registrada.</p>
                ) : null}
              </>
            )
          }
        </Loadable>
      </Card>
      <ChangedTools onDone={history.reload} />
      <Card title="Decisões" subtitle="Cada decisão é uma ação assinada para o host, de uso único e vinculada à chamada." flush>
        <Loadable state={history} skeleton="table">
          {(d) =>
            d.items.length === 0 ? (
              <p className="ai-card-pad muted">Nenhuma decisão ainda.</p>
            ) : (
              <>
                <div className="table-wrap">
                  <CardTable className="table table-dense">
                    <caption className="sr-only">Decisões sobre chamadas retidas, da mais recente</caption>
                    <thead>
                      <tr>
                        <th scope="col">Situação</th>
                        <th scope="col">Chamada</th>
                        <th scope="col">Host</th>
                        <th scope="col">Decidida por</th>
                        <th scope="col">Quando</th>
                      </tr>
                    </thead>
                    <tbody>
                      {d.items.map((a) => (
                        <HistoryRow key={a.id} a={a} />
                      ))}
                    </tbody>
                  </CardTable>
                </div>
                {d.total > d.limit ? <OffsetPager total={d.total} limit={d.limit} offset={offset} onChange={setOffset} /> : null}
              </>
            )
          }
        </Loadable>
      </Card>
    </>
  );
}

/** Ferramentas cuja definição mudou, sem chamada retida para decidir. Sem nenhuma, a seção não aparece. */
function ChangedTools({ onDone }: { onDone: () => void }) {
  const tools = useAsync((signal) => govApi.changedTools(signal), []);
  if (tools.data?.available && tools.data.items.length === 0) return null;
  // com o registro das chamadas fora, a caixa acima já avisa
  if (tools.data && !tools.data.available) return null;
  const reload = () => {
    tools.reload();
    onDone();
  };
  return (
    <Card title="Ferramentas que mudaram" subtitle="O servidor MCP passou a descrever a ferramenta de outro jeito. A política reage até alguém aprovar a nova definição." flush>
      <Loadable state={tools} skeleton="table">
        {(d) => (
          <div className="table-wrap">
            <CardTable className="table table-dense">
              <caption className="sr-only">Ferramentas com a definição alterada, da mais recente</caption>
              <thead>
                <tr>
                  <th scope="col">Ferramenta</th>
                  <th scope="col">Host</th>
                  <th scope="col">Última chamada</th>
                  <th scope="col">Ações</th>
                </tr>
              </thead>
              <tbody>
                {d.items.map((t) => (
                  <ChangedToolRow key={`${t.device_id}:${t.tool_key}`} t={t} onDone={reload} />
                ))}
              </tbody>
            </CardTable>
          </div>
        )}
      </Loadable>
    </Card>
  );
}

function ChangedToolRow({ t, onDone }: { t: ChangedTool; onDone: () => void }) {
  const auth = useAuth();
  const second = t.awaiting_second;
  return (
    <tr>
      <td className="cell-main cell-stack">
        <ToolName s={t.summary} />
        <TechFacts items={[['Identidade nova', <Mono key="i">{t.tool_identity}</Mono>]]} />
      </td>
      <td className="cell-stack">
        <DeviceRef deviceId={t.device_id} hostname={t.hostname} />
      </td>
      <td className="cell-stack">
        <Time value={t.at} />
        <div className="cell-sub">{EFFECTIVE_LABEL[t.effective as keyof typeof EFFECTIVE_LABEL] ?? t.effective}</div>
      </td>
      <td className="cell-stack">
        {!auth.can('responder') ? (
          <span className="muted small">{roleHint('responder', 'para aprovar')}</span>
        ) : second?.mine ? (
          <span className="muted small">Você aprovou. Falta outro operador confirmar.</span>
        ) : (
          <ConfirmButton
            small
            tone="primary"
            label={second ? 'Confirmar a aprovação…' : 'Aprovar a nova definição…'}
            title={second ? 'Confirmar a nova definição (segundo operador)' : 'Aprovar a nova definição da ferramenta'}
            confirmLabel={second ? 'Confirmar e enviar' : t.requirements.four_eyes ? 'Aprovar (primeiro operador)' : 'Aprovar e enviar'}
            description={
              <>
                <p>
                  <strong>
                    <span className="ai-call-name">{t.summary.tool}</span> no servidor <span className="ai-call-name">{t.summary.server}</span>
                  </strong>
                  , em {t.hostname ?? t.device_id}.
                </p>
                <p>As chamadas voltam a seguir só as regras, neste host. Confira com o responsável pelo servidor se a mudança era esperada.</p>
                {second ? <p>Pedido de {second.by?.name ?? 'outro operador'}.</p> : t.requirements.four_eyes ? <p>Outro operador precisa confirmar em até 24 h.</p> : null}
              </>
            }
            reason={{ label: 'Justificativa', minLength: 4, maxLength: 500 }}
            onConfirm={(note) => govApi.approveTool({ device_id: t.device_id, tool_key: t.tool_key, binding_hash: t.binding_hash, note })}
            onDone={onDone}
          />
        )}
      </td>
    </tr>
  );
}

const CLOSED_NOTE = 'O host não aceita mais uma decisão sobre esta chamada. Atualize para ver se outra pessoa decidiu; se a IA pedir de novo, aparece aqui uma chamada nova.';

/** A chamada inteira em uma frase: o que faz, com qual ferramenta e onde. */
function CallTitle({ p }: { p: PendingCall }) {
  const { action, tool, server, server_version: version } = p.summary;
  return (
    <>
      {ACTION_TITLE[action] ?? 'Usar'} <span className="ai-call-name">{tool}</span>{' '}
      {server === 'builtin' ? (
        'do próprio cliente'
      ) : (
        <>
          no servidor <span className="ai-call-name">{server}</span>
          {version ? ` ${version}` : ''}
        </>
      )}
    </>
  );
}

function CallTech({ p }: { p: PendingCall }) {
  return (
    <TechFacts
      items={[
        ['Pedida em', <Time key="a" value={p.pending_at} />],
        ['Vence em', <Time key="v" value={p.expires_at} />],
        ['Tamanho dos argumentos', `${formatNumber(p.summary.arg_bytes)} bytes`],
        ['Revisão da política', <Mono key="r">{p.summary.policy_rev ?? '—'}</Mono>],
        ['Impressão da chamada', <Mono key="b">{p.binding_hash}</Mono>],
        ['Impressão dos argumentos', p.params_hash ? <Mono key="p">{p.params_hash}</Mono> : null],
      ]}
    />
  );
}

/** Quantas pessoas já aprovaram, quem foi e quantas faltam. */
function ApprovalCount({ p, open }: { p: PendingCall; open: boolean }) {
  const need = p.requirements.four_eyes ? 2 : 1;
  const first = p.awaiting_second;
  return (
    <>
      <strong>
        {first ? 1 : 0} de {need}
      </strong>
      {first ? (
        <>
          {' '}
          · {first.mine ? 'você' : (first.by?.name ?? 'outro operador')} aprovou (<Time value={first.at} />
          ){open ? '; falta outra pessoa' : ''}
        </>
      ) : (
        open && ` · ${need === 2 ? 'faltam duas pessoas' : 'falta uma pessoa'}`
      )}
    </>
  );
}

/** O que o operador compara antes de decidir; os mesmos pares no cartão e na confirmação. */
function CallFacts({ p, open }: { p: PendingCall; open: boolean }) {
  const { summary } = p;
  const raised = p.last_reason === 'injection_risk' || p.last_reason === 'tool_changed';
  return (
    <dl className="ai-call-facts">
      <div>
        <dt>Host</dt>
        <dd>
          <DeviceRef deviceId={p.device_id} hostname={p.hostname} />
        </dd>
      </div>
      <div>
        <dt>Agente de IA</dt>
        <dd>
          {CLIENT_LABEL[summary.client] ?? summary.client}, {VIA_LABEL[summary.channel] ?? summary.channel}
        </dd>
      </div>
      <div>
        <dt>Argumentos</dt>
        <dd>
          <ArgNames keys={summary.arg_keys} />
        </dd>
      </div>
      <div>
        <dt>Regra</dt>
        <dd>
          {summary.rule_id ? <Mono>{summary.rule_id}</Mono> : raised ? 'nenhuma' : 'nenhuma: valeu o padrão da política'}
          {raised ? <div className="cell-sub">Retida por risco: {reasonText(p.last_reason)}</div> : null}
        </dd>
      </div>
      <div>
        <dt>Aprovação</dt>
        <dd>
          <ApprovalCount p={p} open={open} />
        </dd>
      </div>
    </dl>
  );
}

/** O caminho até os argumentos: só a conversa os tem, e só para quem pode ver o conteúdo. */
function argumentsPath(c: PendingCall['conversation'], down: boolean): { link: ReactNode; note: string | null } {
  if (c === undefined) return { link: null, note: null };
  if (c === null) {
    return {
      link: null,
      note: down
        ? 'As conversas não responderam agora: atualize para tentar de novo antes de decidir sem ver os argumentos.'
        : 'Sem conversa ligada a esta chamada: os argumentos não podem ser lidos aqui. Decida pelo servidor, pela ferramenta e pelos nomes dos argumentos.',
    };
  }
  return {
    link: (
      <Link className="btn btn-small" to={conversationHref(c.session_key, undefined, c.event_id)}>
        {c.has_content ? 'Ver os argumentos na sessão' : 'Ver a chamada na sessão'}
      </Link>
    ),
    note: c.has_content
      ? null // o mesmo aviso vale para todas: uma vez só, no fim da lista
      : 'A captura guardou só metadados: a sessão mostra o contexto, sem os argumentos.',
  };
}

function PendingItem({ p, now, conversationsDown, onDone }: { p: PendingCall; now: number; conversationsDown: boolean; onDone: () => void }) {
  const auth = useAuth();
  const id = useId();
  const region = useRef<HTMLElement>(null);
  const responder = auth.can('responder');
  const req = p.requirements;
  const second = p.awaiting_second;
  const destructive = p.summary.action === 'destructive';
  const left = remainingText(p.expires_at, now);
  // o prazo pode acabar com o foco em Aprovar, que some
  useFocusRescue(left ? 'open' : 'closed', region);
  const args = argumentsPath(p.conversation, conversationsDown);
  const decide = (verdict: 'approve' | 'deny', note: string) =>
    govApi.decide({ device_id: p.device_id, pending_id: p.pending_id, verdict, binding_hash: p.binding_hash, note: note || null });
  const target = (
    <>
      <p>
        <strong>
          <CallTitle p={p} />
        </strong>
      </p>
      <CallFacts p={p} open />
    </>
  );
  const approveText = (
    <>
      {target}
      <p>
        O host libera <strong>uma única</strong> chamada idêntica a esta: mesmo agente, sessão, servidor, versão, ferramenta e argumentos.
        Qualquer diferença é recusada pelo host.
      </p>
      <p>
        A aprovação vale {duration(req.ttl_s)}.
        {req.four_eyes ? ' Esta regra pede dois aprovadores: a ação só vai ao host depois do segundo.' : ''}
      </p>
    </>
  );
  const mayDecide = left !== null && responder && !second?.mine;
  let why: string | null = null;
  if (left === null) why = CLOSED_NOTE;
  else if (!responder) why = roleHint('responder', 'para decidir');
  else if (second?.mine) why = 'Você aprovou. Falta outro operador confirmar.';
  return (
    <li className={`ai-call${left ? '' : ' is-closed'}`}>
      <article aria-labelledby={id} tabIndex={-1} ref={region}>
        <header className="ai-call-head">
          <div className="ai-call-heading">
            <h3 id={id}>
              <CallTitle p={p} />
            </h3>
            {destructive ? <Badge tone="danger">Ação destrutiva</Badge> : null}
          </div>
          <Deadline value={p.expires_at} now={now} />
        </header>
        <CallFacts p={p} open={left !== null} />
        {!p.binding_matches ? (
          <p className="state state-warning" role="note">
            O registro do host não confere com esta chamada: ela não pode ser aprovada, só recusada.
          </p>
        ) : null}
        {req.note ? <p className="muted small">{req.note}</p> : null}
        {p.summary.unknown_fields.length ? <p className="muted small">Desconhecido nesta chamada: {p.summary.unknown_fields.join(', ')}.</p> : null}
        <div className="ai-call-actions">
          {mayDecide && p.binding_matches ? (
            <ConfirmButton
              small
              tone="primary"
              label={second ? 'Confirmar a aprovação…' : 'Aprovar…'}
              title={second ? 'Confirmar a aprovação (segundo operador)' : 'Aprovar esta chamada'}
              confirmLabel={second ? 'Confirmar e enviar' : req.four_eyes ? 'Aprovar (primeiro operador)' : 'Aprovar e enviar'}
              description={approveText}
              reason={(p.note_required ?? destructive) ? { label: 'Justificativa (obrigatória: a ação é destrutiva)', minLength: 4, maxLength: 500 } : { label: 'Justificativa (opcional)', maxLength: 500 }}
              onConfirm={(note) => decide('approve', note)}
              onDone={onDone}
            />
          ) : null}
          {mayDecide ? (
            <ConfirmButton
              small
              quietTrigger
              tone="danger"
              label="Recusar…"
              title="Recusar esta chamada"
              confirmLabel="Recusar"
              description={
                <>
                  {target}
                  <p>O host recebe a recusa e a chamada não executa. Basta um operador.</p>
                </>
              }
              reason={{ label: 'Motivo (opcional)', maxLength: 500 }}
              onConfirm={(note) => decide('deny', note)}
              onDone={onDone}
            />
          ) : null}
          {args.link}
          {why ? <p className="muted small">{why}</p> : null}
        </div>
        {left && args.note ? <p className="muted small">{args.note}</p> : null}
        <CallTech p={p} />
      </article>
    </li>
  );
}

/** O prazo, em destaque; a data exata fica nos detalhes. */
function Deadline({ value, now }: { value: string; now: number }) {
  const left = remainingText(value, now);
  if (!left) return <span className="ai-call-deadline is-over">Prazo vencido</span>;
  return (
    <span className={`ai-call-deadline${Date.parse(value) - now < SOON_MS ? ' is-soon' : ''}`}>
      <Icon name="clock" size={14} /> vence em {left}
    </span>
  );
}

/** O relógio da lista: o prazo anda sem pedir nada ao servidor. */
function useNow(ms: number): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), ms);
    return () => window.clearInterval(timer);
  }, [ms]);
  return now;
}

/** O que vence primeiro em cima; o que já venceu, no fim. */
export function byDeadline(items: PendingCall[], now: number): PendingCall[] {
  const over = (p: PendingCall) => (Date.parse(p.expires_at) > now ? 0 : 1);
  return [...items].sort((a, b) => over(a) - over(b) || Date.parse(a.expires_at) - Date.parse(b.expires_at));
}

function HistoryRow({ a }: { a: ApprovalView }) {
  const receipt = a.action?.receipt as { reason?: string | null } | null | undefined;
  return (
    <tr>
      <td className="cell-stack">
        <Badge tone={APPROVAL_STATE_TONE[a.state]}>{APPROVAL_STATE_LABEL[a.state]}</Badge>
        <div className="cell-sub">{a.verdict === 'approve' ? 'aprovação' : 'recusa'}</div>
        {a.state === 'refused_by_host' && receipt?.reason ? <div className="cell-sub">{reasonText(receipt.reason)}</div> : null}
        {a.state === 'invalidated' && a.invalidated ? (
          <div className="cell-sub">
            {reasonText(a.invalidated.reason)} · <Time value={a.invalidated.at} />
            {a.invalidated.assessment_id ? (
              <>
                {' · '}
                <Link to={aiHref('cadeia', { aval: a.invalidated.assessment_id })}>ver a reavaliação</Link>
              </>
            ) : null}
          </div>
        ) : null}
      </td>
      <td className="cell-main cell-stack">
        <ToolName s={a.summary} />
        <TechFacts
          items={[
            ['Argumentos', <ArgNames key="k" keys={a.summary.arg_keys} />],
            ['Impressão da chamada', <Mono key="b">{a.binding_hash}</Mono>],
          ]}
        />
      </td>
      <td className="cell-stack">
        <DeviceRef deviceId={a.device_id} hostname={a.hostname} />
      </td>
      <td className="cell-stack">
        {a.first.by?.name ?? '—'}
        {a.second ? <div className="cell-sub">e {a.second.by?.name ?? 'outro operador'}</div> : a.four_eyes ? <div className="cell-sub">falta o segundo</div> : null}
      </td>
      <td className="cell-stack">
        <Time value={a.first.at} />
        {a.expires_at && a.verdict === 'approve' ? (
          <div className="cell-sub">
            vale até <Time value={a.expires_at} />
          </div>
        ) : null}
      </td>
    </tr>
  );
}
