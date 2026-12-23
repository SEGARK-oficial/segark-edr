import { useEffect, useRef, useState, type FormEvent, type ReactNode, type RefObject } from 'react';
import { Link, useParams, useSearchParams } from 'react-router';
import {
  conversationsApi,
  type ConvEvent,
  type ConvItem,
  type ConvMilestone,
  type ConvSource,
  type SessionDetail,
  type SessionSummary,
  type SessionTree,
  type TreeNode,
} from '../../api/aiConversations';
import type { ForwardState } from '../../api/aiGovernance';
import { saveBlob } from '../../api/client';
import { DeviceRef } from '../../components/DeviceRef';
import { Modal } from '../../components/Modal';
import { Tabs } from '../../components/Tabs';
import { Badge, Button, Card, Field, InlineError, KeyValue, Loadable, Mono, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { plural } from '../../lib/format';
import { aiHref, conversationsHref, processTreeHref } from '../../lib/routes';
import {
  ATTENTION_SIGNALS,
  INJECTION_LABEL,
  CAPTURE_LABEL,
  CORRELATION_HINT,
  CORRELATION_TEXT,
  CORRELATION_TONE,
  CONTENT_STATE_TEXT,
  DECISION_BADGE,
  LINK_BADGE_TONE,
  LINK_TEXT,
  JUSTIFICATION_MAX,
  MILESTONE_LABEL,
  NODE_KIND_LABEL,
  RISK_HINT,
  RISK_LABEL,
  RISK_TONE,
  ROLE_LABEL,
  SOURCE_LABEL,
  DECIDED_AT,
  SOURCE_SHORT,
  bytes,
  clientName,
  countsText,
  justificationError,
  lossMarks,
  milestoneReason,
  shortHash,
  sourcesText,
} from './conversationLabels';
import { FORWARD_LABEL } from './governanceLabels';
import { MaskedText } from './ConversationsPage';
import { LiveAnnouncer, useFocusRescue } from './LiveAnnouncer';
import { LakeDown } from './LakeDown';
import './ai.css';
import './conversations.css';

/**
 * Uma sessão de IA: a conversa (pergunta e resposta, com as chamadas de ferramenta em cartões e o resultado de cada
 * uma), a árvore de chamadas ligada aos processos, arquivos e rede do host, a linha do tempo com as marcas de máscara,
 * corte e perda, e o painel de risco com "ir ao turno". O conteúdo só aparece com a permissão Ver conteúdo de IA e uma
 * justificativa (30 minutos, registrada); sem ela, cada mensagem mostra tamanho, hash e contagens.
 */

type TabKey = 'conversa' | 'arvore' | 'linha' | 'risco';
const TABS: { key: TabKey; label: string }[] = [
  { key: 'conversa', label: 'Conversa' },
  { key: 'arvore', label: 'Árvore de chamadas' },
  { key: 'linha', label: 'Linha do tempo' },
  { key: 'risco', label: 'Risco' },
];

const evtId = (id: string) => `evt-${id.slice(0, 16)}`;
const hhmm = (iso: string) => new Date(iso).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' });

export function ConversationSessionPage() {
  const { key = '' } = useParams();
  const [params, setParams] = useSearchParams();
  const tab = (TABS.find((t) => t.key === params.get('tab'))?.key ?? 'conversa') as TabKey;
  const focusEvent = params.get('evento') ?? params.get('event');
  const [accessId, setAccessId] = useState<string | null>(null);
  const [announce, setAnnounce] = useState('');
  const state = useAsync((signal) => conversationsApi.session(key, accessId, signal), [key, accessId]);
  const d = state.data;
  // uma justificativa ainda vigente desta sessão (aberta antes, em outra aba): usa sem pedir de novo
  useEffect(() => {
    if (d?.content.access && d.content.access.id !== accessId && d.events.some((e) => e.content_state === 'restricted')) {
      setAccessId(d.content.access.id);
    }
  }, [d, accessId]);
  const banner = useRef<HTMLParagraphElement>(null);
  useFocusRescue(d?.content.access?.id ?? '', banner);
  usePageTitle(d ? `Sessão de IA · ${clientName(d.session.client)}` : 'Sessão de IA');
  const go = (next: TabKey, event?: string) => {
    const p = new URLSearchParams();
    if (next !== 'conversa') p.set('tab', next);
    if (event) p.set('evento', event);
    setParams(p, { replace: false });
  };
  return (
    <div className="ai-page">
      <LiveAnnouncer text={announce} label="Sessão de IA" />
      <Loadable state={state} skeleton="page">
        {(data) =>
          !data.available ? (
            <LakeDown what="a sessão" />
          ) : (
            <>
              <Header data={data} onOpened={(id, until) => {
                setAccessId(id);
                setAnnounce(`Conteúdo visível até ${hhmm(until)}. Acesso registrado na trilha.`);
              }} onAnnounce={setAnnounce} />
              <ContentBanner data={data} bannerRef={banner} />
              {focusEvent && !itemOf(data, focusEvent) ? (
                <p className="state state-warning conv-banner" role="status">
                  O evento deste link não está nesta sessão: ele ainda não chegou à plataforma ou já saiu da retenção. Abaixo, a sessão inteira.
                </p>
              ) : null}
              <PivotCard data={data} />
              <Tabs tabs={TABS} current={tab} onChange={(next) => go(next)} label="Evidências da sessão">
                {tab === 'conversa' ? <ConversationTab data={data} focusEvent={focusEvent} /> : null}
                {tab === 'arvore' ? <TreeTab sessionKey={key} s={data.session} onGo={(ev) => go('conversa', ev)} /> : null}
                {tab === 'linha' ? <TimelineTab data={data} onGo={(ev) => go('conversa', ev)} /> : null}
                {tab === 'risco' ? <RiskTab data={data} onGo={(ev) => go('conversa', ev)} /> : null}
              </Tabs>
            </>
          )
        }
      </Loadable>
    </div>
  );
}

function Header({ data, onOpened, onAnnounce }: { data: SessionDetail; onOpened: (id: string, until: string) => void; onAnnounce: (t: string) => void }) {
  const s = data.session;
  const who = `${s.hostname ?? 'navegador'} · ${s.user || 'usuário desconhecido'}`;
  const restricted = data.events.some((e) => e.content_state === 'restricted');
  return (
    <PageHeader
      title={`${clientName(s.client)}${s.project ? ` · ${s.project}` : ''}`}
      icon="cpu"
      breadcrumbs={[
        { label: 'Governança de IA', to: aiHref() },
        { label: 'Sessões de IA', to: conversationsHref() },
        { label: who, to: conversationsHref({ user: s.user || null, host: s.hostname }) },
        { label: `Sessão ${s.session_id.slice(0, 8)}` },
      ]}
      meta={
        <span className="conv-badges">
          {ATTENTION_SIGNALS.filter((sig) => s.signals.includes(sig)).map((sig) => (
            <Badge key={sig} tone={RISK_TONE[sig]} title={RISK_HINT[sig]}>
              {RISK_LABEL[sig]}
            </Badge>
          ))}
          <span className="muted small">
            {s.signals
              .filter((sig) => !ATTENTION_SIGNALS.includes(sig))
              .map((sig) => `${RISK_LABEL[sig]} · `)
              .join('')}
            Fontes: {s.sources?.length ? sourcesText(s.sources) : SOURCE_LABEL[s.source]} · Captura: {CAPTURE_LABEL[s.capture].toLowerCase()}
          </span>
        </span>
      }
      actions={
        <>
          {data.content.granted && restricted && !data.content.access ? <ViewContent sessionKey={s.key} onOpened={onOpened} /> : null}
          <CaseButton sessionKey={s.key} onAnnounce={onAnnounce} />
          <ExportButton s={s} granted={data.content.granted} />
        </>
      }
    />
  );
}

function ContentBanner({ data, bannerRef }: { data: SessionDetail; bannerRef: RefObject<HTMLParagraphElement> }) {
  if (data.content.access) {
    return (
      <p className="state state-info conv-banner" role="status" tabIndex={-1} ref={bannerRef}>
        Conteúdo visível até {hhmm(data.content.access.expires_at)} — acesso registrado. Justificativa: “{data.content.access.justification}”.
      </p>
    );
  }
  if (data.session.capture === 'metadata') {
    return (
      <p className="state state-info conv-banner" role="status">
        A política de captura guardou só metadados desta sessão: a falta de texto é da captura, não da atividade.
      </p>
    );
  }
  if (!data.content.granted) {
    return (
      <p className="state state-info conv-banner" role="status">
        Conteúdo restrito: requer a permissão <strong>Ver conteúdo de IA</strong>, concedida por um administrador. Sem ela, você vê os
        metadados, os hashes e as contagens de máscara. Os segredos ficam mascarados para todos, inclusive para quem tem a permissão.
      </p>
    );
  }
  return null;
}

function PivotCard({ data }: { data: SessionDetail }) {
  const s = data.session;
  const events = data.events;
  const browser = s.device_id.startsWith('browser:');
  const items: [ReactNode, ReactNode][] = [
    ['Host', browser ? 'navegador (sem host vinculado)' : <DeviceRef key="h" deviceId={s.device_id} hostname={s.hostname} />],
    ['Usuário', <Link key="u" to={conversationsHref({ user: s.user })}>{s.user || 'desconhecido'}</Link>],
    ['Período', <span key="p"><Time value={s.started_at} /> a <Time value={s.last_at} /></span>],
  ];
  if (s.instance && !browser) {
    items.push(['Instância do agente', <Link key="i" to={aiHref('contencoes', { device_id: s.device_id })}><Mono>{s.instance}</Mono></Link>]);
  }
  if (s.process_guid && !browser) {
    items.push(['Processo', <Link key="g" to={processTreeHref(s.device_id, { guid: s.process_guid, at: s.started_at })}>árvore do processo <Mono>{s.process_guid}</Mono></Link>]);
  }
  if (s.cwd) items.push(['Diretório', <Mono key="c">{s.cwd}</Mono>]);
  if (s.models.length) items.push(['Modelos', s.models.join(', ')]);
  const levels = (['high', 'medium', 'low'] as const).filter((c) => events.some((e) => e.correlation_confidence === c));
  if (levels.length && !browser) {
    items.push([
      'Correlação com a instância',
      <span key="cc" className="conv-badges">
        {levels.map((c) => (
          <Badge key={c} tone={CORRELATION_TONE[c]} title={CORRELATION_HINT[c]}>
            {CORRELATION_TEXT[c]}
          </Badge>
        ))}
      </span>,
    ]);
  }
  if (data.milestones.length) {
    items.push([
      'Marcos',
      <ul key="m" className="conv-milestones" aria-label="Marcos da sessão">
        {data.milestones.map((m) => {
          const reason = milestoneReason(m.content);
          return (
            <li key={m.event_id}>
              {MILESTONE_LABEL[m.kind]} <Time value={m.ts} />
              {reason ? <span className="muted"> · {reason}</span> : null}
            </li>
          );
        })}
      </ul>,
    ]);
  }
  if (s.sources?.length) {
    items.push([
      'Fontes',
      <span key="f">
        {s.sources.map((src) => SOURCE_LABEL[src]).join(', ')}
        {s.sources.length > 1 ? <span className="muted"> · unificadas por turno: cada fato aparece uma vez, com os eventos de origem</span> : null}
      </span>,
    ]);
  }
  items.push([
    'Volume',
    `${plural(s.events, 'item', 'itens')} da conversa (${plural(s.raw_events ?? s.events, 'evento', 'eventos')} de origem), ${plural(s.tool_calls, 'chamada', 'chamadas')} de ferramenta, ${plural(s.turns, 'turno', 'turnos')}`,
  ]);
  return (
    <Card title="Contexto e pivôs" flush>
      <div className="ai-card-pad">
        <KeyValue items={items} />
      </div>
    </Card>
  );
}

// ----------------------------------------------------------------------------- ver conteúdo

function JustificationField({ value, onChange, touched, label = 'Justificativa' }: { value: string; onChange: (v: string) => void; touched: boolean; label?: string }) {
  const error = touched ? justificationError(value) : null;
  return (
    <Field label={label} required error={error} hint={`${value.trim().length}/${JUSTIFICATION_MAX} caracteres · fica na trilha de acesso.`}>
      <textarea value={value} onChange={(e) => onChange(e.target.value)} rows={3} maxLength={JUSTIFICATION_MAX} required />
    </Field>
  );
}

function ViewContent({ sessionKey, onOpened }: { sessionKey: string; onOpened: (id: string, until: string) => void }) {
  const [open, setOpen] = useState(false);
  const [why, setWhy] = useState('');
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (justificationError(why)) return;
    setBusy(true);
    setError(null);
    try {
      const r = await conversationsApi.openContent(sessionKey, why.trim());
      setOpen(false);
      onOpened(r.id, r.expires_at);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button size="sm" variant="primary" onClick={() => setOpen(true)}>
        Ver conteúdo…
      </Button>
      {open ? (
        <Modal title="Ver o conteúdo desta sessão" onClose={() => setOpen(false)}>
          <form onSubmit={submit} noValidate className="modal-body">
            <p>
              O conteúdo fica visível por 30 minutos para você. A abertura, a justificativa e cada leitura entram na trilha de auditoria. Os
              segredos continuam mascarados.
            </p>
            <JustificationField value={why} onChange={setWhy} touched={touched} />
            {error ? <InlineError error={error} /> : null}
            <div className="modal-actions">
              <Button onClick={() => setOpen(false)}>Cancelar</Button>
              <Button type="submit" variant="primary" loading={busy}>
                Abrir conteúdo
              </Button>
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function CaseButton({ sessionKey, onAnnounce }: { sessionKey: string; onAnnounce: (t: string) => void }) {
  const [open, setOpen] = useState(false);
  const [caseId, setCaseId] = useState('');
  const [note, setNote] = useState('');
  const [touched, setTouched] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<string | null>(null);
  const invalid = !UUID_RE.test(caseId.trim());
  return (
    <>
      <Button size="sm" onClick={() => setOpen(true)}>
        Juntar a caso…
      </Button>
      {open ? (
        <Modal title="Juntar a sessão a um caso" onClose={() => setOpen(false)}>
          <form
            className="modal-body"
            noValidate
            onSubmit={async (e) => {
              e.preventDefault();
              setTouched(true);
              if (invalid) return;
              setError(null);
              try {
                const r = await conversationsApi.toCase(sessionKey, caseId.trim(), note.trim());
                setDone(r.case_id);
                onAnnounce('Sessão juntada ao caso.');
              } catch (err) {
                setError(err);
              }
            }}
          >
            <p>O caso recebe os metadados e os hashes da sessão, nunca o conteúdo: quem abre o caso ainda precisa da permissão para ler.</p>
            <Field label="Id do caso" required error={touched && invalid ? 'Cole o id do caso (UUID).' : null}>
              <input type="text" value={caseId} onChange={(e) => setCaseId(e.target.value)} autoComplete="off" required />
            </Field>
            <Field label="Nota (opcional)">
              <input type="text" value={note} onChange={(e) => setNote(e.target.value)} maxLength={500} />
            </Field>
            {error ? <InlineError error={error} /> : null}
            {done ? (
              <p className="state state-success" role="status">
                Juntada. <Link to={`/cases/${encodeURIComponent(done)}`}>Abrir o caso</Link>
              </p>
            ) : null}
            <div className="modal-actions">
              <Button onClick={() => setOpen(false)}>{done ? 'Fechar' : 'Cancelar'}</Button>
              {done ? null : (
                <Button type="submit" variant="primary">
                  Juntar
                </Button>
              )}
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

function ExportButton({ s, granted }: { s: SessionSummary; granted: boolean }) {
  const [open, setOpen] = useState(false);
  const [withContent, setWithContent] = useState(false);
  const [why, setWhy] = useState('');
  const [touched, setTouched] = useState(false);
  const [error, setError] = useState<unknown>(null);
  return (
    <>
      <Button size="sm" onClick={() => setOpen(true)}>
        Exportar…
      </Button>
      {open ? (
        <Modal title="Exportar a sessão (JSON)" onClose={() => setOpen(false)}>
          <form
            className="modal-body"
            noValidate
            onSubmit={async (e) => {
              e.preventDefault();
              setTouched(true);
              if (withContent && justificationError(why)) return;
              setError(null);
              try {
                const r = await conversationsApi.exportSession(s.key, withContent ? { include_content: true, justification: why.trim() } : { include_content: false });
                saveBlob(new Blob([JSON.stringify(r, null, 2)], { type: 'application/json' }), `sessao-ia-${s.key.slice(0, 8)}.json`);
                setOpen(false);
              } catch (err) {
                setError(err);
              }
            }}
          >
            <p>Sem conteúdo, o arquivo leva os metadados, os hashes e as contagens de máscara.</p>
            {granted ? (
              <label className="ai-check">
                <input type="checkbox" checked={withContent} onChange={(e) => setWithContent(e.target.checked)} />
                Incluir o conteúdo (mascarado; a exportação entra na trilha)
              </label>
            ) : (
              <p className="muted small">Incluir o conteúdo exige a permissão Ver conteúdo de IA.</p>
            )}
            {withContent ? <JustificationField value={why} onChange={setWhy} touched={touched} /> : null}
            {error ? <InlineError error={error} /> : null}
            <div className="modal-actions">
              <Button onClick={() => setOpen(false)}>Cancelar</Button>
              <Button type="submit" variant="primary">
                Baixar JSON
              </Button>
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}

// ----------------------------------------------------------------------------- conversa

/** O que um cartão mostra: o item unificado ou um evento de origem (os mesmos campos). */
type Shown = Pick<
  ConvEvent,
  | 'ts'
  | 'content_len_original'
  | 'content_sha256'
  | 'model'
  | 'tokens'
  | 'content_kind'
  | 'is_error'
  | 'redactions'
  | 'detections'
  | 'late_mask'
  | 'truncated'
  | 'dropped_before'
  | 'stream'
  | 'content_state'
  | 'content'
>;

function Content({ e }: { e: Pick<Shown, 'content_state' | 'content'> }) {
  if (e.content_state === 'shown' && e.content !== null) {
    return (
      <pre className="conv-text">
        <MaskedText text={e.content} />
      </pre>
    );
  }
  return <p className={`conv-note${e.content_state === 'restricted' ? ' conv-note-restricted' : ''}`}>{CONTENT_STATE_TEXT[e.content_state === 'shown' ? 'absent' : e.content_state]}</p>;
}

function tokensText(t: NonNullable<ConvEvent['tokens']>): string {
  const extra = [
    t.cache_read ? `${t.cache_read} do cache` : '',
    t.reasoning ? `${t.reasoning} de raciocínio` : '',
  ].filter(Boolean);
  return `${t.input ?? 0} → ${t.output ?? 0} tokens${extra.length ? ` (${extra.join(', ')})` : ''}`;
}

function Meta({ e }: { e: Shown }) {
  const marks = lossMarks(e);
  return (
    <ul className="conv-meta" aria-label="Metadados da mensagem">
      <li>
        <Time value={e.ts} />
      </li>
      <li>{bytes(e.content_len_original)}</li>
      <li>
        sha256 <Mono title={e.content_sha256}>{shortHash(e.content_sha256)}</Mono>
      </li>
      {e.model ? <li>{e.model}</li> : null}
      {e.tokens ? <li>{tokensText(e.tokens)}</li> : null}
      {e.content_kind === 'thinking' || e.content_kind === 'summary' ? (
        <li>
          <Badge tone="info">{e.content_kind === 'thinking' ? 'raciocínio' : 'resumo do raciocínio'}</Badge>
        </li>
      ) : null}
      {e.is_error ? (
        <li>
          <Badge tone="danger">erro da ferramenta</Badge>
        </li>
      ) : null}
      {e.redactions.length ? (
        <li>
          <Badge tone="warning">máscaras: {countsText(e.redactions)}</Badge>
        </li>
      ) : null}
      {e.detections.length ? (
        <li>
          <Badge tone="warning">dados sensíveis: {countsText(e.detections)}</Badge>
        </li>
      ) : null}
      {e.late_mask ? (
        <li>
          <Badge tone="critical">segredo mascarado pela plataforma (o produtor deixou passar)</Badge>
        </li>
      ) : null}
      {marks.map((m) => (
        <li key={m}>
          <Badge tone="neutral">{m}</Badge>
        </li>
      ))}
    </ul>
  );
}

function DecisionBadge({ e }: { e: Pick<ConvItem, 'decision' | 'destructive'> }) {
  return (
    <>
      {e.decision ? <Badge tone={DECISION_BADGE[e.decision].tone}>{DECISION_BADGE[e.decision].label}</Badge> : <Badge tone="neutral">Sem decisão da governança</Badge>}
      {e.destructive ? <Badge tone="danger">Destrutiva</Badge> : null}
    </>
  );
}

/** O selo discreto das fontes de um item ("histórico + ao vivo"). */
function Sources({ sources }: { sources: ConvSource[] }) {
  if (!sources.length) return null;
  return (
    <span className="conv-sources" title="Fontes que registraram este fato">
      <span className="sr-only">Fontes: </span>
      {sourcesText(sources)}
    </span>
  );
}

/** "Ver eventos de origem": os eventos crus de cada fonte ligados ao item, com o event_id do agente. A lista só entra
 * no DOM aberta (fechada, não repete o texto do item para o leitor de tela nem para a busca da página). */
function OriginEvents({ ids, byEvent, label }: { ids: string[]; byEvent: Map<string, ConvEvent>; label: string }) {
  const [open, setOpen] = useState(false);
  const evs = ids.map((id) => byEvent.get(id)).filter((e): e is ConvEvent => !!e);
  if (!evs.length) return null;
  return (
    <details className="conv-origin" open={open} onToggle={(e) => setOpen((e.currentTarget as HTMLDetailsElement).open)}>
      <summary>
        Ver eventos de origem ({evs.length})<span className="sr-only"> de {label}</span>
      </summary>
      {open ? (
        <ol className="conv-origin-list" aria-label={`Eventos de origem de ${label}`}>
          {evs.map((o) => (
            <li key={o.event_id} className="conv-origin-item">
              <p className="conv-origin-head">
                <strong>{SOURCE_LABEL[o.source]}</strong> · {ROLE_LABEL[o.role]}
                {o.decision || o.decision_state ? (
                  <>
                    {' '}
                    · decisão <Mono>{[o.decision, o.decision_state].filter(Boolean).join(':')}</Mono>
                  </>
                ) : null}
              </p>
              <ul className="conv-meta" aria-label="Identificação do evento de origem">
                <li>
                  event_id do agente <Mono title={o.producer_event_id}>{o.producer_event_id}</Mono>
                </li>
                {o.tool_call_id ? (
                  <li>
                    tool_call_id <Mono>{o.tool_call_id}</Mono>
                  </li>
                ) : null}
                {o.governance_call_id ? (
                  <li>
                    chamada da governança <Mono>{o.governance_call_id}</Mono>
                  </li>
                ) : null}
                {o.process_guid ? (
                  <li>
                    processo <Mono>{o.process_guid}</Mono>
                  </li>
                ) : null}
              </ul>
              <Content e={o} />
              <Meta e={o} />
            </li>
          ))}
        </ol>
      ) : null}
    </details>
  );
}

function ConversationTab({ data, focusEvent }: { data: SessionDetail; focusEvent: string | null }) {
  const items = data.items;
  const byId = new Map(items.map((i) => [i.id, i]));
  const byEvent = new Map(data.events.map((e) => [e.event_id, e]));
  const target = focusEvent ? itemOf(data, focusEvent) : undefined;
  useEffect(() => {
    if (!target) return;
    const el = document.getElementById(evtId(target.id));
    if (!el) return;
    const details = el.closest('details') ?? (el.tagName === 'DETAILS' ? el : null);
    if (details instanceof HTMLDetailsElement) details.open = true;
    el.scrollIntoView?.({ block: 'center' });
    el.focus();
  }, [target, data]);
  if (items.length === 0) return <p className="muted">A sessão não tem eventos na retenção.</p>;
  const turns: { id: string; items: ConvItem[] }[] = [];
  for (const i of items) {
    if (i.call_id && byId.has(i.call_id)) continue; // o resultado vai dentro do cartão da chamada
    const last = turns[turns.length - 1];
    if (last && last.id === i.turn_id) last.items.push(i);
    else turns.push({ id: i.turn_id, items: [i] });
  }
  let n = 0;
  return (
    <div className="conv-thread">
      {turns.map((t, k) => {
        const numbered = t.items.some((i) => i.role === 'user');
        if (numbered) n += 1;
        return (
          <section key={`${t.id}-${k}`} className="conv-turn" aria-labelledby={`turn-${k}`}>
            <h2 id={`turn-${k}`} className="ai-section-title">
              {numbered ? `Turno ${n}` : 'Antes da primeira pergunta'}
            </h2>
            <ol className="conv-list">
              {t.items.map((i) => (
                <li key={i.id} className={inSubagent(i, byId) ? 'conv-nested' : undefined}>
                  {i.role === 'tool_call' || i.role === 'subagent' ? (
                    <ToolCard i={i} result={i.result_id ? byId.get(i.result_id) : undefined} byEvent={byEvent} highlighted={target?.id === i.id} />
                  ) : (
                    <Message i={i} byEvent={byEvent} highlighted={target?.id === i.id} />
                  )}
                </li>
              ))}
            </ol>
          </section>
        );
      })}
    </div>
  );
}

/** O item que contém um evento (o link pode vir com o id do item ou de qualquer evento de origem). */
function itemOf(data: SessionDetail, id: string): ConvItem | undefined {
  return data.items.find((i) => i.id === id || i.event_ids.includes(id));
}

function inSubagent(i: ConvItem, byId: Map<string, ConvItem>): boolean {
  let cur = i.parent_id ? byId.get(i.parent_id) : undefined;
  for (let k = 0; cur && k < 32; k++) {
    if (cur.role === 'subagent') return true;
    cur = cur.parent_id ? byId.get(cur.parent_id) : undefined;
  }
  return false;
}

/** Indícios de injeção de um item (os dele e os dos eventos de origem). É uma observação: diz o que viu, não o que impediu. */
function InjectionNote({ i, byEvent }: { i: ConvItem; byEvent: Map<string, ConvEvent> }) {
  const totals = new Map<string, number>();
  const seen = i.injection ?? i.event_ids.flatMap((id) => byEvent.get(id)?.injection ?? []);
  for (const s of seen) totals.set(s.kind, Math.max(totals.get(s.kind) ?? 0, s.count));
  if (!totals.size) return null;
  return (
    <p className="conv-note conv-note-injection">
      <strong>Indício de injeção de instrução:</strong> {[...totals].map(([k, n]) => `${INJECTION_LABEL[k] ?? k}${n > 1 ? ` (${n} vezes)` : ''}`).join(', ')}. É uma observação sobre o
      texto que a IA leu: pode ser engano, e nada foi bloqueado por causa dela.
    </p>
  );
}

function Message({ i, byEvent, highlighted }: { i: ConvItem; byEvent: Map<string, ConvEvent>; highlighted: boolean }) {
  return (
    <article id={evtId(i.id)} tabIndex={-1} className={`conv-msg conv-msg-${i.role}${highlighted ? ' conv-focus' : ''}`} aria-label={`${ROLE_LABEL[i.role]}, ${hhmm(i.ts)}`}>
      <header className="conv-msg-head">
        <strong>{ROLE_LABEL[i.role]}</strong>
        {i.role === 'tool_result' && i.tool_name ? <span className="muted"> de {i.tool_name}</span> : null}
        <Sources sources={i.sources} />
      </header>
      <Content e={i} />
      <InjectionNote i={i} byEvent={byEvent} />
      <Meta e={i} />
      {i.event_ids.length > 1 || i.sources.length > 1 ? <OriginEvents ids={i.event_ids} byEvent={byEvent} label={ROLE_LABEL[i.role].toLowerCase()} /> : null}
    </article>
  );
}

function ToolCard({ i, result, byEvent, highlighted }: { i: ConvItem; result: ConvItem | undefined; byEvent: Map<string, ConvEvent>; highlighted: boolean }) {
  const name = i.role === 'subagent' ? `Subagente${i.tool_name ? ` (${i.tool_name})` : ''}` : i.tool_name || 'ferramenta sem nome';
  const decidedBy = i.decision_source ? DECIDED_AT[i.decision_source as ConvSource] : '';
  return (
    <details
      id={evtId(i.id)}
      tabIndex={-1}
      className={`conv-tool${i.decision === 'deny' ? ' conv-tool-denied' : ''}${highlighted ? ' conv-focus' : ''}`}
      open={highlighted || i.decision === 'deny' || i.decision === 'would_deny' || undefined}
    >
      <summary className="conv-tool-summary">
        <span className="conv-tool-name">
          {ROLE_LABEL[i.role]} · <Mono>{name}</Mono>
          {i.mcp_server && !i.tool_name.startsWith(`mcp__${i.mcp_server}__`) ? (
            <span className="muted">
              {' '}
              em <Mono>{i.mcp_server}</Mono>
            </span>
          ) : null}
        </span>
        <span className="conv-badges">
          <DecisionBadge e={i} />
          {i.redactions.length || result?.redactions.length ? <Badge tone="warning">com máscara</Badge> : null}
          <Sources sources={i.sources} />
        </span>
      </summary>
      <div className="conv-tool-body">
        {i.decision ? (
          <p className="muted small">
            Decisão da política: {DECISION_BADGE[i.decision].label.toLowerCase()}
            {decidedBy ? `, ${decidedBy}` : ''}
            {i.decision_state ? `. Efeito: ${(FORWARD_LABEL[i.decision_state as ForwardState] ?? i.decision_state).toLowerCase()}` : ''}.
          </p>
        ) : null}
        {i.tool_identity ? (
          <p className="muted small">
            identidade <Mono>{i.tool_identity}</Mono>
          </p>
        ) : null}
        <h3 className="conv-h3">{i.role === 'subagent' ? 'Tarefa' : 'Argumentos'}</h3>
        <Content e={i} />
        <InjectionNote i={i} byEvent={byEvent} />
        <Meta e={i} />
        {i.args_changed ? (
          <p className="conv-note">Duas fontes viram argumentos diferentes para esta mesma chamada (o cliente os normalizou). As versões estão nos eventos de origem.</p>
        ) : null}
        <OriginEvents ids={i.event_ids} byEvent={byEvent} label={`chamada ${name}`} />
        <h3 className="conv-h3">Resultado</h3>
        {result ? (
          <div id={evtId(result.id)} tabIndex={-1}>
            <p className="conv-result-head">
              <Sources sources={result.sources} />
            </p>
            <Content e={result} />
            <InjectionNote i={result} byEvent={byEvent} />
            <Meta e={result} />
            <OriginEvents ids={result.event_ids} byEvent={byEvent} label={`resultado de ${name}`} />
          </div>
        ) : (
          <p className="conv-note">Nenhum resultado relatado para esta chamada.</p>
        )}
      </div>
    </details>
  );
}

// ----------------------------------------------------------------------------- árvore

function eventsSearchHref(deviceId: string, feed: string, column: string, value: string): string {
  const p = new URLSearchParams({ device_id: deviceId, feed, run: '1' });
  p.append('f', `${column}~eq~${value}`);
  return `/investigation?${p.toString()}`;
}

function MissingProcesses({ t }: { t: SessionTree }) {
  const p = t.processes;
  if (!p || (p.state !== 'missing' && p.state !== 'no_guid')) return null;
  return (
    <section className="conv-missing" aria-labelledby="conv-missing-title">
      <h2 id="conv-missing-title" className="ai-section-title">
        Processos fora do data lake
      </h2>
      <p>
        {p.state === 'missing'
          ? 'A conversa está aqui, mas o processo do agente de IA não está no data lake: a sessão é anterior ao sensor, está fora da retenção ou chegou sem a telemetria de processos do host. Por isso as chamadas aparecem sem os processos filhos, os arquivos e a rede.'
          : 'O produtor não informou um processo válido do agente de IA: os processos filhos não podem ser ligados às chamadas.'}
      </p>
      {p.process_guid || p.instance ? (
        <>
          <p className="muted small">Para procurar por outro caminho:</p>
          <ul className="conv-pivots">
            {p.process_guid ? (
              <li>
                <Link to={eventsSearchHref(p.device_id, 'process_events', 'process_guid', p.process_guid)}>
                  Procurar o processo na busca de eventos
                </Link>{' '}
                <span className="muted small">
                  pelo <Mono>process_guid</Mono> {p.process_guid}
                </span>
              </li>
            ) : null}
            {p.process_guid ? (
              <li>
                <Link to={eventsSearchHref(p.device_id, 'process_events', 'parent_guid', p.process_guid)}>Procurar os processos filhos</Link>{' '}
                <span className="muted small">
                  pelo <Mono>parent_guid</Mono>
                </span>
              </li>
            ) : null}
            {p.instance ? (
              <li>
                <Link to={eventsSearchHref(p.device_id, 'exec_ai_tool_calls', 'instance', p.instance)}>Chamadas da mesma instância na governança</Link>{' '}
                <span className="muted small">
                  instância <Mono>{p.instance}</Mono>
                </span>
              </li>
            ) : null}
            {p.instance ? (
              <li>
                <Link to={eventsSearchHref(p.device_id, 'net_ai_attribution', 'instance', p.instance)}>Rede atribuída à instância</Link>
              </li>
            ) : null}
          </ul>
        </>
      ) : null}
    </section>
  );
}

function TreeTab({ sessionKey, s, onGo }: { sessionKey: string; s: SessionSummary; onGo: (ev: string) => void }) {
  const state = useAsync((signal) => conversationsApi.tree(sessionKey, signal), [sessionKey]);
  return (
    <Loadable state={state} skeleton="lines">
      {(t) => {
        if (!t.available) return <LakeDown what="a árvore de chamadas" />;
        // o primeiro vínculo não provado é o do processo do agente: o quadro acima já o explica
        const gaps = t.processes && (t.processes.state === 'missing' || t.processes.state === 'no_guid') ? t.gaps.slice(1) : t.gaps;
        return (
          <>
            <p className="muted small">
              Agente → turno → chamada de ferramenta → subagente → processo filho → arquivo e rede. Cada vínculo diz de onde vem e quanto se
              pode confiar nele.
            </p>
            <MissingProcesses t={t} />
            <ul className="conv-tree" aria-label="Árvore de chamadas da sessão">
              <TreeItem node={t.root} s={s} onGo={onGo} />
            </ul>
            {gaps.length ? (
              <Card title="Vínculos não provados" flush>
                <ul className="ai-card-pad conv-gaps">
                  {gaps.map((g) => (
                    <li key={g}>{g}</li>
                  ))}
                </ul>
              </Card>
            ) : null}
          </>
        );
      }}
    </Loadable>
  );
}

function TreeItem({ node, s, onGo }: { node: TreeNode; s: SessionSummary; onGo: (ev: string) => void }) {
  const browser = s.device_id.startsWith('browser:');
  return (
    <li className={`conv-node conv-node-${node.kind}`}>
      <div className="conv-node-box">
        <span className="conv-node-kind">{NODE_KIND_LABEL[node.kind]}</span>
        <span className="conv-node-label">{node.kind === 'file' || node.kind === 'network' ? <Mono>{node.label}</Mono> : node.label}</span>
        {node.detail ? <span className="conv-node-detail">{node.detail}</span> : null}
        <span className="conv-badges">
          {node.link !== 'conversation' ? <Badge tone={LINK_BADGE_TONE[node.link]}>vínculo: {LINK_TEXT[node.link]}</Badge> : null}
          {node.kind === 'tool_call' || node.kind === 'subagent' ? <DecisionBadge e={node} /> : null}
          {node.sources?.length ? <Sources sources={node.sources} /> : null}
        </span>
        <span className="conv-node-actions">
          {node.ts ? <Time value={node.ts} /> : null}
          {node.event_id ? (
            <Button size="sm" variant="ghost" onClick={() => onGo(node.event_id!)}>
              Ir à conversa
            </Button>
          ) : null}
          {node.kind === 'process' && node.process_guid && !browser ? (
            <Link className="btn btn-small" to={processTreeHref(s.device_id, { guid: node.process_guid, at: node.ts })}>
              Árvore do processo
            </Link>
          ) : null}
        </span>
      </div>
      {node.children.length ? (
        <ul>
          {node.children.map((c) => (
            <TreeItem key={c.id} node={c} s={s} onGo={onGo} />
          ))}
        </ul>
      ) : null}
    </li>
  );
}

// ----------------------------------------------------------------------------- linha do tempo e risco

type TimelineRow = { kind: 'item'; at: string; item: ConvItem } | { kind: 'milestone'; at: string; m: ConvMilestone };

function TimelineTab({ data, onGo }: { data: SessionDetail; onGo: (ev: string) => void }) {
  const rows: TimelineRow[] = [
    ...data.items.map((item) => ({ kind: 'item' as const, at: item.ts, item })),
    ...data.milestones.map((m) => ({ kind: 'milestone' as const, at: m.ts, m })),
  ].sort((a, b) => a.at.localeCompare(b.at));
  return (
    <ol className="ai-timeline conv-timeline" aria-label="Linha do tempo da sessão">
      {rows.map((row, k) => {
        if (row.kind === 'milestone') {
          const reason = milestoneReason(row.m.content);
          return (
            <li key={row.m.event_id} className="ai-tl-item conv-tl-milestone">
              <span className="ai-tl-mark" aria-hidden="true">
                {row.m.kind === 'session_start' ? '▶' : '■'}
              </span>
              <div>
                <span className="ai-tl-name">{MILESTONE_LABEL[row.m.kind]}</span>{' '}
                <span className="muted small">
                  <Time value={row.m.ts} />
                  {reason ? ` · ${reason}` : ''} · {SOURCE_SHORT[row.m.source]}
                </span>
              </div>
            </li>
          );
        }
        const e = row.item;
        const marks = [
          ...(e.redactions.length ? [`máscara ${countsText(e.redactions)}`] : []),
          ...(e.injection?.length ? ['indício de injeção'] : []),
          ...(e.late_mask ? ['mascarado pela plataforma'] : []),
          ...lossMarks(e),
        ];
        return (
          <li key={e.id} className={`ai-tl-item${e.decision === 'deny' || e.late_mask ? ' ai-tl-removed' : marks.length ? ' ai-tl-changed' : ''}`}>
            <span className="ai-tl-mark" aria-hidden="true">
              {k + 1}
            </span>
            <div>
              <span className="ai-tl-name">
                {ROLE_LABEL[e.role]}
                {e.tool_name ? ` · ${e.tool_name}` : ''}
              </span>{' '}
              <span className="muted small">
                <Time value={e.ts} />
              </span>{' '}
              {e.role === 'tool_call' || e.role === 'subagent' ? <DecisionBadge e={e} /> : null} <Sources sources={e.sources} />
              {marks.length ? <div className="small">{marks.join(' · ')}</div> : null}
              <Button size="sm" variant="ghost" onClick={() => onGo(e.id)} aria-label={`Ir à conversa: ${ROLE_LABEL[e.role]} ${k + 1}`}>
                Ir à conversa
              </Button>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function RiskTab({ data, onGo }: { data: SessionDetail; onGo: (ev: string) => void }) {
  if (data.risk.length === 0) return <p className="muted">Nenhum sinal de risco nesta sessão.</p>;
  return (
    <ul className="conv-risk" aria-label="Sinais de risco da sessão">
      {data.risk.map((r) => (
        <li key={r.signal} className="conv-risk-item">
          <div>
            <Badge tone={RISK_TONE[r.signal]}>{RISK_LABEL[r.signal]}</Badge> <strong>{r.count}</strong>
            <p className="muted small">{RISK_HINT[r.signal]}</p>
          </div>
          <ul className="conv-risk-links">
            {r.event_ids.slice(0, 10).map((id) => {
              const e = itemOf(data, id);
              return (
                <li key={id}>
                  <Button size="sm" onClick={() => onGo(id)}>
                    Ir ao turno: {e ? `${ROLE_LABEL[e.role]}${e.tool_name ? ` ${e.tool_name}` : ''} às ${hhmm(e.ts)}` : id.slice(0, 8)}
                  </Button>
                </li>
              );
            })}
          </ul>
        </li>
      ))}
    </ul>
  );
}
