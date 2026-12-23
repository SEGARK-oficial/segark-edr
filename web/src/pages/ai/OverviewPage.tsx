import type { ReactNode } from 'react';
import { Link, useSearchParams } from 'react-router';
import { aiOverviewApi, type AgentRisk, type AiOverview, type OverviewAgent, type PendingWork } from '../../api/aiOverview';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { Icon } from '../../components/icons';
import { Badge, Button, Card, EmptyState, Loadable, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePolling } from '../../hooks/usePolling';
import { aiHref } from '../../lib/aiRoutes';
import { ageText, formatNumber, plural } from '../../lib/format';
import { conversationsHref } from '../../lib/routes';
import { AiPage } from './AiPage';
import { RISK_LABEL, RISK_TONE } from './aiLabels';

/**
 * Visão geral (contrato C4). Composição escolhida: uma fila de trabalho em lista no topo e, abaixo, os agentes com o
 * motivo do risco escrito na linha; a alternativa (um cartão por área com o total) mostra tamanho, não o que fazer.
 * Cada número abre a lista que ele conta; `null` é "não medido". Sem série de tendência: ela não muda a próxima ação.
 */

const DAYS = [1, 7, 30];
const AREA_LABEL: Record<string, string> = {
  pending: 'pendências',
  agents: 'agentes',
  coverage: 'cobertura',
  changes: 'mudanças',
  sessions: 'sessões',
};
const POLL_MS = 60_000;
/** Resposta mais velha que isto é anunciada como antiga. */
const OLD_MS = 15 * 60_000;

export function OverviewPage() {
  const [params, setParams] = useSearchParams();
  const days = DAYS.includes(Number(params.get('days'))) ? Number(params.get('days')) : 7;
  const page = useAsync((signal) => aiOverviewApi.get(days, signal), [days]);
  usePolling(page.reload, POLL_MS);
  return (
    <AiPage
      current={aiHref()}
      title="Governança de IA"
      actions={
        <>
          <Segmented
            legend="Período"
            value={String(days)}
            onChange={(v) => setParams(v === '7' ? {} : { days: v }, { replace: true })}
            options={DAYS.map((d) => ({ value: String(d), label: d === 1 ? '24 horas' : `${d} dias` }))}
          />
          <Button size="sm" icon="refresh" loading={page.loading && page.data !== undefined} onClick={page.reload}>
            Atualizar
          </Button>
        </>
      }
    >
      <Loadable state={page} skeleton="table" loadingText="Carregando a visão geral…">
        {(d) => <Overview d={d} days={days} onRetry={page.reload} />}
      </Loadable>
    </AiPage>
  );
}

const sum = (v: (number | null | undefined)[]) => v.reduce<number>((a, b) => a + (b ?? 0), 0);

/** Nada medido como presente e nada na fila: ainda não chegou IA nenhuma (e não "está tudo bem"). */
function firstUse(d: AiOverview): boolean {
  if (!d.available || d.unavailable.length) return false;
  return (
    d.agents?.total === 0 &&
    d.coverage?.hosts_with_ai === 0 &&
    d.sessions?.total === 0 &&
    sum([d.changes?.added, d.changes?.changed, d.changes?.removed]) === 0 &&
    QUEUE.every((q) => !d.pending?.[q.key])
  );
}

function Overview({ d, days, onRetry }: { d: AiOverview; days: number; onRetry: () => void }) {
  const missing = d.unavailable.map((a) => AREA_LABEL[a] ?? a);
  const old = Date.now() - Date.parse(d.generated_at) > OLD_MS;
  if (firstUse(d)) return <FirstUse d={d} />;
  return (
    <div className="ai-overview">
      {!d.available || missing.length ? (
        <p className="state state-warning" role="status">
          {missing.length ? <>Sem leitura agora: {missing.join(', ')}. O resto da página está completo.</> : 'O Data Lake está indisponível agora: o que depende dele aparece como “não medido”.'}{' '}
          <Button size="sm" onClick={onRetry}>
            Tentar de novo
          </Button>
        </p>
      ) : null}
      {old ? (
        <p className="state state-warning" role="status">
          Estes números são de <Time value={d.generated_at} />.
        </p>
      ) : null}
      <Queue p={d.pending} />
      <Agents a={d.agents} days={days} />
      <div className="ai-facts-row">
        <Coverage c={d.coverage} days={days} />
        <Changes c={d.changes} days={days} />
        <Sessions s={d.sessions} days={days} />
      </div>
      <p className="muted small">
        Calculado em <Time value={d.generated_at} />.
      </p>
    </div>
  );
}

// ----------------------------------------------------------------------------- fila

type QueueKey = Exclude<keyof PendingWork, 'oldest_at'>;
/** Na ordem de quem não pode esperar: a chamada retida vence, a contenção protege, o resto é revisão. */
const QUEUE: { key: QueueKey; one: string; many: string; why: string; to: string; urgent?: boolean }[] = [
  { key: 'approvals', one: 'chamada retida', many: 'chamadas retidas', why: 'O agente de IA está parado esperando aprovar ou recusar, e o prazo corre.', to: aiHref('aprovacoes'), urgent: true },
  { key: 'containments_to_authorize', one: 'contenção a autorizar', many: 'contenções a autorizar', why: 'A simulação está pronta; falta outro operador autorizar.', to: aiHref('contencoes', { state: 'awaiting_approval' }), urgent: true },
  { key: 'responses_open', one: 'resposta coordenada em aberto', many: 'respostas coordenadas em aberto', why: 'Há etapa por autorizar, executar ou confirmar.', to: aiHref('coordenada', { open: '1' }) },
  { key: 'exceptions', one: 'exceção de execução a decidir', many: 'exceções de execução a decidir', why: 'Um pedido de exceção temporária espera a segunda pessoa.', to: aiHref('excecoes', { estado: 'pending' }) },
  { key: 'profile_proposals', one: 'perfil de execução proposto', many: 'perfis de execução propostos', why: 'O aprendizado propôs mudar a política; falta revisar e publicar.', to: aiHref('execucao') },
  { key: 'reassessments', one: 'ativo a reavaliar', many: 'ativos a reavaliar', why: 'Um ativo já aceito mudou, e a aprovação dele foi suspensa.', to: aiHref('cadeia', { status: 'open' }) },
];

function Queue({ p }: { p: PendingWork | null }) {
  const waiting = QUEUE.filter((q) => (p?.[q.key] ?? 0) > 0);
  const unknown = QUEUE.filter((q) => p?.[q.key] === null || p?.[q.key] === undefined);
  return (
    <Card
      title="Exige ação agora"
      actions={
        waiting.length && p?.oldest_at ? (
          <span className="muted small">
            A mais antiga espera há {ageText(p.oldest_at)}, desde <Time value={p.oldest_at} />
          </span>
        ) : null
      }
      flush
    >
      {waiting.length ? (
        <ul className="ai-queue">
          {waiting.map((q) => (
            <li key={q.key}>
              <Link to={q.to} className={q.urgent ? 'is-urgent' : undefined}>
                <span className="ai-queue-value">{formatNumber(p![q.key])}</span>
                <span className="ai-queue-text">
                  <strong>{p![q.key] === 1 ? q.one : q.many}</strong>
                  <span>{q.why}</span>
                </span>
                <Icon name="chevronRight" size={16} />
              </Link>
            </li>
          ))}
        </ul>
      ) : unknown.length < QUEUE.length ? (
        <p className="ai-queue-clear">
          <Icon name="success" size={16} /> {unknown.length ? 'Nada à espera no que foi medido.' : 'Nada espera por você na governança de IA.'}
        </p>
      ) : null}
      {unknown.length ? <p className="ai-card-pad muted small">Não medido agora: {unknown.map((q) => q.many).join(', ')}.</p> : null}
    </Card>
  );
}

// ----------------------------------------------------------------------------- agentes

const RISKS: AgentRisk[] = ['high', 'medium', 'low', 'none'];

/** O motivo em palavras e a lista que o prova. */
function reason(a: OverviewAgent, r: { code: string; count: number }, days: number): { text: string; to: string | null } {
  const sessions = (risk: string) => conversationsHref({ client: a.key, risk, days: days === 7 ? null : String(days) });
  switch (r.code) {
    case 'denied_calls':
      return { text: plural(r.count, 'sessão com chamada negada', 'sessões com chamada negada'), to: sessions('denied') };
    case 'destructive_calls':
      return { text: plural(r.count, 'sessão com ação destrutiva', 'sessões com ação destrutiva'), to: sessions('destructive') };
    case 'sensitive_data':
      return { text: plural(r.count, 'sessão com dado sensível', 'sessões com dado sensível'), to: sessions('sensitive') };
    case 'injection_signals':
      return { text: plural(r.count, 'sessão com indício de injeção', 'sessões com indício de injeção'), to: sessions('injection_signals') };
    case 'high_risk_assets':
      return { text: plural(r.count, 'ativo de alto risco', 'ativos de alto risco'), to: aiHref('ativos', { risk: 'high', client: a.key }) };
    case 'detections':
      return { text: plural(r.count, 'detecção', 'detecções'), to: aiHref('contencoes') };
    default:
      return { text: `${r.code}: ${formatNumber(r.count)}`, to: null };
  }
}

function Agents({ a, days }: { a: AiOverview['agents']; days: number }) {
  if (!a || a.total === null) return <Card title="Agentes por risco"><p className="muted">Não medido agora.</p></Card>;
  const split = RISKS.filter((r) => (a.by_risk?.[r] ?? 0) > 0).map((r) => `${formatNumber(a.by_risk![r])} ${r === 'none' ? 'sem sinal' : `de risco ${RISK_LABEL[r].toLowerCase()}`}`);
  return (
    <Card
      title="Agentes por risco"
      subtitle={
        a.total === 0
          ? undefined
          : [`${plural(a.total, 'agente em uso', 'agentes em uso')}${split.length ? `: ${split.join(', ')}` : ''}`, a.new ? plural(a.new, 'novo no período', 'novos no período') : null, a.items.length < a.total ? `abaixo, os ${a.items.length} de maior risco` : null].filter(Boolean).join(' · ')
      }
      flush
    >
      {a.items.length === 0 ? (
        <p className="ai-card-pad muted">Nenhum agente de IA em uso no período.</p>
      ) : (
        <div className="table-wrap">
          <CardTable className="table ai-agents">
            <caption className="sr-only">Agentes de IA, do maior risco para o menor, com o motivo</caption>
            <thead>
              <tr>
                <th scope="col">Agente</th>
                <th scope="col">Risco</th>
                <th scope="col">Por quê</th>
                <th scope="col" className="num">Sessões</th>
                <th scope="col" className="num">Hosts</th>
                <th scope="col" className="num">Usuários</th>
                <th scope="col">Visto</th>
              </tr>
            </thead>
            <tbody>
              {a.items.map((i) => (
                <tr key={i.key}>
                  <td className="cell-main">{i.name}</td>
                  <td>{i.risk === 'none' ? <span className="muted">Sem sinal</span> : <Badge tone={RISK_TONE[i.risk]}>{RISK_LABEL[i.risk]}</Badge>}</td>
                  <td className="cell-stack">
                    {i.reasons.length ? (
                      <ul className="ai-reasons">
                        {i.reasons.map((r) => {
                          const x = reason(i, r, days);
                          return <li key={r.code}>{x.to ? <Link to={x.to}>{x.text}</Link> : x.text}</li>;
                        })}
                      </ul>
                    ) : (
                      <span className="muted">nenhum motivo no período</span>
                    )}
                  </td>
                  <td className="num">
                    {i.sessions === null ? <NotMeasured /> : i.sessions === 0 ? '0' : (
                      <Link to={conversationsHref({ client: i.key, days: days === 7 ? null : String(days) })} aria-label={`${plural(i.sessions, 'sessão', 'sessões')} de ${i.name}`}>
                        {formatNumber(i.sessions)}
                      </Link>
                    )}
                  </td>
                  <td className="num">{i.hosts === null ? <NotMeasured /> : formatNumber(i.hosts)}</td>
                  <td className="num">{i.users === null ? <NotMeasured /> : formatNumber(i.users)}</td>
                  <td><Time value={i.last_seen} /></td>
                </tr>
              ))}
            </tbody>
          </CardTable>
        </div>
      )}
    </Card>
  );
}

// ----------------------------------------------------------------------------- cobertura, mudanças e sessões

const NotMeasured = () => <span className="muted">não medido</span>;

interface Fact {
  label: string;
  value: number | null | undefined;
  to: string;
  tone?: 'danger' | 'warning';
  hint?: string;
}

function Facts({ title, items, foot }: { title: string; items: Fact[]; foot?: ReactNode }) {
  return (
    <Card title={title}>
      <dl className="ai-facts">
        {items.map((f) => (
          <div key={f.label}>
            <dt>
              {f.label}
              {f.hint ? <span className="cell-sub">{f.hint}</span> : null}
            </dt>
            <dd className={f.tone && f.value ? `tone-${f.tone}` : undefined}>
              {f.value === null || f.value === undefined ? (
                <NotMeasured />
              ) : (
                <Link to={f.to} aria-label={`${f.label}: ${formatNumber(f.value)}`}>
                  {formatNumber(f.value)}
                </Link>
              )}
            </dd>
          </div>
        ))}
      </dl>
      {foot}
    </Card>
  );
}

function Coverage({ c, days }: { c: AiOverview['coverage']; days: number }) {
  const window = days === 7 ? null : String(days);
  const hosts = (state?: string) => aiHref('cobertura', { state, days: window });
  const silent = c && c.hosts_total !== null && c.hosts_reporting !== null ? c.hosts_total - c.hosts_reporting : null;
  return (
    <Facts
      title="Cobertura"
      items={[
        { label: 'Hosts governados', hint: 'relatam e aplicam a política de ferramentas', value: c?.hosts_governed, to: hosts('governed') },
        { label: 'Hosts só observados', hint: 'relatam, mas nada é bloqueado neles', value: c?.hosts_observed_only, to: hosts('observed_only'), tone: 'warning' },
        { label: 'Hosts sem cobertura', hint: 'não relatam nada de IA', value: silent, to: hosts('not_reporting'), tone: 'warning' },
        { label: 'Navegadores sem cobertura', value: c?.browsers_uncovered, to: aiHref('coberturaNavegador'), tone: 'warning' },
        { label: 'Fontes com leitura incompleta', value: c?.sources_incomplete, to: aiHref('saude'), tone: 'warning' },
      ]}
    />
  );
}

function Changes({ c, days }: { c: AiOverview['changes']; days: number }) {
  const to = (extra: Record<string, string>) => aiHref('mudancas', { days: String(days), ...extra });
  return (
    <Facts
      title="Mudanças no período"
      items={[
        { label: 'Mudanças de alto risco', value: c?.high_risk, to: to({ risk: 'high' }), tone: 'danger' },
        { label: 'Ativos que apareceram', value: c?.added, to: to({ change: 'added' }) },
        { label: 'Ativos que mudaram', value: c?.changed, to: to({ change: 'changed' }) },
        { label: 'Ativos removidos', value: c?.removed, to: to({ change: 'removed' }) },
      ]}
    />
  );
}

function Sessions({ s, days }: { s: AiOverview['sessions']; days: number }) {
  const to = (risk?: string) => conversationsHref({ risk, days: days === 7 ? null : String(days) });
  const place: Fact[] = [
    { label: 'Sessões de IA', value: s?.total, to: to() },
    { label: 'Com chamada negada', value: s?.denied, to: to('denied'), tone: 'danger' },
    { label: 'Com ação destrutiva', value: s?.destructive, to: to('destructive'), tone: 'danger' },
    { label: 'Com dado sensível', value: s?.sensitive, to: to('sensitive'), tone: 'warning' },
  ];
  return <Facts title="Sessões no período" items={place} />;
}

// ----------------------------------------------------------------------------- primeiro uso

function FirstUse({ d }: { d: AiOverview }) {
  const { can } = useAuth();
  const steps: { title: string; text: string; to: string; label: string; admin?: boolean }[] = [
    { title: 'Agentes atualizados nos hosts', text: 'As conversas chegam pelo próprio agente, no Linux e no Windows; o inventário contínuo, pelo agente Linux.', to: '/install', label: 'Instalar agentes', admin: true },
    { title: 'Política de ferramentas', text: 'Comece em auditoria: registra o que seria negado, sem bloquear.', to: aiHref('ferramentas'), label: 'Abrir a política' },
    { title: 'Extensão do navegador', text: 'Sem ela, o uso de IA na web não aparece.', to: aiHref('distribuicao'), label: 'Ver a distribuição' },
    { title: 'Conectores dos provedores', text: 'Trazem as identidades e os agentes criados fora dos hosts.', to: aiHref('conectores'), label: 'Ver os conectores' },
  ];
  return (
    <EmptyState title="Nenhuma IA vista ainda" icon="cpu">
      <p>
        {d.coverage?.hosts_total ? `${plural(d.coverage.hosts_total, 'host inscrito', 'hosts inscritos')}, ${formatNumber(d.coverage.hosts_reporting)} relatando IA. ` : ''}
        Isto é ausência de dados, não prova de que ninguém usa IA. Para começar a ver:
      </p>
      <ol className="ai-start">
        {steps
          .filter((s) => !s.admin || can('admin'))
          .map((s) => (
            <li key={s.title}>
              <strong>{s.title}.</strong> {s.text} <Link to={s.to}>{s.label}</Link>
            </li>
          ))}
      </ol>
    </EmptyState>
  );
}
