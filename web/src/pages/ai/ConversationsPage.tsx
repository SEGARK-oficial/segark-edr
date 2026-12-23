import { useId, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router';
import { conversationsApi, type ConvSource, type RiskSignal, type SearchResult, type SessionSummary } from '../../api/aiConversations';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { FilterTiles } from '../../components/FilterTiles';
import { Icon } from '../../components/icons';
import { Badge, Button, Field, InlineError, Loadable, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber, plural } from '../../lib/format';
import { AI_SESSIONS } from '../../lib/aiRoutes';
import { aiHref, conversationHref } from '../../lib/routes';
import { AiPage, AiTabs } from './AiPage';
import { LakeDown } from './LakeDown';
import {
  ATTENTION_SIGNALS,
  CAPTURE_LABEL,
  JUSTIFICATION_MAX,
  RISK_HINT,
  RISK_LABEL,
  RISK_ORDER,
  RISK_TONE,
  ROLE_LABEL,
  SOURCE_LABEL,
  clientName,
  justificationError,
  sourcesText,
  splitMasks,
  totalCount,
} from './conversationLabels';
import { LiveAnnouncer } from './LiveAnnouncer';
import './ai.css';
import './conversations.css';

/**
 * Sessões de IA (contrato `docs/features/investigacao-conversas-ia.md`): a lista das conversas com IA relatadas pelo
 * agente e pela extensão do navegador, com colunas de volume, sinais de risco e filtros na URL; a busca no conteúdo
 * (permissão própria e justificativa); e a privacidade (política de captura, retenção, quem pode ver o conteúdo,
 * quem viu, exclusão por titular).
 */

export function ConversationsPage() {
  return (
    <AiPage current={AI_SESSIONS} title="Sessões de IA">
      <AiTabs
        label="Seções das sessões de IA"
        tabs={[
          { key: 'sessoes', label: 'Sessões' },
          { key: 'busca', label: 'Busca no conteúdo' },
        ]}
      >
        {(tab) => (tab === 'sessoes' ? <SessionsTab /> : <SearchTab />)}
      </AiTabs>
    </AiPage>
  );
}

// ----------------------------------------------------------------------------- sessões

const DAYS = [1, 7, 30, 90];
const SOURCES: ConvSource[] = ['hook', 'transcript', 'gateway', 'extension'];
const TEXT_FILTERS = [
  { key: 'user', label: 'Usuário', main: true },
  { key: 'host', label: 'Host', main: true },
  { key: 'client', label: 'Cliente de IA', main: false },
  { key: 'project', label: 'Projeto', main: false },
  { key: 'tool', label: 'Ferramenta', main: false },
] as const;
type TextKey = (typeof TEXT_FILTERS)[number]['key'];
/** Os cartões que filtram a lista (padrão: o número é o tamanho da lista que abre). */
const TILE_SIGNALS: RiskSignal[] = ['denied', 'destructive', 'injection_signals', 'sensitive'];

function SessionsTab() {
  const [params, setParams] = useSearchParams();
  const set = (changes: Record<string, string | null>, replace = true) => {
    const next = new URLSearchParams(params);
    if (!('cursor' in changes)) next.delete('cursor');
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v);
      else next.delete(k);
    }
    setParams(next, { replace });
  };
  const days = DAYS.includes(Number(params.get('days'))) ? Number(params.get('days')) : 7;
  const source = SOURCES.find((s) => s === params.get('source')) ?? '';
  const risk = RISK_ORDER.find((r) => r === params.get('risk')) ?? null;
  const text = Object.fromEntries(TEXT_FILTERS.map((f) => [f.key, params.get(f.key) ?? ''])) as Record<TextKey, string>;
  const cursor = params.get('cursor') ?? undefined;
  const base = { days, source: source || undefined, ...Object.fromEntries(Object.entries(text).filter(([, v]) => v)) };
  const key = JSON.stringify(base);
  const page = useAsync((signal) => conversationsApi.sessions({ ...base, risk: risk ?? undefined, cursor, limit: 50 }, signal), [key, risk, cursor]);
  // a plataforma anterior não manda os totais: sem o filtro de sinal, os cartões contam a mesma lista que abrem
  const counted = page.data?.counts ?? null;
  const all = useAsync((signal) => conversationsApi.sessions({ ...base, limit: 200 }, signal), [key], {
    enabled: page.data !== undefined && page.data.available && !counted,
  });
  const count = (s: RiskSignal) =>
    counted ? (counted[s] ?? undefined) : all.data?.available ? all.data.items.filter((i) => i.signals.includes(s)).length : undefined;
  const chips: { key: string; label: string }[] = [
    ...(risk ? [{ key: 'risk', label: RISK_LABEL[risk] }] : []),
    ...TEXT_FILTERS.filter((f) => text[f.key]).map((f) => ({ key: f.key, label: `${f.label}: ${f.key === 'client' ? clientName(text[f.key]) : text[f.key]}` })),
    ...(source ? [{ key: 'source', label: `Origem: ${SOURCE_LABEL[source]}` }] : []),
  ];
  const clear = () => setParams(days === 7 ? {} : { days: String(days) }, { replace: true });
  return (
    <>
      <FilterTiles
        label="Sinais que pedem atenção: filtram a lista"
        value={risk && TILE_SIGNALS.includes(risk) ? risk : null}
        onChange={(next) => set({ risk: next })}
        tiles={TILE_SIGNALS.map((s) => ({
          key: s,
          label: RISK_LABEL[s],
          count: count(s),
          tone: RISK_TONE[s],
          hint: !counted && all.data?.next ? 'nas 200 sessões mais recentes' : undefined,
        }))}
      />
      <SessionFilters text={text} days={days} source={source} risk={risk} set={set} />
      {chips.length ? (
        <ul className="conv-active" aria-label="Filtros ativos">
          {chips.map((c) => (
            <li key={c.key} className="ai-chip">
              {c.label}
              <button type="button" className="btn-icon" aria-label={`Remover o filtro ${c.label}`} onClick={() => set({ [c.key]: null })}>
                <Icon name="close" size={12} />
              </button>
            </li>
          ))}
          <li>
            <Button size="sm" variant="ghost" onClick={clear}>
              Limpar filtros
            </Button>
          </li>
        </ul>
      ) : null}
      <Loadable state={page} skeleton="table">
        {(d) =>
          !d.available ? (
            <LakeDown what="a lista das sessões" />
          ) : (
            <>
              <p className="ai-summary" role="status">
                {d.total != null ? plural(d.total, 'sessão', 'sessões') : `${plural(d.items.length, 'sessão', 'sessões')}${d.next ? ' nesta página' : ''}`}{' '}
                {d.days === 1 ? 'no último dia' : `nos últimos ${d.days} dias`}
                {chips.length ? ' com estes filtros' : ''}
              </p>
              {d.items.length === 0 ? (
                <div className="empty-state compact state-empty">
                  <div className="state-body">
                    {chips.length ? (
                      'Nenhuma sessão com estes filtros.'
                    ) : (
                      <>
                        Nenhuma sessão de IA relatada no período. Sem sessões não quer dizer sem uso: confira a{' '}
                        <Link to={aiHref('cobertura')}>cobertura</Link> e a <Link to={aiHref('captura')}>política de captura</Link>.
                      </>
                    )}
                  </div>
                </div>
              ) : (
                <SessionTable items={d.items} />
              )}
              {cursor || d.next ? (
                <nav className="pager" aria-label="Paginação">
                  {cursor ? (
                    <Button size="sm" onClick={() => set({ cursor: null }, false)}>
                      Voltar às mais recentes
                    </Button>
                  ) : null}
                  <Button size="sm" disabled={!d.next} onClick={() => set({ cursor: d.next }, false)}>
                    Próxima página
                  </Button>
                </nav>
              ) : null}
            </>
          )
        }
      </Loadable>
    </>
  );
}

/**
 * Os filtros: usuário, host, período e sinal à mostra; o resto recolhido. Em tela estreita todos ficam atrás do botão,
 * para a lista vir primeiro.
 */
function SessionFilters({
  text,
  days,
  source,
  risk,
  set,
}: {
  text: Record<TextKey, string>;
  days: number;
  source: ConvSource | '';
  risk: RiskSignal | null;
  set: (changes: Record<string, string | null>) => void;
}) {
  const [draft, setDraft] = useState(text);
  // um filtro removido por fora (selo, voltar do navegador) volta ao campo, sem remontar o formulário e perder o foco
  const current = TEXT_FILTERS.map((f) => text[f.key]).join('\n');
  const [seen, setSeen] = useState(current);
  if (current !== seen) {
    setSeen(current);
    setDraft(text);
  }
  const [more, setMore] = useState(Boolean(source || text.client || text.project || text.tool));
  const id = useId();
  const apply = (e: FormEvent) => {
    e.preventDefault();
    set(Object.fromEntries(TEXT_FILTERS.map((f) => [f.key, draft[f.key].trim() || null])));
  };
  const field = (f: (typeof TEXT_FILTERS)[number]) => (
    <label key={f.key} className="conv-filter">
      {f.label}
      <input type="text" name={f.key} value={draft[f.key]} onChange={(e) => setDraft({ ...draft, [f.key]: e.target.value })} maxLength={128} autoComplete="off" />
    </label>
  );
  return (
    <form className={`conv-filters${more ? ' is-open' : ''}`} role="search" aria-label="Filtros das sessões" onSubmit={apply}>
      <div className="conv-filters-main">
        {TEXT_FILTERS.filter((f) => f.main).map(field)}
        <label className="conv-filter">
          Período
          <select value={days} onChange={(e) => set({ days: e.target.value === '7' ? null : e.target.value })}>
            {DAYS.map((d) => (
              <option key={d} value={d}>
                {d === 1 ? 'Último dia' : `Últimos ${d} dias`}
              </option>
            ))}
          </select>
        </label>
        <label className="conv-filter">
          Sinal
          <select value={risk ?? ''} onChange={(e) => set({ risk: e.target.value || null })}>
            <option value="">Todos</option>
            {RISK_ORDER.map((r) => (
              <option key={r} value={r}>
                {RISK_LABEL[r]}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="conv-filters-more" id={id} hidden={!more}>
        {TEXT_FILTERS.filter((f) => !f.main).map(field)}
        <label className="conv-filter">
          Origem
          <select value={source} onChange={(e) => set({ source: e.target.value || null })}>
            <option value="">Todas</option>
            {SOURCES.map((s) => (
              <option key={s} value={s}>
                {SOURCE_LABEL[s]}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="conv-filters-end">
        <Button type="submit" size="sm" className="conv-filters-apply">
          Aplicar
        </Button>
        <Button size="sm" variant="ghost" icon="filter" aria-expanded={more} aria-controls={id} onClick={() => setMore(!more)}>
          <span className="conv-wide">{more ? 'Menos filtros' : 'Mais filtros'}</span>
          <span className="conv-narrow">Filtros</span>
        </Button>
      </div>
    </form>
  );
}

/** Quantas vezes cada sinal de atenção aconteceu; o que não tem contagem própria leva o nome. */
function attentionText(s: SessionSummary, sig: RiskSignal): string {
  if (sig === 'denied' && s.denied) return plural(s.denied, 'chamada negada', 'chamadas negadas');
  if (sig === 'destructive' && s.destructive) return plural(s.destructive, 'ação destrutiva', 'ações destrutivas');
  return RISK_LABEL[sig];
}

function volumeText(s: SessionSummary): string {
  const masks = totalCount(s.redactions);
  const personal = totalCount(s.detections);
  const lost = s.dropped + s.truncated;
  return [
    masks ? plural(masks, 'segredo mascarado', 'segredos mascarados') : null,
    personal ? plural(personal, 'dado pessoal', 'dados pessoais') : null,
    lost ? plural(lost, 'evento perdido ou cortado', 'eventos perdidos ou cortados') : null,
  ]
    .filter(Boolean)
    .join(' · ');
}

export function SessionTable({ items, caption = 'Sessões de IA, da mais recente', match }: { items: SessionSummary[]; caption?: string; match?: Record<string, string> }) {
  return (
    <div className="table-scroll">
      <CardTable className="table table-dense">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr>
            <th scope="col">Sessão</th>
            <th scope="col">Host e usuário</th>
            <th scope="col">Pede atenção</th>
            <th scope="col" className="num">
              Eventos
            </th>
            <th scope="col" className="num">
              Chamadas
            </th>
            <th scope="col">Última atividade</th>
          </tr>
        </thead>
        <tbody>
          {items.map((s) => {
            const attention = ATTENTION_SIGNALS.filter((sig) => s.signals.includes(sig));
            const volume = volumeText(s);
            return (
              <tr key={s.key}>
                <td className="cell-stack">
                  <Link to={conversationHref(s.key)} className="conv-open">
                    {clientName(s.client)}
                    {s.project ? ` · ${s.project}` : ''}
                  </Link>
                  <div className="cell-sub">
                    {s.sources?.length ? sourcesText(s.sources) : SOURCE_LABEL[s.source]} · {CAPTURE_LABEL[s.capture].toLowerCase()}
                  </div>
                  {s.part_of ? (
                    <div className="cell-sub">
                      parte da sessão <Link to={conversationHref(s.part_of.key)}>{s.part_of.session_id.slice(0, 8)}</Link>, onde as chamadas aparecem juntadas
                    </div>
                  ) : null}
                  {match?.[s.key] ? <div className="cell-sub">vínculo: {match[s.key]}</div> : null}
                </td>
                <td className="cell-stack">
                  {s.device_id.startsWith('browser:') ? <span>navegador</span> : <DeviceRef deviceId={s.device_id} hostname={s.hostname} />}
                  <div className="cell-sub">{s.user || 'usuário desconhecido'}</div>
                </td>
                <td className="cell-stack">
                  {attention.length ? (
                    <span className="conv-badges">
                      {attention.map((sig) => (
                        <Badge key={sig} tone={RISK_TONE[sig]} title={RISK_HINT[sig]}>
                          {attentionText(s, sig)}
                        </Badge>
                      ))}
                    </span>
                  ) : volume ? null : (
                    <span className="muted small">nada</span>
                  )}
                  {volume ? <div className="cell-sub">{volume}</div> : null}
                </td>
                <td className="num">{formatNumber(s.events)}</td>
                <td className="num">{formatNumber(s.tool_calls)}</td>
                <td>
                  <Time value={s.last_at} />
                </td>
              </tr>
            );
          })}
        </tbody>
      </CardTable>
    </div>
  );
}

// ----------------------------------------------------------------------------- busca no conteúdo

/** Texto mascarado com as marcas de máscara destacadas (nunca HTML). */
export function MaskedText({ text }: { text: string }) {
  return (
    <>
      {splitMasks(text).map((p, i) =>
        p.mask ? (
          <mark key={i} className="conv-mask" title="Segredo mascarado antes de sair do endpoint">
            {p.text}
          </mark>
        ) : (
          <span key={i}>{p.text}</span>
        ),
      )}
    </>
  );
}

function SearchTab() {
  const settings = useAsync((signal) => conversationsApi.settings(signal), []);
  const [q, setQ] = useState('');
  const [why, setWhy] = useState('');
  const [days, setDays] = useState(30);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<SearchResult | null>(null);
  const [announce, setAnnounce] = useState('');
  const whyError = touched ? justificationError(why) : null;
  const qError = touched && q.trim().length < 3 ? 'Busque pelo menos 3 caracteres.' : null;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (justificationError(why) || q.trim().length < 3) return;
    setBusy(true);
    setError(null);
    try {
      const r = await conversationsApi.search({ q: q.trim(), justification: why.trim(), days });
      setResult(r);
      setAnnounce(`${plural(r.items.length, 'trecho encontrado', 'trechos encontrados')}. Busca registrada na trilha de acesso.`);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Loadable state={settings}>
      {(s) =>
        !s.can_view_content ? (
          <p className="state state-info conv-restricted" role="status">
            A busca no conteúdo precisa da permissão <strong>Ver conteúdo de IA</strong>, que nenhum papel tem por padrão. Peça a um
            administrador (aba Privacidade). Sem ela, use os filtros da lista de sessões, que leem só metadados.
          </p>
        ) : (
          <>
            <LiveAnnouncer text={announce} label="Resultado da busca" />
            <form className="conv-search" onSubmit={submit} noValidate aria-label="Buscar no conteúdo das conversas">
              <Field label="Texto a procurar" required error={qError} hint="Trecho de pergunta, resposta, comando ou argumento (já mascarado).">
                <input type="search" value={q} onChange={(e) => setQ(e.target.value)} maxLength={256} required />
              </Field>
              <Field
                label="Justificativa"
                required
                error={whyError}
                hint={`${why.trim().length}/${JUSTIFICATION_MAX} · fica na trilha de acesso com o termo buscado.`}
              >
                <textarea value={why} onChange={(e) => setWhy(e.target.value)} rows={2} maxLength={JUSTIFICATION_MAX} required />
              </Field>
              <label className="conv-filter">
                Período
                <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
                  {DAYS.map((d) => (
                    <option key={d} value={d}>
                      {d === 1 ? 'Último dia' : `Últimos ${d} dias`}
                    </option>
                  ))}
                </select>
              </label>
              <Button type="submit" variant="primary" disabled={busy}>
                {busy ? 'Buscando…' : 'Buscar'}
              </Button>
            </form>
            {error ? <InlineError error={error} /> : null}
            {result ? (
              !result.available ? (
                <LakeDown what="a busca no conteúdo" />
              ) : result.items.length === 0 ? (
                <p className="muted">Nenhum trecho com esse texto no período.</p>
              ) : (
                <ol className="conv-hits" aria-label="Trechos encontrados">
                  {result.items.map((h) => (
                    <li key={h.event_id} className="conv-hit">
                      <div className="conv-hit-head">
                        <Link to={conversationHref(h.session_key, 'conversa', h.event_id)}>
                          {ROLE_LABEL[h.role]} em {clientName(h.client)}
                        </Link>
                        <span className="muted small">
                          {h.hostname ?? 'navegador'} · {h.user} · <Time value={h.ts} />
                          {h.sources?.length ? ` · ${sourcesText(h.sources)}` : ''}
                        </span>
                      </div>
                      <p className="conv-text">
                        <MaskedText text={h.snippet} />
                      </p>
                    </li>
                  ))}
                </ol>
              )
            ) : null}
          </>
        )
      }
    </Loadable>
  );
}
