import { useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { aiApi, type AiAsset, type AiAssetType, type AiRisk, type AssetSort } from '../../api/ai';
import { CardTable } from '../../components/CardTable';
import { DeviceRef } from '../../components/DeviceRef';
import { FilterTiles } from '../../components/FilterTiles';
import { Icon } from '../../components/icons';
import { SidePanel } from '../../components/SidePanel';
import { SortTh, type ServerSort } from '../../components/SortTh';
import { Button, KeyValue, Loadable, Mono, OffsetPager, SearchInput, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { useDebounced } from '../../hooks/useDebounced';
import { formatNumber, plural } from '../../lib/format';
import { aiHref } from '../../lib/routes';
import { ASSET_TYPE_LABEL, ASSET_TYPE_PLURAL, CHANGE_LABEL, RISK_LABEL, SOURCE_INCOMPLETE_NOTE, SOURCE_STATUS } from './aiLabels';
import {
  AnalysisFlag,
  AnalysisNote,
  AnalysisText,
  AssetAssessments,
  IdentityBadge,
  ProvenanceSection,
  RiskText,
  Sha256,
  SignalList,
} from './supplyChainParts';
import { LakeDown } from './LakeDown';
import { clientName } from './conversationLabels';
import './ai.css';

const TYPES: AiAssetType[] = ['mcp_server', 'instruction', 'model'];

export function SourceFlag({ asset }: { asset: Pick<AiAsset, 'source_incomplete'> }) {
  const s = asset.source_incomplete;
  if (!s || s.status === '' || s.status === 'complete') return null;
  const info = SOURCE_STATUS[s.status];
  return (
    <span className="ai-source-flag" title={`${info.why} ${SOURCE_INCOMPLETE_NOTE}`}>
      <Icon name="warning" size={12} /> Fonte {info.label.toLowerCase()}
    </span>
  );
}

const LIMIT = 50;
const SORTS: AssetSort[] = ['risk', 'name', 'host', 'last_change'];
/** A ordem natural de cada coluna: o mais arriscado e o mais recente primeiro, os textos de A a Z. */
const FIRST: Record<AssetSort, 'asc' | 'desc'> = { risk: 'desc', name: 'asc', host: 'asc', last_change: 'desc' };

/** O que há de IA nos hosts, 50 por página e ordenado no servidor; filtros, ordem e página ficam na URL. */
export function AssetsTab() {
  const [params, setParams] = useSearchParams();
  const type = (TYPES.find((t) => t === params.get('type')) ?? null) as AiAssetType | null;
  const risk = (['high', 'medium', 'low'].includes(params.get('risk') ?? '') ? params.get('risk') : '') as AiRisk;
  const client = (params.get('client') ?? '').slice(0, 128);
  const removed = params.get('removed') === '1';
  const query = params.get('q') ?? '';
  const sortKey = SORTS.find((k) => k === params.get('sort')) ?? 'risk';
  const order = params.get('order') === 'asc' ? 'asc' : params.get('order') === 'desc' ? 'desc' : FIRST[sortKey];
  const offset = Math.max(0, Math.min(100_000, Math.floor(Number(params.get('offset')) || 0)));
  const [q, setQ] = useState(query);
  const typed = useDebounced(q.trim(), 300);
  const [open, setOpen] = useState<AiAsset | null>(null);
  /** Trocar filtro ou ordem volta à primeira página. */
  const set = (changes: Record<string, string | null>) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current);
        if (!('offset' in changes)) next.delete('offset');
        for (const [k, v] of Object.entries(changes)) {
          if (v) next.set(k, v);
          else next.delete(k);
        }
        return next;
      },
      { replace: true },
    );
  const setRef = useRef(set);
  setRef.current = set;
  // a busca digitada vai para a URL (e só então para a API); a URL que muda por fora (voltar) volta ao campo
  const seen = useRef(query);
  useEffect(() => {
    if (typed === seen.current) return;
    seen.current = typed;
    setRef.current({ q: typed || null });
  }, [typed]);
  useEffect(() => {
    if (query === seen.current) return;
    seen.current = query;
    setQ(query);
  }, [query]);
  const page = useAsync(
    (signal) => aiApi.assets({ type: type ?? undefined, risk: risk || undefined, client: client || undefined, q: query || undefined, removed, sort: sortKey, order, limit: LIMIT, offset }, signal),
    [type, risk, client, query, removed, sortKey, order, offset],
  );
  const sort = { key: sortKey, order } as const;
  const onSort = (next: ServerSort<AssetSort>) => set({ sort: next.key === 'risk' ? null : next.key, order: next.order === FIRST[next.key] ? null : next.order });
  const active = [type ? ASSET_TYPE_LABEL[type] : null, risk ? `risco ${RISK_LABEL[risk as Exclude<AiRisk, ''>].toLowerCase()}` : null, client ? clientName(client) : null, query ? `“${query}”` : null, removed ? 'removidos' : null].filter(Boolean);
  return (
    <>
      <FilterTiles
        label="Ativos por tipo"
        value={type}
        onChange={(next) => set({ type: next })}
        tiles={TYPES.map((t) => ({ key: t, label: ASSET_TYPE_PLURAL[t], count: page.data?.counts?.by_type[t] }))}
      />
      <div className="toolbar ai-toolbar" role="group" aria-label="Filtros dos ativos">
        <SearchInput label="Buscar por nome, caminho, cliente, usuário ou host" placeholder="Nome, caminho, usuário ou host" maxLength={128} value={q} onChange={(e) => setQ(e.target.value)} />
        <Segmented
          showLegend
          legend="Risco"
          value={(risk || 'all') as 'all' | Exclude<AiRisk, ''>}
          onChange={(v) => set({ risk: v === 'all' ? null : v })}
          options={[
            { value: 'all', label: 'Todos' },
            { value: 'high', label: 'Alto' },
            { value: 'medium', label: 'Médio' },
            { value: 'low', label: 'Baixo' },
          ]}
        />
        <label className="ai-check">
          <input type="checkbox" checked={removed} onChange={(e) => set({ removed: e.target.checked ? '1' : null })} /> Só os removidos
        </label>
        {client ? (
          <button type="button" className="btn btn-small" aria-label={`Tirar o filtro do cliente ${clientName(client)}`} onClick={() => set({ client: null })}>
            Cliente: {clientName(client)} <Icon name="close" size={12} />
          </button>
        ) : null}
      </div>
      <Loadable state={page} skeleton="table">
        {(d) =>
          !d.available ? (
            <LakeDown what="o inventário" />
          ) : (
            <>
              <p className="ai-summary" role="status">
                {plural(d.total, removed ? 'ativo removido' : 'ativo', removed ? 'ativos removidos' : 'ativos')} em{' '}
                {plural(d.counts?.hosts ?? 0, 'host', 'hosts')}
                {active.length ? <> · filtros: {active.join(', ')}</> : null}
                {d.counts && d.counts.source_incomplete > 0 ? (
                  <>
                    {' · '}
                    <Link to={aiHref('saude')}>{plural(d.counts.source_incomplete, 'com fonte incompleta', 'com fonte incompleta')}</Link>
                  </>
                ) : null}
                {d.window_days ? <span className="muted"> · mudanças dos últimos {d.window_days} dias</span> : null}
              </p>
              {d.truncated ? (
                <p className="state state-warning" role="status">
                  A organização tem mais ativos do que a consulta lê de uma vez, e os totais acima podem estar incompletos: filtre por tipo, risco ou busca.
                </p>
              ) : null}
              {d.items.length === 0 ? (
                <div className="empty-state compact state-empty">
                  <div className="state-body">
                    {d.total > 0 ? (
                      <>
                        Esta página passou do fim da lista.{' '}
                        <Button size="sm" onClick={() => set({ offset: null })}>
                          Voltar à primeira
                        </Button>
                      </>
                    ) : active.length ? (
                      <>
                        Nenhum ativo com estes filtros ({active.join(', ')}).{' '}
                        <Button size="sm" onClick={() => { setQ(''); setParams({}, { replace: true }); }}>
                          Limpar os filtros
                        </Button>
                      </>
                    ) : (
                      'Nenhum ativo de IA relatado ainda. O inventário contínuo vem do agente Linux; no Windows, consulte o host na aba “IA e aplicativos” dele.'
                    )}
                  </div>
                </div>
              ) : (
                <>
                  <div className="table-scroll">
                    <CardTable className="table table-dense ai-assets">
                      <caption className="sr-only">Ativos de IA nos hosts</caption>
                      <thead>
                        <tr>
                          <SortTh sortKey="name" sort={sort} onSort={onSort}>Ativo</SortTh>
                          <th scope="col">Tipo e cliente</th>
                          <th scope="col">Usuário e escopo</th>
                          <SortTh sortKey="risk" sort={sort} onSort={onSort} first="desc">Risco e identidade</SortTh>
                          <SortTh sortKey="host" sort={sort} onSort={onSort}>Host</SortTh>
                          <SortTh sortKey="last_change" sort={sort} onSort={onSort} first="desc">Última mudança</SortTh>
                        </tr>
                      </thead>
                      <tbody>
                        {d.items.map((a) => (
                          <tr key={`${a.device_id}:${a.asset_id}`} className={open?.asset_id === a.asset_id && open.device_id === a.device_id ? 'row-selected' : undefined}>
                            <td className="cell-main">
                              <button type="button" className="btn-link ai-asset-open" onClick={() => setOpen(a)}>
                                {a.name || a.asset_id}
                              </button>
                              {a.path ? <div className="cell-sub mono ai-path" title={a.path}>{a.path}</div> : null}
                              <SourceFlag asset={a} />
                            </td>
                            <td>
                              {ASSET_TYPE_LABEL[a.asset_type as AiAssetType] ?? a.asset_type}
                              {a.client ? <div className="cell-sub">{clientName(a.client)}</div> : null}
                            </td>
                            <td>
                              {a.user || (a.uid !== null ? `uid ${a.uid}` : <span className="muted">sistema</span>)}
                              {a.scope ? <div className="cell-sub">{a.scope}</div> : null}
                            </td>
                            <td className="cell-stack">
                              <RiskText risk={a.risk} />
                              {a.signals && a.signals.length ? <div className="cell-sub">{plural(a.signals.length, 'sinal', 'sinais')}</div> : null}
                              {a.identity ? <div className="cell-sub"><IdentityBadge identity={a.identity} /></div> : null}
                              <AnalysisFlag analysis={a.analysis} />
                            </td>
                            <td>
                              <DeviceRef deviceId={a.device_id} hostname={a.hostname} />
                            </td>
                            <td>
                              {a.change ? CHANGE_LABEL[a.change] : '—'}
                              <div className="cell-sub">
                                <Time value={a.last_change_at} />
                              </div>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </CardTable>
                  </div>
                  {d.total > LIMIT ? <OffsetPager total={d.total} limit={LIMIT} offset={offset} onChange={(next) => set({ offset: next ? String(next) : null })} /> : null}
                </>
              )}
            </>
          )
        }
      </Loadable>
      {open ? <AssetPanel asset={open} onClose={() => setOpen(null)} /> : null}
    </>
  );
}

function AssetPanel({ asset: a, onClose }: { asset: AiAsset; onClose: () => void }) {
  return (
    <SidePanel
      label={ASSET_TYPE_LABEL[a.asset_type as AiAssetType] ?? 'Ativo de IA'}
      title={a.name || a.asset_id}
      onClose={onClose}
      focusKey={`${a.device_id}:${a.asset_id}`}
      actions={
        <Link className="btn btn-small" to={aiHref('mudancas', { asset_id: a.asset_id, device_id: a.device_id })}>
          Ver o histórico deste ativo
        </Link>
      }
    >
      {a.source_incomplete && a.source_incomplete.status && a.source_incomplete.status !== 'complete' ? (
        <p className="state state-warning" role="note">
          <strong>Fonte {SOURCE_STATUS[a.source_incomplete.status].label.toLowerCase()}</strong> desde <Time value={a.source_incomplete.since} />.{' '}
          {SOURCE_STATUS[a.source_incomplete.status].why} {SOURCE_INCOMPLETE_NOTE}
        </p>
      ) : null}
      <AnalysisNote analysis={a.analysis} />
      <KeyValue
        items={[
          ['Host', <DeviceRef key="h" deviceId={a.device_id} hostname={a.hostname} />],
          ['Caminho', a.path ? <Mono key="p">{a.path}</Mono> : null],
          ['Cliente', a.client || null],
          ['Usuário', a.user || (a.uid !== null ? `uid ${a.uid}` : null)],
          ['Escopo', a.scope || null],
          ['Risco', <RiskText key="r" risk={a.risk} />],
          ['Sinais', a.signals && a.signals.length ? <SignalList key="sg" signals={a.signals} /> : a.signals ? <span key="sg0" className="muted">nenhum sinal conhecido</span> : null],
          ['Análise', a.analysis ? <AnalysisText key="an" analysis={a.analysis} /> : null],
          ['Analisador', a.analyzer ? <Mono key="az">{a.analyzer}</Mono> : null],
          ['Garantia da identidade', a.identity ? <IdentityBadge key="id" identity={a.identity} plain /> : null],
          ['SHA-256', a.sha256 ? <Sha256 key="sha" value={a.sha256} copy /> : null],
          ['Impressão digital', a.fingerprint ? <Mono key="f" title={a.fingerprint}>{a.fingerprint}</Mono> : null],
          ['Impressão anterior', a.previous_fingerprint ? <Mono key="pf">{a.previous_fingerprint}</Mono> : null],
          ['Visto pelo agente', a.first_seen ? <span key="s"><Time value={a.first_seen} /> → <Time value={a.last_seen} /></span> : null],
          ['Mudanças no período', formatNumber(a.changes)],
          ['Fonte da varredura', a.source ? <Mono key="src">{a.source}</Mono> : null],
          ['Identificador', <Mono key="id">{a.asset_id}</Mono>],
        ]}
      />
      <p className="muted small">A configuração do ativo (comandos, variáveis, segredos) não sai do host: o agente envia só a impressão digital.</p>
      <ProvenanceSection p={a.provenance} />
      <AssetAssessments deviceId={a.device_id} subjectKey={a.asset_id} />
    </SidePanel>
  );
}
