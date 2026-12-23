import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { aiIdentityApi, type StateCode, type SubjectKind } from '../../api/aiIdentity';
import { useAuth } from '../../auth/AuthContext';
import { CardTable } from '../../components/CardTable';
import { FilterTiles } from '../../components/FilterTiles';
import { Button, EmptyState, Loadable, SearchInput, Segmented } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { useDebounced } from '../../hooks/useDebounced';
import { plural } from '../../lib/format';
import { aiHref, identityHref } from '../../lib/routes';
import { HEALTH_LABEL, KIND_LABEL, STATE_CODES, STATE_TILE, STATE_TILE_TONE, connectorKindLabel } from './aiIdentityLabels';
import { HealthText, LastUsed, OwnersText, RiskScore, StateList } from './aiIdentityParts';
import './ai.css';

/**
 * "Identidades e agentes" (fase 3B): the AI agents and non-human identities the provider connectors read, with their
 * governance states, the explainable 1–5 risk and the last use. The tiles count with the same predicate as the `state`
 * filter in the URL; a connector that is not up to date is said above the list, because the states that depend on it
 * are then "insufficient coverage", never "inactive".
 */
export function IdentitiesTab() {
  const [params, setParams] = useSearchParams();
  const auth = useAuth();
  const kind = (['agent', 'principal'].includes(params.get('kind') ?? '') ? params.get('kind') : null) as SubjectKind | null;
  const state = (STATE_CODES.find((s) => s === params.get('state')) ?? null) as StateCode | null;
  const [q, setQ] = useState(params.get('q') ?? '');
  const query = useDebounced(q.trim(), 300);
  const set = (key: string, value: string | null) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  };
  const clear = () => {
    setQ('');
    setParams({ tab: 'identidades' }, { replace: true });
  };
  const page = useAsync(
    (signal) => aiIdentityApi.list({ kind: kind ?? undefined, state: state ?? undefined, q: query || undefined }, signal),
    [kind, state, query],
  );
  const active = [kind ? `${KIND_LABEL[kind].toLowerCase()}s` : null, state ? STATE_TILE[state].toLowerCase() : null, query ? `“${query}”` : null].filter(Boolean);
  return (
    <>
      <FilterTiles
        label="Agentes e identidades por estado"
        value={state}
        onChange={(next) => set('state', next)}
        tiles={STATE_CODES.map((s) => ({ key: s, label: STATE_TILE[s], count: page.data?.counts.by_state[s], tone: STATE_TILE_TONE[s] }))}
      />
      <div className="toolbar ai-toolbar" role="group" aria-label="Filtros dos agentes e identidades">
        <SearchInput
          label="Buscar por nome ou identificador no provedor"
          placeholder="Nome ou identificador"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onBlur={() => set('q', q.trim() || null)}
        />
        <Segmented
          legend="Tipo"
          value={kind ?? 'all'}
          onChange={(v) => set('kind', v === 'all' ? null : v)}
          options={[
            { value: 'all', label: 'Todos' },
            { value: 'agent', label: 'Agentes' },
            { value: 'principal', label: 'Identidades' },
          ]}
        />
      </div>
      <Loadable state={page} skeleton="table">
        {(d) => {
          const behind = d.connectors.filter((c) => c.health.status !== 'ok');
          return (
            <>
              {behind.length ? (
                <div className="state state-warning aiid-behind" role="note">
                  <p>
                    <strong>{behind.length === 1 ? 'Um conector não está em dia.' : `${behind.length} conectores não estão em dia.`}</strong> O que
                    depende {behind.length === 1 ? 'dele' : 'deles'} fica com cobertura insuficiente: nunca vira inativo, órfão ou dormente.
                  </p>
                  <ul>
                    {behind.map((c) => (
                      <li key={c.id}>
                        {c.name} ({connectorKindLabel(c.kind)}): <HealthText health={c.health} />
                        {c.health.reasons[0] ? <span className="muted"> · {c.health.reasons[0]}</span> : null}
                      </li>
                    ))}
                  </ul>
                  <Link to={aiHref('conectores')}>Ver a saúde dos conectores</Link>
                </div>
              ) : null}
              {d.counts.all === 0 ? (
                <FirstUse connectors={d.connectors.length} admin={auth.can('admin')} />
              ) : (
                <>
                  <p className="ai-summary" role="status">
                    {plural(d.total, 'agente ou identidade', 'agentes e identidades')}
                    {active.length ? <> · filtros: {active.join(', ')}</> : <> de {plural(d.connectors.length, 'conector', 'conectores')}</>}
                  </p>
                  {d.items.length === 0 ? (
                    <div className="empty-state compact state-empty">
                      <div className="state-body">
                        Nenhum agente ou identidade com estes filtros ({active.join(', ')}).{' '}
                        <Button size="sm" onClick={clear}>
                          Limpar os filtros
                        </Button>
                      </div>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <CardTable className="table table-dense aiid-table">
                        <caption className="sr-only">Agentes e identidades nos provedores</caption>
                        <thead>
                          <tr>
                            <th scope="col">Nome</th>
                            <th scope="col">Tipo e conector</th>
                            <th scope="col">Estados</th>
                            <th scope="col">Risco</th>
                            <th scope="col">Responsáveis</th>
                            <th scope="col">Último uso</th>
                          </tr>
                        </thead>
                        <tbody>
                          {d.items.map((r) => (
                            <tr key={`${r.kind}:${r.id}`}>
                              <td className="cell-main">
                                <Link className="aiid-name" to={identityHref(r.kind, r.id)}>
                                  {r.name || r.external_id}
                                </Link>
                                {r.subtitle ? <div className="cell-sub">{r.subtitle}</div> : null}
                                {r.authority === 'unknown' ? <div className="cell-sub aiid-warn-text">autoridade desconhecida</div> : null}
                              </td>
                              <td>
                                {KIND_LABEL[r.kind]}
                                <div className="cell-sub">
                                  {r.connector.name} · {connectorKindLabel(r.connector.kind)}
                                </div>
                              </td>
                              <td>
                                <StateList states={r.states} />
                              </td>
                              <td>
                                <RiskScore score={r.risk.score} confidence={r.risk.confidence} />
                              </td>
                              <td>
                                <OwnersText owners={r.owners} />
                              </td>
                              <td>
                                <LastUsed row={r} />
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </CardTable>
                    </div>
                  )}
                </>
              )}
            </>
          );
        }}
      </Loadable>
    </>
  );
}

/** First use: nothing inventoried yet, and how to start (a connector, by an administrator). */
function FirstUse({ connectors, admin }: { connectors: number; admin: boolean }) {
  if (connectors > 0) {
    return (
      <EmptyState icon="plug" title="Os conectores ainda não trouxeram nenhum agente ou identidade">
        <p>
          Confira na aba Conectores se a primeira sincronização terminou e se a credencial de leitura está guardada. Um conector{' '}
          “{HEALTH_LABEL.never.toLowerCase()}” ainda não leu o provedor.
        </p>
        <p>
          <Link to={aiHref('conectores')}>Ver os conectores</Link>
        </p>
      </EmptyState>
    );
  }
  return (
    <EmptyState icon="plug" title="Nenhum agente ou identidade inventariado ainda">
      <p>
        O inventário vem dos provedores: as identidades de serviço e de agente do Entra ID e os agentes do Copilot Studio. Um
        conector lê o provedor somente para inventário, com uma credencial de leitura.
      </p>
      <p>
        {admin ? (
          <Link to={aiHref('conectores', { novo: '1' })}>Configurar um conector</Link>
        ) : (
          <>
            Peça a um administrador para configurar um conector. <Link to={aiHref('conectores')}>Ver os conectores</Link>
          </>
        )}
      </p>
    </EmptyState>
  );
}
