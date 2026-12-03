import { useState } from 'react';
import { Link, useLocation, useSearchParams } from 'react-router';
import { savedSearchesApi, type SavedSearch, type SavedSearchScope } from '../../api/datalake';
import { CardTable } from '../../components/CardTable';
import { ConfirmButton } from '../../components/ConfirmButton';
import { Modal } from '../../components/Modal';
import { CopyButton } from '../../components/CopyButton';
import { PRESET_LABEL } from '../../components/TimeRange';
import { Badge, Card, Loadable, OffsetPager, SearchInput, Segmented, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { useDebounced } from '../../hooks/useDebounced';
import { DATALAKE_PATH, definitionToParams } from './datalakeDefinition';
import { QueryDefinition } from './QueryDefinition';
import { SaveSearchDialog } from './SaveSearchDialog';
import './datalake.css';

const PAGE = 25;
const SCOPES: { value: SavedSearchScope; label: string; param: string }[] = [
  { value: 'all', label: 'Todas', param: '' },
  { value: 'mine', label: 'Minhas', param: 'mine' },
  { value: 'tenant', label: 'Da organização', param: 'tenant' },
];

/** The link opens the current saved definition for anyone who may see it. */
export function savedSearchLink(id: string): string {
  return `${window.location.origin}${DATALAKE_PATH}?saved=${encodeURIComponent(id)}&draft=1`;
}

/** What the search looks at, in a few words. */
function summary(s: SavedSearch): string {
  const d = s.definition;
  const window = d.range?.preset === 'custom' ? 'período fixo' : PRESET_LABEL[d.range?.preset ?? (d.kind === 'ioc' ? '7d' : '24h')];
  if (d.kind === 'ioc') return `Indicador ${d.ioc.type}: ${d.ioc.value} · ${window.toLowerCase()}`;
  const filters = d.filters?.length ?? 0;
  return `${d.feed ?? 'todas as fontes'} · ${filters} ${filters === 1 ? 'filtro' : 'filtros'} · ${window.toLowerCase()}`;
}

/** The saved searches the user may see: theirs and the organisation's. */
export function SavedSearches() {
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const scope = SCOPES.find((s) => s.param === (params.get('owner') ?? ''))?.value ?? 'all';
  const q = params.get('q') ?? '';
  const query = useDebounced(q.trim(), 300);
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<SavedSearch | null>(null);
  const [editing, setEditing] = useState<SavedSearch | null>(null);
  const back = { ...state, returnTo: `${DATALAKE_PATH}?${params}` };
  const searchHref = (item: SavedSearch, execute: boolean) =>
    `${DATALAKE_PATH}?${definitionToParams(item.definition, new URLSearchParams({ saved: item.id }), execute)}`;
  const list = useAsync(
    (signal) => savedSearchesApi.list({ scope, q: query || undefined, limit: PAGE, offset }, signal),
    [scope, query, offset],
  );

  const setParam = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    next.set('tab', 'saved');
    if (value) next.set(key, value);
    else next.delete(key);
    setOffset(0);
    setParams(next, { replace: true, state });
  };

  return (
    <Card title="Buscas salvas" subtitle="Suas buscas e as compartilhadas com a organização.">
      <div className="stack">
        <div className="filters filters-plain">
          <Segmented
            legend="Mostrar"
            value={scope}
            onChange={(v) => setParam('owner', SCOPES.find((s) => s.value === v)?.param ?? '')}
            options={SCOPES.map(({ value, label }) => ({ value, label }))}
          />
          <SearchInput
            label="Buscar nas buscas salvas"
            placeholder="Nome ou descrição"
            value={q}
            maxLength={120}
            onChange={(e) => setParam('q', e.target.value)}
          />
        </div>
        <Loadable
          state={list}
          skeleton="table"
          isEmpty={(d) => d.items.length === 0}
          empty={
            query || scope !== 'all'
              ? 'Nenhuma busca salva com esses filtros.'
              : 'Nenhuma busca salva ainda. Monte uma busca (no catálogo ou na busca livre) e use “Salvar busca”.'
          }
        >
          {(d) => (
            <>
              <div className="table-wrap">
                <CardTable className="table">
                  <caption className="sr-only">Buscas salvas</caption>
                  <thead>
                    <tr>
                      <th scope="col">Nome</th>
                      <th scope="col">O que busca</th>
                      <th scope="col">Visibilidade</th>
                      <th scope="col">Dono</th>
                      <th scope="col">Última execução</th>
                      <th scope="col">
                        <span className="sr-only">Ações</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {d.items.map((s) => {
                      return (
                        <tr key={s.id}>
                          <td>
                            <div className="saved-search-name">
                              <button className="link-button" type="button" onClick={() => setSelected(s)}>{s.name}</button>
                              {s.description ? <span className="muted small">{s.description}</span> : null}
                              {s.tags.length ? (
                                <span className="badge-row">
                                  {s.tags.map((t) => (
                                    <Badge key={t}>{t}</Badge>
                                  ))}
                                </span>
                              ) : null}
                            </div>
                          </td>
                          <td className="mono small">{summary(s)}</td>
                          <td>
                            <Badge tone={s.visibility === 'tenant' ? 'info' : 'neutral'}>
                              {s.visibility === 'tenant' ? 'Da organização' : 'Privada'}
                            </Badge>
                          </td>
                          <td>{s.owner_name ?? '—'}</td>
                          <td>
                            <Time value={s.last_run_at} fallback="Nunca" />
                          </td>
                          <td>
                            <div className="button-row">
                              <Link className="btn btn-small btn-primary" to={searchHref(s, true)} state={back} aria-label={`Executar ${s.name}`}>
                                Executar
                              </Link>
                              <CopyButton value={savedSearchLink(s.id)} label="Copiar link" className="btn btn-small" />
                              {s.can_edit ? (
                                <>
                                  <Link className="btn btn-small" to={searchHref(s, false)} state={back}>Editar consulta</Link>
                                  <button
                                    type="button"
                                    className="btn btn-small"
                                    aria-label={`Editar metadados de ${s.name}`}
                                    onClick={() => setEditing(s)}
                                  >
                                    Metadados
                                  </button>
                                  <ConfirmButton
                                    small
                                    quietTrigger
                                    tone="danger"
                                    label="Apagar"
                                    title={`Apagar a busca “${s.name}”?`}
                                    description={
                                      s.visibility === 'tenant'
                                        ? 'Ela some para toda a organização. Os resultados no data lake não mudam.'
                                        : 'Os resultados no data lake não mudam.'
                                    }
                                    confirmLabel="Apagar"
                                    onConfirm={() => savedSearchesApi.remove(s.id)}
                                    onDone={() => list.reload()}
                                  />
                                </>
                              ) : null}
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </CardTable>
              </div>
              {d.total > PAGE ? <OffsetPager total={d.total} limit={PAGE} offset={offset} onChange={setOffset} /> : null}
            </>
          )}
        </Loadable>
      </div>
      {selected ? (
        <Modal title={selected.name} onClose={() => setSelected(null)}>
          <div className="stack">
            {selected.description ? <p className="muted">{selected.description}</p> : null}
            <QueryDefinition definition={selected.definition} />
            <div className="button-row">
              <Link className="btn btn-primary" to={searchHref(selected, true)} state={back}>Executar</Link>
              <Link className="btn" to={searchHref(selected, false)} state={back}>
                {selected.can_edit ? 'Editar consulta' : 'Usar como modelo'}
              </Link>
            </div>
          </div>
        </Modal>
      ) : null}
      {editing ? (
        <SaveSearchDialog
          existing={editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            list.reload();
          }}
        />
      ) : null}
    </Card>
  );
}
