import { useEffect, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { huntApi, type HuntCategory, type HuntQuery } from '../../api/hunt';
import { Icon, OsIcon } from '../../components/icons';
import { Badge, Button, EmptyState, ErrorBox, Loading, PageHeader, SearchInput, Segmented, Select } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { useDebounced } from '../../hooks/useDebounced';
import { usePageTitle } from '../../hooks/usePageTitle';
import { MitrePills } from './Cells';
import { formatInZone } from './period';
import {
  NEW_QUERY_PATH,
  QUERIES_PATH,
  SOURCE_LABEL,
  categoryCount,
  categoryIcon,
  categoryTitle,
  filtersFromParams,
  filtersToParams,
  matchesQuery,
  queryHref,
  type CatalogFilters,
  type SourceFilter,
} from './model';
import './queries.css';

function CategoryCard({ c, source, to }: { c: HuntCategory; source: SourceFilter; to: string }) {
  const n = categoryCount(c, source);
  return (
    <li>
      <Link className="q-cat" to={to}>
        <span className="q-cat-icon" aria-hidden="true">
          <Icon name={categoryIcon(c)} size={20} />
        </span>
        <span className="q-cat-body">
          <span className="q-cat-title">{c.title}</span>{' '}
          <span className="q-cat-count num">
            {n === 1 ? '1 consulta' : `${n} consultas`}
            {source === 'all' && c.count.datalake > 0 && c.count.live > 0 ? ` · ${c.count.datalake} data lake · ${c.count.live} ao vivo` : ''}
          </span>{' '}
          <span className="q-cat-desc">{c.description}</span>
        </span>
      </Link>
    </li>
  );
}

function SourceBadge({ q }: { q: HuntQuery }) {
  return q.source === 'live' ? <Badge tone="info">{SOURCE_LABEL.live}</Badge> : <Badge tone="neutral">{SOURCE_LABEL.datalake}</Badge>;
}

function QueryList({ queries, categories, showCategory }: { queries: HuntQuery[]; categories: HuntCategory[]; showCategory: boolean }) {
  if (queries.length === 0) {
    return (
      <EmptyState title="Nenhuma consulta" icon="search">
        Ajuste a busca ou o filtro de fonte e sistema.
      </EmptyState>
    );
  }
  return (
    <div className="table-wrap">
      <table className="table table-dense q-list">
        <caption className="sr-only">Consultas</caption>
        <thead>
          <tr>
            <th scope="col">Consulta</th>
            <th scope="col">Fonte</th>
            <th scope="col">Sistema</th>
            <th scope="col">MITRE</th>
            <th scope="col">Executada por último</th>
          </tr>
        </thead>
        <tbody>
          {queries.map((q) => (
            <tr key={q.ref}>
              <td>
                <Link to={queryHref(q.ref)} className="q-list-title">
                  {q.title}
                </Link>
                {showCategory ? <span className="muted small"> · {categoryTitle(categories, q.category)}</span> : null}
                <div className="muted small">{q.description}</div>
              </td>
              <td>
                <SourceBadge q={q} />
              </td>
              <td>
                {q.os && q.os.length > 0 ? (
                  q.os.map((o) => (
                    <span key={o} className="q-os-tag">
                      <OsIcon os={o as 'linux' | 'windows'} decorative /> <span>{o === 'linux' ? 'Linux' : 'Windows'}</span>
                    </span>
                  ))
                ) : (
                  <span className="muted">Todos</span>
                )}
              </td>
              <td>
                <MitrePills ids={q.mitre ?? []} names />
              </td>
              <td className="num">{q.last_run_at ? formatInZone(q.last_run_at, 'utc') : <span className="muted">—</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * "Consultas" (contract "Hunting com SQL" section 5): the library of data lake and live queries, as a grid of
 * categories; a category (or a search) opens the list; a query opens its own page. Filters live in the URL.
 */
export function QueriesPage() {
  usePageTitle('Consultas');
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const filters = filtersFromParams(params);
  // What is typed is on screen at once; the URL (and the request) follow 250 ms after the last key.
  const [qText, setQText] = useState(filters.q);
  const needle = useDebounced(qText, 250);
  const library = useAsync(
    (signal) =>
      huntApi.library({ source: filters.source, os: filters.os || undefined, category: filters.category || undefined, q: needle.trim() || undefined }, signal),
    [filters.source, filters.os, filters.category, needle],
  );
  const set = (patch: Partial<CatalogFilters>) => setParams(filtersToParams({ ...filters, ...patch }, params), { replace: true });
  useEffect(() => {
    setParams((prev) => (needle.trim() === (prev.get('q') ?? '') ? prev : filtersToParams({ ...filtersFromParams(prev), q: needle }, prev)), { replace: true });
    // The URL follows the debounced text only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [needle]);

  const categories = library.data?.categories ?? [];
  const queries = (library.data?.queries ?? []).filter((q) => matchesQuery(q, filters.source, filters.os, needle));
  const inCategory = filters.category !== '';
  const list = inCategory || needle.trim() !== '';
  const current = categories.find((c) => c.id === filters.category);

  return (
    <>
      <PageHeader
        title="Consultas"
        breadcrumbs={inCategory ? [{ label: 'Consultas', to: QUERIES_PATH }, { label: current?.title ?? filters.category }] : undefined}
        subtitle="Caça no data lake (histórico de todos os dispositivos) e no endpoint (agora, nos dispositivos online), numa só biblioteca."
        actions={
          <>
            <Link className="btn" to="/investigation/live-discover?tab=history">
              Histórico ao vivo
            </Link>
            <Link className="btn" to="/investigation">
              Busca de eventos
            </Link>
            <Button variant="primary" icon="plus" onClick={() => navigate(`${NEW_QUERY_PATH}?source=${filters.source === 'live' ? 'live' : 'datalake'}`)}>
              Nova consulta
            </Button>
          </>
        }
      />
      <div className="q-filters" role="group" aria-label="Filtros da biblioteca">
        <Segmented<SourceFilter>
          legend="Fonte"
          value={filters.source}
          onChange={(source) => set({ source })}
          options={[
            { value: 'all', label: 'Todas' },
            { value: 'datalake', label: SOURCE_LABEL.datalake },
            { value: 'live', label: SOURCE_LABEL.live },
          ]}
        />
        <SearchInput label="Buscar consultas" placeholder="Buscar por nome, descrição, MITRE" value={qText} onChange={(e) => setQText(e.target.value)} />
        <label className="q-inline">
          <span className="field-label">Sistema</span>
          <Select value={filters.os} onChange={(e) => set({ os: e.target.value as CatalogFilters['os'] })}>
            <option value="">Qualquer</option>
            <option value="linux">Linux</option>
            <option value="windows">Windows</option>
          </Select>
        </label>
      </div>
      {library.error ? (
        <ErrorBox error={library.error} onRetry={library.reload} />
      ) : !library.data ? (
        <Loading text="Carregando a biblioteca…" />
      ) : list ? (
        <QueryList queries={queries} categories={categories} showCategory={!inCategory} />
      ) : (
        <ul className="q-grid" aria-label="Categorias">
          {categories
            .filter((c) => categoryCount(c, filters.source) > 0)
            .map((c) => (
              <CategoryCard key={c.id} c={c} source={filters.source} to={`${QUERIES_PATH}?${filtersToParams({ ...filters, category: c.id }, params)}`} />
            ))}
        </ul>
      )}
    </>
  );
}
