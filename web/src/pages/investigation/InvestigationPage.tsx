import { useEffect } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router';
import { savedSearchesApi } from '../../api/datalake';
import { Tabs } from '../../components/Tabs';
import { ErrorBox, Loading, PageHeader } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { DatalakeCatalog } from './DatalakeCatalog';
import { DATALAKE_PATH, definitionToParams } from './datalakeDefinition';
import { IocSearch } from './IocSearch';
import { SavedSearches } from './SavedSearches';
import { SearchBuilder } from './SearchBuilder';

type Tab = 'catalog' | 'saved' | 'events' | 'ioc';

const TAB_LABEL: Record<Tab, string> = {
  catalog: 'Catálogo',
  saved: 'Buscas salvas',
  events: 'Busca livre',
  ioc: 'Indicadores (IOC)',
};

const TITLE = 'Data Lake';

/**
 * The tool on screen. Links from other pages that predate the catalog (`?feed=…`, `?device_id=…`, `?tab=ioc…`)
 * still open the builder or the indicator lookup; without anything, the catalog.
 */
function currentTab(params: URLSearchParams): Tab {
  const tab = params.get('tab');
  if (tab === 'catalog' || tab === 'saved' || tab === 'events' || tab === 'ioc') return tab;
  if (params.get('catalog')) return 'catalog';
  if (['feed', 'device_id', 'text', 'f', 'run'].some((k) => params.has(k))) return 'events';
  return 'catalog';
}

/** `?saved=<id>` alone (a copied link): loads the saved search and opens it in its tool. */
function SavedSearchOpener({ id, execute }: { id: string; execute: boolean }) {
  const navigate = useNavigate();
  const { pathname, state } = useLocation();
  const saved = useAsync((signal) => savedSearchesApi.get(id, signal), [id]);
  useEffect(() => {
    if (!saved.data) return;
    const next = definitionToParams(saved.data.definition, new URLSearchParams({ saved: saved.data.id }), execute);
    navigate(`${pathname}?${next.toString()}`, { replace: true, state });
  }, [saved.data, navigate, pathname, state, execute]);
  if (saved.error) return <ErrorBox error={saved.error} />;
  return <Loading text="Abrindo a busca salva…" />;
}

export function InvestigationPage() {
  usePageTitle(TITLE);
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const tab = currentTab(params);
  // `key` remounts the active tool when the query string changes (a pivot link, an opened search); `saved` is left
  // out so that saving the search on screen does not run it again.
  const keyParams = new URLSearchParams(params);
  keyParams.delete('saved');
  const key = keyParams.toString();
  const openingSaved = !!params.get('saved') && !params.has('tab');

  return (
    <>
      <PageHeader
        title={TITLE}
        breadcrumbs={[{ label: TITLE, to: DATALAKE_PATH }, { label: TAB_LABEL[tab] }]}
        backTo={state?.returnTo ? undefined : false}
        actions={<Link className="btn btn-primary" to={`${DATALAKE_PATH}?tab=events`}>Nova consulta</Link>}
        subtitle={
          <>
            Telemetria histórica, inclusive de dispositivos offline. <Link to="/investigation/live-discover">Consultas ao vivo</Link>
          </>
        }
      />
      {openingSaved ? (
        <SavedSearchOpener id={params.get('saved') as string} execute={!params.has('draft')} />
      ) : (
        <Tabs
          label="Ferramenta"
          current={tab}
          onChange={(next) => setParams(new URLSearchParams({ tab: next }), { state })}
          tabs={(Object.keys(TAB_LABEL) as Tab[]).map((k) => ({ key: k, label: TAB_LABEL[k] }))}
        >
          {tab === 'catalog' ? (
            <DatalakeCatalog />
          ) : tab === 'saved' ? (
            <SavedSearches />
          ) : tab === 'ioc' ? (
            <IocSearch key={key} />
          ) : (
            <SearchBuilder key={key} />
          )}
        </Tabs>
      )}
    </>
  );
}
