import { useNavigate, useSearchParams } from 'react-router';
import { liveDiscoverApi, type RunSummary } from '../../api/liveDiscover';
import { PageHeader } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { queryHref, QUERIES_PATH } from '../queries/model';
import { LiveDiscoverHistory } from './LiveDiscoverHistory';
import { LiveDiscoverResults } from './LiveDiscoverResults';
import { reopenLocation, toCatalog } from './liveDiscoverModel';
import './liveDiscover.css';

/**
 * The history of live runs (docs/features/live-discover.md): who ran what on which devices, with the results of the
 * chosen run. The library and the execution page are in "Consultas" (`/investigation/queries`); "Abrir no editor"
 * goes there, with the run's values.
 */
export function LiveDiscoverPage() {
  usePageTitle('Histórico de execuções ao vivo');
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const runId = params.get('run');
  const library = useAsync((signal) => liveDiscoverApi.catalog(signal), []);
  const saved = useAsync((signal) => liveDiscoverApi.savedQueries(signal), []);

  const openRun = (id: string) => {
    const p = new URLSearchParams(params);
    p.set('tab', 'history');
    p.set('run', id);
    setParams(p);
  };

  /** "Abrir no editor": the run's query page in "Consultas" (or a new SQL query with its text). */
  const reopen = (r: RunSummary) => {
    const target = reopenLocation(r, toCatalog(library.data).queries, saved.data?.items ?? []);
    const [path, search] = target.path.split('?');
    const ref = path.split('/query/')[1];
    navigate(ref ? `${queryHref(decodeURIComponent(ref))}${search ? `?${search}` : ''}` : `${QUERIES_PATH}/new?source=live${search ? `&${search}` : ''}`, {
      state: target.state,
    });
  };

  return (
    <>
      <PageHeader
        title="Histórico de execuções ao vivo"
        breadcrumbs={[{ label: 'Consultas', to: QUERIES_PATH }, { label: 'Histórico ao vivo' }]}
        subtitle="O que foi executado nos dispositivos conectados, por quem e com que resultado."
      />
      <div className="stack">
        <LiveDiscoverHistory selected={runId} onOpen={openRun} />
        {runId ? <LiveDiscoverResults key={runId} runId={runId} onReopen={reopen} /> : null}
      </div>
    </>
  );
}
