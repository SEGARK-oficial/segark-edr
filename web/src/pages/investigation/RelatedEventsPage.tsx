import { Link, useLocation, useParams, useSearchParams } from 'react-router';
import { searchApi } from '../../api/endpoints';
import { Card, Field, Loadable, PageHeader } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { EventDetails, EventTable } from './EventTable';

const WINDOWS = [
  { value: 60, label: '±1 minuto' },
  { value: 300, label: '±5 minutos' },
  { value: 600, label: '±10 minutos' },
  { value: 1800, label: '±30 minutos' },
  { value: 3600, label: '±60 minutos' },
];

export function RelatedEventsPage() {
  usePageTitle('Eventos relacionados');
  const { eventId = '' } = useParams();
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const requested = Number(params.get('window_s') ?? 600);
  const windowS = WINDOWS.some((w) => w.value === requested) ? requested : 600;
  const related = useAsync((signal) => searchApi.related(eventId, windowS, signal), [eventId, windowS]);

  return (
    <>
      <PageHeader
        title="Eventos relacionados"
        breadcrumbs={[{ label: 'Investigação' }, { label: 'Eventos históricos', to: '/investigation' }, { label: 'Eventos relacionados' }]}
        subtitle="Eventos próximos no mesmo dispositivo, com o critério de associação indicado nos resultados."
        actions={
          <Link className="btn" to="/investigation">
            Nova busca
          </Link>
        }
      />
      <div className="filters filters-plain">
        <Field label="Janela de tempo">
          <select
            value={windowS}
            onChange={(e) => setParams(new URLSearchParams({ window_s: e.target.value }), { replace: true, state })}
          >
            {WINDOWS.map((w) => (
              <option key={w.value} value={w.value}>
                {w.label}
              </option>
            ))}
          </select>
        </Field>
      </div>
      <Loadable state={related} loadingText="Buscando eventos relacionados…">
        {(d) => (
          <>
            <Card title="Evento de origem">
              <p>
                <span className="mono">{d.event.feed}</span> em{' '}
                <Link to={`/devices/${encodeURIComponent(d.event.device_id)}`}>{d.event.hostname || d.event.device_id}</Link>
              </p>
              <EventDetails row={d.event} />
            </Card>
            <Card title={`Relacionados (${d.related.length})`}>
              {d.scopes?.includes('device') || d.scopes?.includes('pid') ? (
                <p className="muted small">A proximidade no dispositivo ou no PID é uma pista. Confira o contexto antes de concluir que os eventos têm a mesma origem.</p>
              ) : null}
              {d.truncated ? <p className="muted small">A busca atingiu o limite de resultados. Reduza a janela para investigar mais de perto.</p> : null}
              {d.related.length === 0 ? (
                <p className="muted">Nenhum outro evento correspondeu à busca nesta janela.</p>
              ) : (
                <EventTable items={d.related} caption="Eventos relacionados" highlight={d.event.event_id} />
              )}
            </Card>
          </>
        )}
      </Loadable>
    </>
  );
}
