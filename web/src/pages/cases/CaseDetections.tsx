import { ContextLink } from '../../components/ContextLink';
import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { casesApi } from '../../api/cases';
import { consoleApi } from '../../api/console';
import { ConfirmButton } from '../../components/ConfirmButton';
import { useNotify } from '../../components/Notices';
import { AlertStatusBadge, Button, Card, CursorPager, Loadable, SearchInput, SeverityBadge, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { shortId } from '../../lib/format';
import { DeviceRef } from '../../components/DeviceRef';
import { CardTable } from '../../components/CardTable';
import { previewClick } from './previewClick';

export function CaseDetections({ caseId, open, onChanged, onOpen }: {
  caseId: string;
  open: boolean;
  onChanged: () => void;
  /** Opens the detection beside the case, with the page's detections to step through. */
  onOpen?: (id: string, ids: string[]) => void;
}) {
  const notify = useNotify();
  const [query, setQuery] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);
  const cursor = cursors.at(-1);
  const list = useAsync((signal) =>
    consoleApi.alerts({ case_id: caseId, q: query || undefined, sort: 'priority', limit: 30, cursor }, signal),
  [caseId, query, cursor]);
  const search = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setQuery(String(new FormData(event.currentTarget).get('q') ?? '').trim());
    setCursors([]);
  };

  return (
    <Card title="Detecções vinculadas" actions={<Link className="btn btn-small" to="/alerts">Abrir fila de detecções</Link>}>
      <form className="button-row case-detection-search" onSubmit={search}>
        <SearchInput name="q" label="Buscar detecções deste caso" placeholder="Título, regra ou dispositivo" maxLength={200} />
        <Button type="submit">Buscar</Button>
      </form>
      <Loadable state={list} skeleton="table" isEmpty={(data) => !data.items.length && !cursor}
        empty={query ? 'Nenhuma detecção corresponde à busca.' : 'Vincule uma detecção a este caso a partir da fila.'}>
        {(data) => (
          <>
            <div className="table-wrap" tabIndex={0} role="region" aria-label="Detecções deste caso">
              <CardTable className="table table-dense">
                <caption className="sr-only">Detecções vinculadas</caption>
                <thead><tr><th scope="col">Detecção</th><th scope="col">Dispositivo</th><th scope="col">Severidade</th><th scope="col">Status</th><th scope="col">Última ocorrência</th>{open ? <th scope="col"><span className="sr-only">Ações</span></th> : null}</tr></thead>
                <tbody>{data.items.map((alert) => (
                  <tr key={alert.id}>
                    <td>
                      <ContextLink
                        to={`/alerts/${encodeURIComponent(alert.id)}`}
                        onClick={onOpen ? previewClick((id) => onOpen(id, data.items.map((a) => a.id)), alert.id) : undefined}
                      >{alert.title || 'Detecção'}</ContextLink>
                    </td>
                    <td><DeviceRef deviceId={alert.device_id} hostname={alert.hostname} deleted={alert.device_deleted} fallback={shortId(alert.device_id)} /></td>
                    <td><SeverityBadge severity={alert.severity} /></td>
                    <td><AlertStatusBadge status={alert.status} /></td>
                    <td><Time value={alert.last_seen} /></td>
                    {open ? (
                      <td className="col-action">
                        <ConfirmButton
                          small
                          label="Desvincular"
                          title={`Desvincular “${alert.title || 'detecção'}” deste caso?`}
                          description="A detecção sai do caso e mantém o status e o responsável que tem. A linha do tempo registra a remoção, e ela pode ser vinculada de novo."
                          confirmLabel="Desvincular"
                          onConfirm={() => casesApi.unlink(caseId, alert.id)}
                          onDone={() => {
                            notify('success', 'Detecção desvinculada do caso.');
                            list.reload();
                            onChanged();
                          }}
                        />
                      </td>
                    ) : null}
                  </tr>
                ))}</tbody>
              </CardTable>
            </div>
            <CursorPager page={cursors.length} hasNext={!!data.next_cursor} onPrevious={() => setCursors((p) => p.slice(0, -1))}
              onNext={() => { if (data.next_cursor) setCursors([...cursors, data.next_cursor]); }} />
          </>
        )}
      </Loadable>
    </Card>
  );
}
