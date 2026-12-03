import { useState } from 'react';
import { liveDiscoverApi, type RunSummary } from '../../api/liveDiscover';
import { DataTable, type Column } from '../../components/DataTable';
import { Badge, Card, OffsetPager, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { formatNumber } from '../../lib/format';
import { RunCounts } from './LiveDiscoverResults';

const PAGE = 20;

/** Past runs of the tenant (newest first); picking one opens its results below. */
export function LiveDiscoverHistory({ selected, onOpen }: { selected: string | null; onOpen: (id: string) => void }) {
  const [offset, setOffset] = useState(0);
  const [mine, setMine] = useState(false);
  const runs = useAsync((signal) => liveDiscoverApi.runs({ limit: PAGE, offset, mine: mine || undefined }, signal), [
    offset,
    mine,
  ]);

  const columns: Column<RunSummary>[] = [
    {
      key: 'name',
      header: 'Consulta',
      cell: (r) => (
        <>
          <button type="button" className="link-button" onClick={() => onOpen(r.id)} title={r.reason}>
            {r.name}
          </button>
          {r.query_ref ? <div className="small muted mono">{r.query_ref}</div> : null}
        </>
      ),
    },
    { key: 'when', header: 'Quando', cell: (r) => <Time value={r.created_at} /> },
    { key: 'by', header: 'Por', cell: (r) => r.created_by ?? '—' },
    { key: 'devices', header: 'Dispositivos', align: 'right', cell: (r) => formatNumber(r.device_count) },
    {
      key: 'state',
      header: 'Situação',
      cell: (r) => (
        <span className="badge-row">
          <Badge tone={r.state === 'running' ? 'info' : 'success'}>{r.state === 'running' ? 'Em andamento' : 'Concluída'}</Badge>
          <RunCounts run={r} />
        </span>
      ),
    },
  ];

  return (
    <Card title="Histórico de execuções" subtitle="Clique numa execução para ver os resultados; “Abrir no editor” repete a consulta.">
      <DataTable<RunSummary>
        caption="Execuções das consultas ao vivo"
        columns={columns}
        rows={runs.data?.items}
        rowKey={(r) => r.id}
        loading={runs.loading}
        error={runs.data ? undefined : runs.error}
        onRetry={runs.reload}
        onRowClick={(r) => onOpen(r.id)}
        rowClassName={(r) => (r.id === selected ? 'row-selected' : undefined)}
        maxHeight="40vh"
        emptyTitle="Nenhuma execução ainda"
        empty={mine ? 'Você ainda não executou consultas.' : 'As consultas executadas aparecem aqui, com a situação por dispositivo.'}
        toolbar={
          <label className="check">
            <input
              type="checkbox"
              checked={mine}
              onChange={(e) => {
                setMine(e.target.checked);
                setOffset(0);
              }}
            />
            Somente minhas
          </label>
        }
        footer={
          runs.data && runs.data.total > PAGE ? (
            <OffsetPager total={runs.data.total} limit={PAGE} offset={offset} onChange={setOffset} />
          ) : null
        }
      />
    </Card>
  );
}
