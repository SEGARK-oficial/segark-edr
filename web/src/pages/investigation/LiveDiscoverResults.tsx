import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router';
import { liveDiscoverApi, type RunDetail, type RunDevice, type RunRow, type RunSummary } from '../../api/liveDiscover';
import { DataTable, type Column } from '../../components/DataTable';
import { Icon } from '../../components/icons';
import { Tabs } from '../../components/Tabs';
import { Badge, Button, Card, ErrorBox, InlineError, Loading, OffsetPager, SearchInput, Time } from '../../components/ui';
import { isAbort } from '../../lib/errors';
import { formatNumber, plural } from '../../lib/format';
import {
  COUNT_LABEL,
  COUNT_TONE,
  OUTCOME_GROUPS,
  OUTCOME_GROUP_HINT,
  OUTCOME_GROUP_LABEL,
  OUTCOME_GROUP_TONE,
  compareCells,
  deviceOutcomeLabel,
  outcomeGroup,
  outcomeLabel,
  outcomeTone,
  type OutcomeGroup,
} from './liveDiscoverModel';
import { useDebounced } from '../../hooks/useDebounced';
import { actionHref } from '../../lib/routes';

export const RESULT_PAGE = 200;

/** Per-state device counts of a run as badges (history list). */
export function RunCounts({ run }: { run: RunSummary }) {
  return (
    <span className="badge-row" aria-label="Situação por dispositivo">
      {Object.entries(run.counts)
        .filter(([, n]) => n > 0)
        .map(([k, n]) => (
          <Badge key={k} tone={COUNT_TONE[k] ?? 'neutral'}>
            {formatNumber(n)} {COUNT_LABEL[k] ?? k}
          </Badge>
        ))}
    </span>
  );
}

type View = 'linhas' | 'dispositivos';
type IndexedRow = RunRow & { key: string };

/**
 * Results of one run: a status summary per device (concluído / aguardando / sem resposta / erro),
 * then the merged rows (host column first; server-side paging and text filter, sort of the page on
 * screen, column picker) or the per-device table. Polls every `pollMs` while the run is incomplete.
 */
export function LiveDiscoverResults({
  runId,
  pollMs = 2000,
  onReopen,
}: {
  runId: string;
  pollMs?: number;
  /** "Abrir no editor": load this run's query back in the editor. */
  onReopen?: (run: RunSummary) => void;
}) {
  const [deviceId, setDeviceId] = useState('');
  const [text, setText] = useState('');
  const [column, setColumn] = useState('');
  const [view, setView] = useState<View>('linhas');
  const [status, setStatus] = useState<OutcomeGroup | null>(null);
  const q = useDebounced(text.trim(), 350);
  // The page offset belongs to one filter: a new filter starts at the first page (no extra fetch).
  const filterKey = `${deviceId}|${q}|${q ? column : ''}`;
  const [page, setPage] = useState({ key: filterKey, offset: 0 });
  const offset = page.key === filterKey ? page.offset : 0;
  const setOffset = (next: number) => setPage({ key: filterKey, offset: next });
  const [detail, setDetail] = useState<RunDetail | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<unknown>(null);

  useEffect(() => {
    let cancelled = false;
    let timer: number | undefined;
    let ctrl: AbortController | null = null;
    const load = async () => {
      ctrl = new AbortController();
      setLoading(true);
      try {
        const data = await liveDiscoverApi.run(
          runId,
          {
            offset,
            limit: RESULT_PAGE,
            device_id: deviceId || undefined,
            q: q || undefined,
            column: q && column ? column : undefined,
          },
          ctrl.signal,
        );
        if (cancelled) return;
        setDetail(data);
        setError(null);
        setLoading(false);
        if (!data.complete) timer = window.setTimeout(load, pollMs);
      } catch (err) {
        if (cancelled || isAbort(err)) return;
        setError(err);
        setLoading(false);
      }
    };
    void load();
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
      ctrl?.abort();
    };
  }, [runId, offset, deviceId, q, column, pollMs]);

  const columnsKey = (detail?.columns ?? []).join('\u0000');
  const rowColumns = useMemo<Column<IndexedRow>[]>(() => {
    const names = columnsKey ? columnsKey.split('\u0000') : [];
    return [
      {
        key: '__hostname',
        header: 'hostname',
        cell: (r) => r.hostname,
        sort: (a, b) => compareCells(a.hostname, b.hostname),
        className: 'nowrap',
      },
      ...names.map<Column<IndexedRow>>((c, j) => ({
        key: `c:${c}`,
        header: c,
        label: c,
        cell: (r) => <span className="ld-cell">{r.values[j] ?? ''}</span>,
        sort: (a, b) => compareCells(a.values[j], b.values[j]),
        className: 'mono',
      })),
    ];
  }, [columnsKey]);

  const groupCounts = useMemo(() => {
    const counts: Record<OutcomeGroup, number> = { done: 0, waiting: 0, noresponse: 0, error: 0 };
    for (const d of detail?.devices ?? []) counts[outcomeGroup(d.outcome)] += 1;
    return counts;
  }, [detail]);

  if (error && !detail) return <ErrorBox error={error} />;
  if (!detail) return <Loading text="Carregando resultados…" kind="card" />;
  const { run } = detail;
  const hostOf = new Map(detail.devices.map((d) => [d.device_id, d.hostname]));
  const rows: IndexedRow[] = detail.rows.map((r, i) => ({ ...r, key: `${r.device_id}-${detail.offset + i}` }));
  const devices = status ? detail.devices.filter((d) => outcomeGroup(d.outcome) === status) : detail.devices;
  const totalDevices = detail.devices.length;
  const answered = totalDevices - groupCounts.waiting;

  const exportCsv = async () => {
    setExporting(true);
    setExportError(null);
    try {
      await liveDiscoverApi.exportCsv(run.id, q ? { q, column: column || undefined } : undefined);
    } catch (err) {
      setExportError(err);
    } finally {
      setExporting(false);
    }
  };

  const showDevice = (id: string) => {
    setDeviceId(id);
    setView('linhas');
  };

  const deviceColumns: Column<RunDevice>[] = [
    {
      key: 'hostname',
      header: 'Dispositivo',
      sort: (a, b) => compareCells(a.hostname, b.hostname),
      cell: (d) => (
        <span className="ld-host-cell">
          <button
            type="button"
            className="link-button"
            title="Ver só as linhas deste dispositivo"
            onClick={() => showDevice(d.device_id)}
          >
            {d.hostname}
          </button>
          <Link className="small" to={actionHref(d.action_id)} title="Ação LiveQuery deste dispositivo">
            ação
          </Link>
        </span>
      ),
    },
    {
      key: 'outcome',
      header: 'Situação',
      sort: (a, b) => compareCells(outcomeLabel(a.outcome), outcomeLabel(b.outcome)),
      cell: (d) => <Badge tone={outcomeTone(d.outcome)}>{deviceOutcomeLabel(d)}</Badge>,
    },
    {
      key: 'rows',
      header: 'Linhas',
      align: 'right',
      sort: (a, b) => (a.rows ?? -1) - (b.rows ?? -1),
      cell: (d) => (d.rows === null ? '—' : formatNumber(d.rows)),
    },
    {
      key: 'message',
      header: 'Mensagem do agente',
      className: 'small ld-message',
      cell: (d) => d.message || <span className="muted">—</span>,
    },
    {
      key: 'finished',
      header: 'Terminou em',
      sort: (a, b) => compareCells(a.finished_at ?? '', b.finished_at ?? ''),
      cell: (d) => <Time value={d.finished_at} />,
    },
  ];

  const rowsEmpty =
    detail.columns.length === 0
      ? detail.complete
        ? 'Nenhum dispositivo devolveu linhas. Veja a aba Dispositivos para o motivo de cada um.'
        : 'Aguardando os dispositivos responderem…'
      : q
        ? 'Nenhuma linha corresponde ao filtro.'
        : 'Nenhuma linha nesta página.';

  return (
    <Card
      title={`Resultados: ${run.name}`}
      className="ld-results"
      actions={
        <div className="button-row">
          {onReopen ? (
            <Button size="sm" icon="terminal" onClick={() => onReopen(run)} title="Carrega a consulta e os parâmetros desta execução">
              Abrir no editor
            </Button>
          ) : null}
          <Button size="sm" icon="install" onClick={exportCsv} loading={exporting} title="Até 100 000 linhas; a exportação é auditada">
            {exporting ? 'Exportando…' : q ? 'Exportar CSV (filtrado)' : 'Exportar CSV'}
          </Button>
        </div>
      }
    >
      <div className="stack">
        <p className="small muted ld-run-meta">
          <Badge tone={detail.complete ? 'success' : 'info'}>{detail.complete ? 'Concluída' : 'Em andamento…'}</Badge>{' '}
          {run.created_by ? `por ${run.created_by} · ` : ''}
          <Time value={run.created_at} /> · {plural(run.device_count, 'dispositivo', 'dispositivos')}
          {run.sql_modified ? ' · SQL editado' : ''} · motivo: {run.reason}
        </p>

        <div className="ld-summary" role="group" aria-label="Resumo por situação">
          {OUTCOME_GROUPS.map((g) => (
            <button
              key={g}
              type="button"
              className={`ld-stat ld-stat-${OUTCOME_GROUP_TONE[g]}${status === g ? ' active' : ''}`}
              aria-pressed={status === g}
              title={`${OUTCOME_GROUP_HINT[g]} Clique para listar esses dispositivos.`}
              onClick={() => {
                setStatus(status === g ? null : g);
                setView('dispositivos');
              }}
            >
              <span className="ld-stat-value">{formatNumber(groupCounts[g])}</span>
              <span className="ld-stat-label">{OUTCOME_GROUP_LABEL[g]}</span>
            </button>
          ))}
          <div className="ld-stat ld-stat-rows">
            <span className="ld-stat-value">{formatNumber(detail.total_rows)}</span>
            <span className="ld-stat-label">{q || deviceId ? 'Linhas no filtro' : 'Linhas'}</span>
          </div>
        </div>
        {totalDevices > 0 ? (
          <div
            className="ld-progress"
            role="progressbar"
            aria-label="Dispositivos que já responderam"
            aria-valuemin={0}
            aria-valuemax={totalDevices}
            aria-valuenow={answered}
            aria-valuetext={`${answered} de ${totalDevices}`}
          >
            <span style={{ width: `${(answered / totalDevices) * 100}%` }} />
          </div>
        ) : null}
        {!detail.complete && run.counts.pending > 0 ? (
          <p className="small muted">
            Cada agente busca novas ordens periodicamente (em segundos quando ativo, até cerca de 5 minutos quando
            ocioso); dispositivos “Na fila” ainda não buscaram a consulta.
          </p>
        ) : null}
        <InlineError error={exportError} />
        {error ? <InlineError error={error} /> : null}

        <Tabs<View>
          label="Visão dos resultados"
          current={view}
          onChange={setView}
          tabs={[
            { key: 'linhas', label: `Linhas (${formatNumber(detail.total_rows)})` },
            { key: 'dispositivos', label: `Dispositivos (${formatNumber(totalDevices)})` },
          ]}
        >
          {view === 'linhas' ? (
            <DataTable<IndexedRow>
              caption="Linhas devolvidas pelos dispositivos"
              columns={rowColumns}
              rows={rows}
              rowKey={(r) => r.key}
              storageKey={`live-discover.${run.query_ref ?? 'adhoc'}`}
              maxHeight="62vh"
              emptyTitle={detail.columns.length === 0 && !detail.complete ? 'Aguardando' : 'Sem linhas'}
              empty={rowsEmpty}
              toolbar={
                <div className="ld-rows-toolbar" role="search" aria-label="Filtrar resultados">
                  <SearchInput
                    label="Filtrar linhas"
                    placeholder="Filtrar linhas…"
                    value={text}
                    onChange={(e) => setText(e.target.value)}
                  />
                  <select aria-label="Coluna do filtro" value={column} onChange={(e) => setColumn(e.target.value)}>
                    <option value="">Todas as colunas</option>
                    {detail.columns.map((c) => (
                      <option key={c} value={c}>
                        {c}
                      </option>
                    ))}
                  </select>
                  {deviceId ? (
                    <button
                      type="button"
                      className="ld-chip"
                      aria-label={`Remover o filtro de dispositivo (${hostOf.get(deviceId) ?? deviceId})`}
                      title="A exportação CSV inclui todos os dispositivos"
                      onClick={() => setDeviceId('')}
                    >
                      Dispositivo: <span className="mono">{hostOf.get(deviceId) ?? deviceId}</span>
                      <Icon name="close" size={12} />
                    </button>
                  ) : null}
                  {loading ? <span className="spinner" aria-hidden="true" /> : null}
                </div>
              }
              footer={
                detail.columns.length > 0 ? (
                  <>
                    <span>Ordenar pelo cabeçalho vale para a página na tela.</span>
                    <OffsetPager
                      total={detail.total_rows}
                      limit={detail.limit || RESULT_PAGE}
                      offset={offset}
                      onChange={setOffset}
                    />
                  </>
                ) : null
              }
            />
          ) : (
            <DataTable<RunDevice>
              caption="Dispositivos da execução"
              columns={deviceColumns}
              rows={devices}
              rowKey={(d) => d.device_id}
              rowClassName={(d) => (d.device_id === deviceId ? 'row-selected' : undefined)}
              maxHeight="62vh"
              emptyTitle="Nenhum dispositivo"
              empty="Nenhum dispositivo nesta situação."
              toolbar={
                status ? (
                  <button
                    type="button"
                    className="ld-chip"
                    aria-label={`Remover o filtro de situação (${OUTCOME_GROUP_LABEL[status]})`}
                    onClick={() => setStatus(null)}
                  >
                    Situação: {OUTCOME_GROUP_LABEL[status]}
                    <Icon name="close" size={12} />
                  </button>
                ) : undefined
              }
            />
          )}
        </Tabs>
      </div>
    </Card>
  );
}
