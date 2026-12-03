import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useSearchParams } from 'react-router';
import type { HuntRun } from '../../api/hunt';
import { CopyButton } from '../../components/CopyButton';
import { ColumnPicker, DataTable, type Column } from '../../components/DataTable';
import { Icon } from '../../components/icons';
import { SidePanel } from '../../components/SidePanel';
import { Button, SearchInput, Segmented, Select } from '../../components/ui';
import { useDebounced } from '../../hooks/useDebounced';
import { formatNumber, plural } from '../../lib/format';
import { readPref, writePref } from '../../lib/theme';
import { ValueCell, type RowContext } from './Cells';
import { aroundInstant, formatInZone, parseUtc, zoneLabel, type Period, type Zone } from './period';
import { TimeHistogram, bucketize, serverBuckets } from './TimeHistogram';
import { applyFilters, cellText, columnKind, resultFiltersFromParams, resultFiltersToParams, type ResultFilter } from './values';

type Density = 'compact' | 'comfortable';
const DENSITY_KEY = 'openedr.queries.density';
const ROW_HEIGHT: Record<Density, number> = { compact: 32, comfortable: 44 };

export type ColumnPreset = 'essential' | 'process' | 'network' | 'all';
const PRESET_LABEL: Record<ColumnPreset, string> = {
  essential: 'Essenciais',
  process: 'Processo',
  network: 'Rede',
  all: 'Todas as colunas',
};
const ESSENTIAL = ['time', 'device_name', 'user_name', 'process_name', 'process_path', 'process_command_line', 'parent_name', 'action', 'dst_ip', 'dst_port', 'query', 'file_path', 'rule_name', 'severity', 'message'];

/** Which columns a preset shows (never none: a preset that matches nothing shows the first eight). */
export function presetColumns(names: string[], preset: ColumnPreset, timeColumn: string | null): string[] {
  const keep = (test: (n: string) => boolean) => names.filter((n) => n === timeColumn || n === 'device_name' || test(n));
  let picked: string[];
  if (preset === 'all') picked = names;
  else if (preset === 'process') picked = keep((n) => /^(process_|parent_|user_|action$)/.test(n));
  else if (preset === 'network') picked = keep((n) => /^(src_|dst_|sni|query|resolver|direction|protocol|bytes_|process_name|process_path)/.test(n));
  else picked = names.filter((n) => ESSENTIAL.includes(n) || n === timeColumn);
  const body = picked.filter((n) => n !== timeColumn && n !== 'device_name');
  return body.length > 0 || preset === 'all' ? picked : names.slice(0, 8);
}

function compare(a: unknown, b: unknown): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  return cellText(a).localeCompare(cellText(b), 'pt-BR', { numeric: true });
}

function rowTitle(columns: string[], row: unknown[], index: number): string {
  for (const n of ['rule_name', 'process_name', 'query', 'file_path', 'dst_ip', 'device_name']) {
    const i = columns.indexOf(n);
    if (i >= 0 && row[i]) return cellText(row[i]);
  }
  return `Linha ${index + 1}`;
}

/** The fixed columns' widths (CSS custom properties on the table wrapper, queries.css). */
const OPEN_W = 'var(--q-open-w)';
const TIME_W = 'var(--q-time-w)';

type R = { row: unknown[]; index: number };

/**
 * The result of a data lake run, in Shneiderman's order: the histogram (overview), the quick filter and columns
 * (filter), the dense virtualised table and the drawer (details on demand). Everything the viewer chose is in the URL
 * except the density, which is a preference. Filters here act on the rows that arrived; only "Refazer a consulta"
 * asks the server again.
 */
export function ResultsView({
  run,
  rows,
  zone,
  limit,
  onZone,
  onPeriod,
  onExport,
}: {
  run: HuntRun;
  rows: unknown[][];
  zone: Zone;
  /** The limit the run asked for (rows beyond it are not there). */
  limit: number;
  onZone: (zone: Zone) => void;
  /** A new interval (the histogram, "±5 min"): the page runs the query again, with the SQL on screen. */
  onPeriod: (period: Period) => void;
  onExport: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const setRef = useRef(setParams);
  setRef.current = setParams;
  const [density, setDensityState] = useState<Density>(() => readPref(DENSITY_KEY, ['compact', 'comfortable'] as const, 'compact'));
  const setDensity = (d: Density) => {
    setDensityState(d);
    writePref(DENSITY_KEY, d);
  };

  const names = useMemo(() => run.columns.map((c) => c.name), [run.columns]);
  const quick = params.get('rq') ?? '';
  const [quickText, setQuickText] = useState(quick);
  const quickDebounced = useDebounced(quickText, 200);
  const filters = useMemo(() => resultFiltersFromParams(params), [params]);
  const preset = (['essential', 'process', 'network', 'all'] as const).find((p) => p === params.get('cp')) ?? 'essential';
  const custom = params.get('cols');
  const zoomParam = params.get('zf');
  const zoom = useMemo(() => {
    const m = /^(\d+)\.\.(\d+)$/.exec(zoomParam ?? '');
    return m ? { from: Number(m[1]), to: Number(m[2]) } : null;
  }, [zoomParam]);
  const shown = useMemo(() => {
    if (custom !== null) return names.filter((n) => custom.split(',').includes(n));
    return presetColumns(names, preset, run.time_column);
  }, [names, custom, preset, run.time_column]);
  const rowParam = params.get('row');
  const open = rowParam !== null && /^\d+$/.test(rowParam) && Number(rowParam) < rows.length ? Number(rowParam) : null;

  // Writes go through the latest setter, so this callback (and the columns built on it) is not recreated per keystroke.
  const patch = useCallback((fn: (p: URLSearchParams) => void, replace = true) => {
    setRef.current(
      (prev) => {
        const next = new URLSearchParams(prev);
        fn(next);
        return next;
      },
      { replace },
    );
  }, []);

  useEffect(() => {
    if (quickDebounced === quick) return;
    patch((p) => (quickDebounced ? p.set('rq', quickDebounced) : p.delete('rq')));
    // Only the typed text drives the write.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [quickDebounced]);

  const timeIdx = run.time_column ? names.indexOf(run.time_column) : -1;
  const deviceIdx = names.indexOf('device_id');
  const filtered = useMemo(() => applyFilters(rows, run.columns, filters, quick), [rows, run.columns, filters, quick]);
  const visible = useMemo(() => {
    if (!zoom || timeIdx < 0) return filtered;
    return filtered.filter(({ row }) => {
      const t = parseUtc(cellText(row[timeIdx]));
      return t >= zoom.from && t < zoom.to;
    });
  }, [filtered, zoom, timeIdx]);

  const capped = run.truncated || rows.length >= limit;
  const winFrom = parseUtc(run.from);
  const winTo = parseUtc(run.to);
  const buckets = useMemo(() => {
    if (run.histogram && run.histogram.length > 0) return serverBuckets(run.histogram, winTo);
    if (timeIdx < 0) return [];
    const times = filtered.flatMap(({ row }) => {
      const t = parseUtc(cellText(row[timeIdx]));
      return Number.isNaN(t) ? [] : [t];
    });
    return bucketize(times, winFrom, winTo);
  }, [run.histogram, filtered, timeIdx, winFrom, winTo]);
  const server = Boolean(run.histogram && run.histogram.length > 0);
  const loaded = buckets.reduce((s, b) => s + b.count, 0);

  const [focusChips, setFocusChips] = useState(0);
  const chips = useRef<HTMLUListElement>(null);
  useEffect(() => {
    if (focusChips > 0 && (document.activeElement === document.body || !document.activeElement)) chips.current?.focus();
  }, [focusChips]);

  const addFilter = useCallback(
    (column: string, value: string, op: 'eq' | 'neq') => {
      patch((p) => {
        const list: ResultFilter[] = [...resultFiltersFromParams(p).filter((f) => !(f.column === column && f.value === value)), { column, op, value }];
        resultFiltersToParams(list, p);
        p.delete('row');
      });
      setFocusChips((n) => n + 1);
    },
    [patch],
  );
  const removeFilter = (f: ResultFilter) =>
    patch((p) => resultFiltersToParams(resultFiltersFromParams(p).filter((x) => !(x.column === f.column && x.value === f.value && x.op === f.op)), p));

  const contextOf = useCallback(
    (row: unknown[]): RowContext => ({
      deviceId: deviceIdx >= 0 ? cellText(row[deviceIdx]) || null : null,
      time: timeIdx >= 0 ? cellText(row[timeIdx]) || null : null,
    }),
    [deviceIdx, timeIdx],
  );

  const columns: Column<R>[] = useMemo(() => {
    const lead: Column<R> = {
      key: '#',
      header: <span className="sr-only">Detalhes</span>,
      label: 'Detalhes',
      width: OPEN_W,
      sticky: '0',
      cell: ({ index }) => (
        <button
          type="button"
          className="btn-icon q-open"
          aria-label={`Abrir os detalhes da linha ${index + 1}`}
          onClick={() =>
            patch((p) => {
              p.set('row', String(index));
              p.delete('panel');
            }, false)
          }
        >
          <Icon name="chevronRight" size={14} />
        </button>
      ),
    };
    const data = shown.map((name, k): Column<R> => {
      const i = names.indexOf(name);
      const type = run.columns[i]?.type ?? '';
      const kind = columnKind(name, type);
      const isTime = kind === 'time';
      const fixed = k === 0 && name === run.time_column;
      return {
        key: name,
        header: (
          <span className="mono" title={type}>
            {name}
            {isTime ? <span className="q-zone"> ({zoneLabel(zone)})</span> : null}
          </span>
        ),
        label: name,
        align: kind === 'number' ? 'right' : undefined,
        sticky: fixed ? OPEN_W : undefined,
        width: fixed ? TIME_W : undefined,
        sort: (a, b) => compare(a.row[i], b.row[i]),
        cell: ({ row }) => <ValueCell column={name} type={type} value={row[i]} zone={zone} context={contextOf(row)} onFilter={addFilter} />,
      };
    });
    return [lead, ...data];
  }, [shown, names, run.columns, run.time_column, zone, patch, contextOf, addFilter]);

  const hidden = useMemo(() => new Set(names.filter((n) => !shown.includes(n))), [names, shown]);
  const toggleColumn = (name: string) =>
    patch((p) => {
      const next = hidden.has(name) ? [...shown, name] : shown.filter((n) => n !== name);
      p.set('cols', names.filter((n) => next.includes(n)).join(','));
    });

  const total = rows.length;
  const detail = open !== null ? rows[open] : null;
  const position = open !== null ? visible.findIndex((v) => v.index === open) : -1;
  const goTo = (index: number) => patch((p) => p.set('row', String(index)));
  const around = detail && timeIdx >= 0 ? aroundInstant(cellText(detail[timeIdx])) : null;

  const zoomLabel = zoom ? `${formatInZone(zoom.from, zone).slice(5, 16)}–${formatInZone(zoom.to, zone).slice(5, 16)}` : '';
  const histogramCaption = server
    ? `Distribuição do período inteiro (${formatNumber(loaded)} eventos).`
    : capped
      ? `Distribuição das ${formatNumber(loaded)} linhas carregadas (resultado cortado no limite de ${formatNumber(limit)}).`
      : `Eventos por período (${plural(loaded, 'linha', 'linhas')}).`;

  return (
    <div className="q-results">
      {capped ? (
        <p className="q-note" role="note">
          <Icon name="warning" size={14} />
          <span>
            Mostrando {formatNumber(total)} linhas (limite {formatNumber(limit)}
            {run.truncated ? ', cortado pelo servidor em 10.000 linhas ou 8 MiB' : ''}). Pode haver mais
            {run.progress?.total_rows_approx ? ` (a consulta tinha cerca de ${formatNumber(run.progress.total_rows_approx)} linhas a ler)` : ''}: refine a consulta, o período ou o limite.
          </span>
        </p>
      ) : null}
      {buckets.length > 0 ? (
        <TimeHistogram
          buckets={buckets}
          zone={zone}
          caption={histogramCaption}
          capped={capped && !server}
          onZoom={(from, to) => patch((p) => p.set('zf', `${Math.round(from)}..${Math.round(to)}`))}
          onRerun={onPeriod}
        />
      ) : null}

      <div className="q-toolbar" role="group" aria-label="Filtro e colunas do resultado">
        <SearchInput label="Filtro rápido" placeholder="Filtro rápido nas linhas" value={quickText} onChange={(e) => setQuickText(e.target.value)} />
        <label className="q-inline">
          <span className="field-label">Colunas</span>
          <Select
            value={custom !== null ? 'custom' : preset}
            onChange={(e) =>
              patch((p) => {
                p.delete('cols');
                p.set('cp', e.target.value);
              })
            }
            aria-label="Conjunto de colunas"
          >
            {(Object.keys(PRESET_LABEL) as ColumnPreset[]).map((k) => (
              <option key={k} value={k}>
                {PRESET_LABEL[k]}
              </option>
            ))}
            {custom !== null ? <option value="custom">Personalizado</option> : null}
          </Select>
        </label>
        <ColumnPicker columns={names.map((n) => ({ key: n, label: n }))} hidden={hidden} onToggle={toggleColumn} />
        <Segmented<Density>
          legend="Densidade"
          value={density}
          onChange={setDensity}
          options={[
            { value: 'compact', label: 'Compacta' },
            { value: 'comfortable', label: 'Confortável' },
          ]}
        />
        <Segmented<Zone>
          legend="Fuso dos horários"
          value={zone}
          onChange={onZone}
          options={[
            { value: 'utc', label: 'UTC' },
            { value: 'local', label: 'Local' },
          ]}
        />
        <span className="q-count num" role="status">
          {visible.length === total ? plural(total, 'linha', 'linhas') : `${formatNumber(visible.length)} de ${plural(total, 'linha', 'linhas')}`}
        </span>
        <Button icon="download" size="sm" onClick={onExport}>
          Exportar CSV (todas as {formatNumber(total)} linhas)
        </Button>
      </div>

      {filters.length > 0 || zoom ? (
        <div className="q-filters-bar">
          <span className="small muted">Filtros sobre as {formatNumber(total)} linhas carregadas:</span>
          <ul className="q-chips" aria-label="Filtros ativos" tabIndex={-1} ref={chips}>
            {zoom ? (
              <li>
                <button type="button" className="q-chip" onClick={() => patch((p) => p.delete('zf'))} aria-label={`Remover o zoom ${zoomLabel}`}>
                  Zoom: {zoomLabel}
                  <Icon name="close" size={12} />
                </button>
              </li>
            ) : null}
            {filters.map((f) => (
              <li key={`${f.column}${f.op}${f.value}`}>
                <button type="button" className="q-chip" onClick={() => removeFilter(f)} aria-label={`Remover o filtro ${f.column} ${f.op === 'eq' ? '=' : '!='} ${f.value}`}>
                  <span className="mono">{f.column}</span> {f.op === 'eq' ? '=' : '!='} <span className="mono">{f.value.length > 40 ? `${f.value.slice(0, 39)}…` : f.value}</span>
                  <Icon name="close" size={12} />
                </button>
              </li>
            ))}
          </ul>
          {zoom ? (
            <Button size="sm" onClick={() => onPeriod({ preset: 'custom', from: new Date(zoom.from).toISOString(), to: new Date(zoom.to).toISOString() })}>
              Refazer a consulta neste intervalo
            </Button>
          ) : null}
        </div>
      ) : null}

      <div className={`q-table q-d-${density}`}>
        <DataTable<R>
          caption="Resultado da consulta"
          columns={columns}
          rows={visible}
          rowKey={(r) => String(r.index)}
          rowHeight={ROW_HEIGHT[density]}
          maxHeight="65vh"
          rowClassName={(r) => (r.index === open ? 'is-selected' : undefined)}
          rowCurrent={(r) => r.index === open}
          emptyTitle="Nenhuma linha"
          empty={total === 0 ? 'A consulta não devolveu linhas neste período. Amplie o período ou afrouxe os filtros.' : 'Nenhuma linha passa pelos filtros: remova um deles.'}
        />
      </div>

      {open !== null && detail
        ? createPortal(
            <SidePanel
              label={`Linha ${open + 1} de ${formatNumber(total)}`}
              title={rowTitle(names, detail, open)}
              focusKey={`row-${open}`}
              onClose={() => patch((p) => p.delete('row'), false)}
              actions={
                <>
                  <Button size="sm" disabled={position <= 0} onClick={() => goTo(visible[position - 1].index)}>
                    Anterior
                  </Button>
                  <Button size="sm" disabled={position < 0 || position >= visible.length - 1} onClick={() => goTo(visible[position + 1].index)}>
                    Próxima
                  </Button>
                  {around ? (
                    <Button size="sm" onClick={() => onPeriod(around)} title="Refaz a consulta, com o SQL que está no editor, de 5 min antes a 5 min depois">
                      ±5 min ao redor deste evento
                    </Button>
                  ) : null}
                  <CopyButton
                    value={JSON.stringify(Object.fromEntries(names.map((n, i) => [n, detail[i]])), null, 2)}
                    label="Copiar linha (JSON)"
                    className="btn btn-small"
                  />
                </>
              }
            >
              <dl className="q-fields">
                {names.map((name, i) => (
                  <div key={name} className="q-field">
                    <dt className="mono">{name}</dt>
                    <dd>
                      <ValueCell column={name} type={run.columns[i]?.type ?? ''} value={detail[i]} zone={zone} context={contextOf(detail)} onFilter={addFilter} full />
                      {columnKind(name, run.columns[i]?.type ?? '') === 'time' && detail[i] ? (
                        <span className="muted small">
                          {' '}
                          ({formatInZone(cellText(detail[i]), zone === 'utc' ? 'local' : 'utc', true)} {zone === 'utc' ? 'local' : 'UTC'})
                        </span>
                      ) : null}
                    </dd>
                  </div>
                ))}
              </dl>
            </SidePanel>,
            document.body,
          )
        : null}
    </div>
  );
}
