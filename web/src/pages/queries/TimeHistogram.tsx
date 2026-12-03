import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { niceScale } from '../../components/charts';
import '../../components/charts.css';
import { formatNumber } from '../../lib/format';
import { formatInZone, parseUtc, type Period, type Zone } from './period';

const BUCKETS = 48;

export interface Bucket {
  start: number;
  end: number;
  count: number;
}

/** Events per slice of the window (the contract's `time_column`), oldest on the left. */
export function bucketize(times: number[], from: number, to: number, n = BUCKETS): Bucket[] {
  if (!(to > from)) return [];
  const size = (to - from) / n;
  const out: Bucket[] = Array.from({ length: n }, (_, i) => ({ start: from + i * size, end: from + (i + 1) * size, count: 0 }));
  for (const t of times) {
    if (t < from || t > to) continue;
    out[Math.min(n - 1, Math.floor((t - from) / size))].count += 1;
  }
  return out;
}

/** Buckets the server computed for the whole window (`histogram: [{t, count}]`, `t` the start of each slice). */
export function serverBuckets(items: { t: string; count: number }[], to: number): Bucket[] {
  const starts = items.map((i) => parseUtc(i.t));
  return items.map((item, i) => ({ start: starts[i], end: i + 1 < items.length ? starts[i + 1] : to, count: item.count }));
}

/**
 * The time overview of a result. A bar (click or Enter; Shift extends from the last one) zooms the rows on screen, or
 * asks the server again when the rows were cut; dragging across bars asks the server for that interval. The period
 * fields do the same without dragging. Arrow keys move between bars.
 */
export function TimeHistogram({
  buckets,
  zone,
  caption,
  capped,
  onZoom,
  onRerun,
}: {
  buckets: Bucket[];
  zone: Zone;
  caption: string;
  /** The result was cut: what is drawn is only the rows that arrived. */
  capped: boolean;
  /** A slice picked by click: filters the loaded rows. */
  onZoom: (from: number, to: number) => void;
  /** An interval to run the query again on. */
  onRerun: (period: Period) => void;
}) {
  const [drag, setDrag] = useState<{ a: number; b: number } | null>(null);
  const [active, setActive] = useState(0);
  const dragging = useRef(false);
  const anchor = useRef<number | null>(null);
  const suppress = useRef(false);
  const dragRef = useRef(drag);
  dragRef.current = drag;
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const rerunRef = useRef<(a: number, b: number) => void>(() => undefined);
  rerunRef.current = (a, b) => {
    const lo = Math.min(a, b);
    const hi = Math.max(a, b);
    onRerun({ preset: 'custom', from: new Date(buckets[lo].start).toISOString(), to: new Date(buckets[hi].end).toISOString() });
  };

  useEffect(() => {
    const up = () => {
      if (!dragging.current) return;
      dragging.current = false;
      const d = dragRef.current;
      setDrag(null);
      if (d && d.a !== d.b) {
        suppress.current = true;
        // The click that follows the release belongs to the drag; it must not stay armed if no click comes.
        window.setTimeout(() => {
          suppress.current = false;
        }, 0);
        rerunRef.current(d.a, d.b);
      }
    };
    window.addEventListener('pointerup', up);
    return () => window.removeEventListener('pointerup', up);
  }, []);

  const peak = useMemo(() => Math.max(0, ...buckets.map((b) => b.count)), [buckets]);
  if (buckets.length === 0) return null;
  const total = buckets.reduce((s, b) => s + b.count, 0);
  const ticks = niceScale(peak);
  const top = ticks[ticks.length - 1];
  const every = Math.ceil(buckets.length / 6);
  const label = (b: Bucket) => `${formatInZone(b.start, zone)} a ${formatInZone(b.end, zone)}`;
  const inDrag = (i: number) => (drag ? i >= Math.min(drag.a, drag.b) && i <= Math.max(drag.a, drag.b) : false);
  const nonEmpty = buckets.flatMap((b, i) => (b.count > 0 ? [i] : []));
  const roving = nonEmpty.includes(active) ? active : (nonEmpty[0] ?? 0);

  const pick = (i: number, shift: boolean) => {
    const from = shift && anchor.current !== null ? anchor.current : i;
    anchor.current = i;
    const lo = Math.min(from, i);
    const hi = Math.max(from, i);
    if (capped) rerunRef.current(from, i);
    else onZoom(buckets[lo].start, buckets[hi].end);
  };

  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const at = nonEmpty.indexOf(roving);
    let next = -1;
    if (e.key === 'ArrowRight') next = nonEmpty[Math.min(nonEmpty.length - 1, at + 1)];
    else if (e.key === 'ArrowLeft') next = nonEmpty[Math.max(0, at - 1)];
    else if (e.key === 'Home') next = nonEmpty[0];
    else if (e.key === 'End') next = nonEmpty[nonEmpty.length - 1];
    if (next < 0 || next === undefined) return;
    e.preventDefault();
    setActive(next);
    refs.current[next]?.focus();
  };

  return (
    <figure className={`histogram-figure trend q-hist${capped ? ' is-capped' : ''}`}>
      <figcaption className="q-hist-caption small">{caption}</figcaption>
      <div className="trend-y" aria-hidden="true">
        {ticks.map((t) => (
          <span key={t} style={{ bottom: `${(t / top) * 100}%` }}>
            {formatNumber(t)}
          </span>
        ))}
      </div>
      <div className="trend-plot">
        <div className="trend-grid" aria-hidden="true">
          {ticks.map((t) => (
            <span key={t} style={{ bottom: `${(t / top) * 100}%` }} />
          ))}
        </div>
        <div
          className="histogram"
          role="group"
          aria-label={`Eventos por período, ${formatNumber(total)} no total. Setas movem entre as barras; Enter filtra as linhas carregadas ou refaz a consulta no intervalo.`}
          onKeyDown={onKey}
        >
          {buckets.map((b, i) =>
            b.count > 0 ? (
              <button
                key={b.start}
                ref={(el) => {
                  refs.current[i] = el;
                }}
                type="button"
                tabIndex={i === roving ? 0 : -1}
                className={`hist-col${inDrag(i) ? ' is-selected' : ''}`}
                title={`${label(b)}: ${formatNumber(b.count)} eventos`}
                aria-label={`${label(b)}: ${formatNumber(b.count)} eventos. ${capped ? 'Refazer a consulta neste intervalo' : 'Filtrar as linhas por este intervalo'}`}
                onFocus={() => setActive(i)}
                onPointerDown={() => {
                  dragging.current = true;
                  setDrag({ a: i, b: i });
                }}
                onPointerEnter={() => {
                  if (dragging.current) setDrag((d) => (d ? { a: d.a, b: i } : d));
                }}
                onClick={(e) => {
                  if (suppress.current) {
                    suppress.current = false;
                    return;
                  }
                  pick(i, e.shiftKey);
                }}
              >
                <span className="hist-stack" style={{ height: `${(b.count / top) * 100}%` }}>
                  <span className="fill-primary" style={{ height: '100%' }} />
                </span>
              </button>
            ) : (
              <span key={b.start} className="hist-col" aria-hidden="true" />
            ),
          )}
        </div>
        <div className="trend-x" aria-hidden="true" style={{ gridTemplateColumns: `repeat(${buckets.length}, minmax(0, 1fr))` }}>
          {buckets.map((b, i) => (
            <span key={b.start}>{i % every === 0 ? formatInZone(b.start, zone).slice(5, 16) : ''}</span>
          ))}
        </div>
      </div>
    </figure>
  );
}
