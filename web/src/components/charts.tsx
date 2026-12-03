import { useMemo, useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import type { HistogramBucket, SeverityHistogram } from '../api/console';
import type { Severity } from '../api/types';
import { formatNumber, parseDate } from '../lib/format';
import { SEVERITIES, SEVERITY_LABEL } from '../lib/labels';
import './charts.css';

const DAY = new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: '2-digit' });
const HOUR = new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

export function bucketLabel(ts: string, bucket: 'hour' | 'day'): string {
  const d = parseDate(ts);
  if (!d) return ts;
  return bucket === 'day' ? DAY.format(d) : HOUR.format(d);
}

export function bucketRange(b: HistogramBucket, bucket: 'hour' | 'day'): { from: string; to: string } {
  const start = parseDate(b.ts) ?? new Date();
  const end = new Date(start.getTime() + (bucket === 'day' ? 86_400_000 : 3_600_000));
  return { from: start.toISOString(), to: end.toISOString() };
}

function total(counts: Partial<Record<Severity, number>>): number {
  return SEVERITIES.reduce((s, sev) => s + (counts[sev] ?? 0), 0);
}

const COMPACT = new Intl.NumberFormat('pt-BR', { notation: 'compact', maximumFractionDigits: 1 });
const CLOCK = new Intl.DateTimeFormat('pt-BR', { hour: '2-digit', minute: '2-digit' });

/** A round top for the value axis and its ticks (0 and four equal steps of 1, 2, 2.5 or 5 × 10^n). */
export function niceScale(peak: number, steps = 4): number[] {
  const raw = Math.max(1, peak) / steps;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const norm = raw / mag;
  const step = Math.max(1, (norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 2.5 ? 2.5 : norm <= 5 ? 5 : 10) * mag);
  return Array.from({ length: steps + 1 }, (_, i) => Math.round(i * step * 100) / 100);
}

/** The time axis: a label every few columns (about eight), the date only where the day changes. */
export function axisLabels(items: { ts: string }[], bucket: 'hour' | 'day', wanted = 8): string[] {
  const every = Math.max(1, Math.ceil(items.length / wanted));
  let lastDay = '';
  return items.map((b, i) => {
    if (i % every !== 0) return '';
    const d = parseDate(b.ts);
    if (!d) return '';
    const day = DAY.format(d);
    if (bucket === 'day') return day;
    const text = day !== lastDay ? `${day} ${CLOCK.format(d)}` : CLOCK.format(d);
    lastDay = day;
    return text;
  });
}

/**
 * Detections per bucket, stacked by severity (critical on top), with a value axis, grid lines and a time axis. Each
 * column says its counts on hover and filters its period on click.
 */
export function SeverityHistogramChart({
  data,
  onSelect,
  label = 'Detecções por período e severidade',
}: {
  data: SeverityHistogram;
  onSelect?: (b: HistogramBucket) => void;
  label?: string;
}) {
  const ticks = useMemo(() => niceScale(Math.max(0, ...data.items.map((b) => total(b.counts)))), [data]);
  const top = ticks[ticks.length - 1];
  const labels = useMemo(() => axisLabels(data.items, data.bucket), [data]);
  const sum = data.items.reduce((s, b) => s + total(b.counts), 0);
  return (
    <figure className="histogram-figure trend">
      <div className="trend-y" aria-hidden="true">
        {ticks.map((t) => (
          <span key={t} style={{ bottom: `${(t / top) * 100}%` }}>
            {COMPACT.format(t)}
          </span>
        ))}
      </div>
      <div className="trend-plot">
        <div className="trend-grid" aria-hidden="true">
          {ticks.map((t) => (
            <span key={t} style={{ bottom: `${(t / top) * 100}%` }} />
          ))}
        </div>
        <div className="histogram" role="group" aria-label={`${label}: ${formatNumber(sum)} no total`}>
          {data.items.map((b) => {
            const n = total(b.counts);
            const parts = SEVERITIES.filter((s) => (b.counts[s] ?? 0) > 0)
              .map((s) => `${formatNumber(b.counts[s])} ${SEVERITY_LABEL[s].toLowerCase()}`)
              .join(', ');
            const text = `${bucketLabel(b.ts, data.bucket)}: ${formatNumber(n)} detecções${parts ? ` (${parts})` : ''}`;
            const stack = (
              <span className="hist-stack" style={{ height: `${(n / top) * 100}%` }}>
                {[...SEVERITIES].reverse().map((s) =>
                  b.counts[s] ? (
                    <span key={s} className={`fill-${s}`} style={{ height: `${((b.counts[s] ?? 0) / n) * 100}%` }} />
                  ) : null,
                )}
              </span>
            );
            return onSelect && n > 0 ? (
              <button key={b.ts} type="button" className="hist-col" title={text} aria-label={`${text}. Filtrar este período`} onClick={() => onSelect(b)}>
                {stack}
              </button>
            ) : (
              <span key={b.ts} className="hist-col" title={text} aria-label={text} role="img">
                {stack}
              </span>
            );
          })}
        </div>
        <div className="trend-x" aria-hidden="true" style={{ gridTemplateColumns: `repeat(${Math.max(1, data.items.length)}, minmax(0, 1fr))` }}>
          {labels.map((text, i) => (
            <span key={data.items[i].ts}>{text}</span>
          ))}
        </div>
      </div>
      <figcaption className="sr-only">
        {data.bucket === 'day' ? 'Por dia' : 'Por hora'}, de {data.items[0] ? bucketLabel(data.items[0].ts, data.bucket) : '—'} a{' '}
        {data.items.length ? bucketLabel(data.items[data.items.length - 1].ts, data.bucket) : '—'}.
      </figcaption>
    </figure>
  );
}

export function SeverityLegend() {
  return (
    <ul className="legend" aria-label="Legenda de severidade">
      {SEVERITIES.filter((s) => s !== 'unknown').map((s) => (
        <li key={s}>
          <span className={`swatch fill-${s}`} aria-hidden="true" /> {SEVERITY_LABEL[s]}
        </li>
      ))}
    </ul>
  );
}

export interface Segment {
  key: string;
  label: string;
  value: number;
  className: string;
  to?: string;
}

/** One horizontal bar split by share (e.g. device health), with a clickable legend. */
export function SegmentBar({ segments, label }: { segments: Segment[]; label: string }) {
  const sum = segments.reduce((s, x) => s + x.value, 0);
  return (
    <div className="segment">
      <div className="segment-bar" role="img" aria-label={`${label}: ${segments.map((s) => `${s.label} ${s.value}`).join(', ')}`}>
        {sum === 0 ? <span className="segment-empty" /> : null}
        {segments
          .filter((s) => s.value > 0)
          .map((s) => (
            <span key={s.key} className={s.className} style={{ width: `${(s.value / sum) * 100}%` }} />
          ))}
      </div>
      <ul className="segment-legend">
        {segments.map((s) => {
          const body = (
            <>
              <span className={`swatch ${s.className}`} aria-hidden="true" />
              <span className="segment-label">{s.label}</span>
              <span className="segment-value">{formatNumber(s.value)}</span>
            </>
          );
          return <li key={s.key}>{s.to ? <Link to={s.to}>{body}</Link> : <span>{body}</span>}</li>;
        })}
      </ul>
    </div>
  );
}

export interface BarItem {
  key: string;
  label: ReactNode;
  value: number;
  to?: string;
  title?: string;
  className?: string;
}

/**
 * Ranked list with a proportional bar per row (top MITRE, top hosts, ingest per feed). `limit`: only the first rows
 * show, the rest one click away, and the expanded list scrolls inside a bounded height: a card never grows with the
 * number of rows (e.g. one row per telemetry feed).
 */
export function BarList({ items, label, empty, limit }: { items: BarItem[]; label: string; empty: ReactNode; limit?: number }) {
  const [expanded, setExpanded] = useState(false);
  if (items.length === 0) return <p className="muted">{empty}</p>;
  const max = Math.max(1, ...items.map((i) => i.value));
  const capped = limit !== undefined && items.length > limit;
  const shown = capped && !expanded ? items.slice(0, limit) : items;
  return (
    <>
      <ol className={`bar-list${capped && expanded ? ' bar-list-scroll' : ''}`} aria-label={label} tabIndex={capped && expanded ? 0 : undefined}>
        {shown.map((i) => {
          const body = (
            <>
              <span className="bar-list-label">{i.label}</span>
              <span className="bar-list-value">{formatNumber(i.value)}</span>
              <span className="bar-list-track" aria-hidden="true">
                <span className={i.className ?? 'fill-primary'} style={{ width: `${Math.max(2, (i.value / max) * 100)}%` }} />
              </span>
            </>
          );
          return (
            <li key={i.key} title={i.title}>
              {i.to ? (
                <Link className="bar-list-row" to={i.to}>
                  {body}
                </Link>
              ) : (
                <span className="bar-list-row">{body}</span>
              )}
            </li>
          );
        })}
      </ol>
      {capped ? (
        <button type="button" className="btn-link bar-list-more" aria-expanded={expanded} onClick={() => setExpanded((v) => !v)}>
          {expanded ? 'Mostrar menos' : `Ver todas (${formatNumber(items.length)})`}
        </button>
      ) : null}
    </>
  );
}
