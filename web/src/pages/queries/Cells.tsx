import { CopyButton } from '../../components/CopyButton';
import { Icon } from '../../components/icons';
import { formatNumber } from '../../lib/format';
import { SEVERITY_LABEL } from '../../lib/labels';
import { mitreName, mitreShown, mitreTitle } from '../../lib/mitre';
import { formatInZone, type Zone } from './period';
import { PivotValue } from './PivotValue';
import { ATOMIC, cellText, cmdSignals, highlightCmd, smartTruncate, valueKind, type CmdSegment, type ValueKind } from './values';

/** The pieces a result cell and the row drawer are made of. */

/** A command line with its suspicious pieces marked: colour, an outline and the signal's name for assistive technology. */
export function CmdText({ segments }: { segments: CmdSegment[] }) {
  return (
    <>
      {segments.map((s, i) =>
        s.flag ? (
          <mark key={i} className="q-flag" title={`Sinal: ${s.flag}`}>
            <span className="sr-only">[sinal: {s.flag}] </span>
            {s.text}
          </mark>
        ) : (
          <span key={i}>{s.text}</span>
        ),
      )}
    </>
  );
}

/** The command line in a table cell: one line, the start and the suspicious pieces kept, the full text in the drawer. */
export function CmdCell({ value }: { value: string }) {
  const signals = cmdSignals(value);
  return (
    <span className="q-cmd mono" title={value}>
      <CmdText segments={smartTruncate(value)} />
      {signals.length > 0 ? (
        <span className="q-signals" title={signals.join(', ')}>
          <Icon name="warning" size={12} /> {signals.length === 1 ? '1 sinal' : `${signals.length} sinais`}
        </span>
      ) : null}
    </span>
  );
}

/** The whole command line, wrapped, with its suspicious pieces marked (the drawer). */
export function CmdFull({ value }: { value: string }) {
  return (
    <pre className="q-cmd-full mono" tabIndex={0} role="region" aria-label="Linha de comando completa">
      <CmdText segments={highlightCmd(value)} />
    </pre>
  );
}

const SHAPES: Record<string, string> = {
  critical: 'M8 1l7 7-7 7-7-7z',
  high: 'M8 2l7 12H1z',
  medium: 'M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2z',
  low: 'M2 2h12L8 14z',
  informational: 'M2 2h12v12H2z',
};

/** Severity by colour, shape and word. */
export function SeverityMark({ value }: { value: string }) {
  const key = Object.prototype.hasOwnProperty.call(SHAPES, value) ? value : 'unknown';
  const text = (SEVERITY_LABEL as Record<string, string>)[key] ?? value;
  return (
    <span className={`sev sev-${key} q-sev`}>
      <svg width="10" height="10" viewBox="0 0 16 16" aria-hidden="true" focusable="false">
        {SHAPES[key] ? <path d={SHAPES[key]} fill="currentColor" /> : <path d="M8 2a6 6 0 1 0 0 12A6 6 0 0 0 8 2z" fill="none" stroke="currentColor" strokeWidth="2" />}
      </svg>
      {text}
    </span>
  );
}

/**
 * MITRE techniques as pills: the id, and with `names` the technique's name beside it (not only in a tooltip).
 * An id ATT&CK v19 revoked (an agent on v18.1) shows as its v20.1 successor; the tooltip says what was received.
 */
export function MitrePills({ ids, names = false }: { ids: string[]; names?: boolean }) {
  if (ids.length === 0) return <span className="muted">—</span>;
  return (
    <span className="q-mitre">
      {mitreShown(ids).map(({ id, from }) => {
        const name = mitreName(id);
        return (
          <span key={id} className="q-pill" title={mitreTitle(id, from) ?? 'MITRE ATT&CK'}>
            <span className="mono">{id}</span>
            {names && name ? <span> {name}</span> : null}
          </span>
        );
      })}
    </span>
  );
}

/** What a row knows about itself, for the pivots (the device and the time of the event). */
export interface RowContext {
  deviceId: string | null;
  time: string | null;
}

export function ValueCell({
  column,
  type,
  value,
  zone,
  context,
  onFilter,
  full = false,
}: {
  column: string;
  type: string;
  value: unknown;
  zone: Zone;
  context: RowContext;
  onFilter: (column: string, value: string, op: 'eq' | 'neq') => void;
  /** The drawer: nothing is cut. */
  full?: boolean;
}) {
  if (value === null || value === undefined || value === '') return <span className="muted">—</span>;
  const kind: ValueKind = valueKind(column, type, value);
  const text = cellText(value);

  if (kind === 'time') return <time className="q-time num" dateTime={text} title={`${formatInZone(text, 'utc', true)} UTC`}>{formatInZone(text, zone, true)}</time>;
  if (kind === 'severity') return <SeverityMark value={text} />;
  if (kind === 'number' && typeof value === 'number') return <span className="num">{formatNumber(value)}</span>;
  if (kind === 'array') {
    const items = Array.isArray(value) ? value.map(cellText) : [text];
    if (column === 'mitre') return <MitrePills ids={items} />;
    return <span className="mono q-clip" title={items.join(', ')}>{items.join(', ')}</span>;
  }
  if (kind === 'cmdline') {
    return full ? (
      <div className="stack-tight">
        <CmdFull value={text} />
        <CopyButton value={text} label="Copiar linha de comando" className="btn btn-small" />
      </div>
    ) : (
      <CmdCell value={text} />
    );
  }
  if (ATOMIC.has(kind)) {
    return (
      <PivotValue
        className={full ? 'q-wrap' : undefined}
        tabbable={full}
        target={{ kind, column, value: text, deviceId: context.deviceId, at: context.time }}
        onFilter={(op) => onFilter(column, text, op)}
      >
        <span className={`mono${full ? '' : ' q-clip'}`}>{text}</span>
      </PivotValue>
    );
  }
  return (
    <span className={full ? 'q-wrap' : 'q-clip'} title={full ? undefined : text}>
      {text}
    </span>
  );
}
