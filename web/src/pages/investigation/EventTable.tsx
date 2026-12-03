import { Fragment, useEffect, useId, useRef, useState } from "react";
import { Link } from "react-router";
import type { EventRow } from "../../api/types";
import { Badge, Time } from "../../components/ui";
import { shortId } from "../../lib/format";
import { processTreeHref } from "../../lib/routes";
import { CardTable } from "../../components/CardTable";
import { CMDLINE_INCOMPLETE_HINT, cmdlineQuality } from "../../lib/telemetry";
import { Icon } from "../../components/icons";

const PREVIEW_KEYS = [
  "exe",
  "path",
  "cmdline",
  "target_path",
  "query",
  "remote_address",
  "sni",
  "threat_name",
  "name",
  "message",
  "user",
  "action",
];

export function eventPreview(row: EventRow): string {
  const cols = row.columns ?? {};
  const keys = PREVIEW_KEYS.filter((k) => cols[k]);
  const chosen = keys.length ? keys.slice(0, 3) : Object.keys(cols).slice(0, 3);
  return chosen.map((k) => `${k}=${cols[k] ?? ""}`).join("  ");
}

export function processTreeLink(row: EventRow): string | null {
  const pid = row.columns?.pid;
  // The guid names the exact process (PIDs are reused); the PID and the moment are the fallback.
  const guid = row.columns?.process_guid || null;
  if (!pid && !guid) return null;
  return processTreeHref(row.device_id, {
    pid: pid || null,
    guid,
    at: row.observed_at,
  });
}

/** The tree of the process that started this one: by its guid (exact), else by the parent PID at the event's moment.
 *  A parent that was running before the sensor started has no exec of its own: the tree names it from this row. */
export function parentTreeLink(row: EventRow): string | null {
  if (row.feed && row.feed !== "process_events") return null;
  const parentGuid = row.columns?.parent_guid || null;
  const ppid = row.columns?.ppid || row.columns?.parent || null;
  if (parentGuid)
    return processTreeHref(row.device_id, {
      guid: parentGuid,
      at: row.observed_at,
    });
  if (ppid && ppid !== "0")
    return processTreeHref(row.device_id, { pid: ppid, at: row.observed_at });
  return null;
}

/** The detections of the same host within five minutes of the event (any status). */
export function detectionsAround(row: EventRow): string | null {
  const at = row.observed_at ? Date.parse(row.observed_at) : NaN;
  if (Number.isNaN(at)) return null;
  const window = 5 * 60_000;
  const p = new URLSearchParams({
    status: "",
    device_id: row.device_id,
    range: "custom",
  });
  p.set("from", new Date(at - window).toISOString());
  p.set("to", new Date(at + window).toISOString());
  return `/alerts?${p.toString()}`;
}

export function EventDetails({
  row,
  compact = false,
}: {
  row: EventRow;
  compact?: boolean;
}) {
  const tree = processTreeLink(row);
  const parent = parentTreeLink(row);
  const detections = detectionsAround(row);
  return (
    <div className="event-details">
      <div className="button-row">
        <Link
          className="btn btn-small"
          to={`/investigation/events/${encodeURIComponent(row.event_id)}/related`}
        >
          Eventos relacionados
        </Link>
        {tree ? (
          <Link className="btn btn-small" to={tree}>
            Árvore de processos
          </Link>
        ) : null}
        {parent ? (
          <Link className="btn btn-small" to={parent}>
            Processo pai
          </Link>
        ) : null}
        <Link
          className="btn btn-small"
          to={`/devices/${encodeURIComponent(row.device_id)}`}
        >
          Dispositivo
        </Link>
        {detections ? (
          <Link className="btn btn-small" to={detections}>
            Detecções na mesma hora
          </Link>
        ) : null}
      </div>
      {compact ? (
        <dl className="kv kv-dense">
          {PREVIEW_KEYS.filter((key) => row.columns?.[key])
            .slice(0, 5)
            .map((key) => (
              <div key={key} className="kv-row">
                <dt>
                  <code>{key}</code>
                </dt>
                <dd className="mono pre-wrap">{row.columns?.[key]}</dd>
              </div>
            ))}
        </dl>
      ) : null}
      <details className="event-fields" open={!compact}>
        {compact ? (
          <summary>Todos os campos</summary>
        ) : (
          <summary className="sr-only">Campos</summary>
        )}
        <dl className="kv kv-dense">
          <div className="kv-row">
            <dt>event_id</dt>
            <dd className="mono">{row.event_id}</dd>
          </div>
          <div className="kv-row">
            <dt>Recebido em</dt>
            <dd>
              <Time value={row.received_at} />
            </dd>
          </div>
          {Object.entries(row.columns ?? {}).map(([k, v]) => (
            <div key={k} className="kv-row">
              <dt className="mono">{k}</dt>
              <dd className="mono pre-wrap">
                {v ?? <span className="muted">∅</span>}
              </dd>
            </div>
          ))}
        </dl>
      </details>
    </div>
  );
}

/**
 * Events with expandable rows (all columns + pivots). `columns`: the fields shown as table columns (a saved or
 * catalog search chooses them); without it, a summary of the usual fields.
 */
export function EventTable({
  items,
  caption,
  highlight,
  columns,
  inspector = false,
}: {
  items: EventRow[];
  caption: string;
  highlight?: string;
  columns?: string[];
  inspector?: boolean;
}) {
  const chosen = columns?.length ? columns : null;
  const [open, setOpen] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<EventRow | null>(null);
  const panelID = useId();
  const closeButton = useRef<HTMLButtonElement>(null);
  const trigger = useRef<HTMLButtonElement | null>(null);
  const active =
    selected && items.find((row) => row.event_id === selected.event_id);
  useEffect(() => {
    if (active) closeButton.current?.focus({ preventScroll: true });
  }, [active]);
  const close = () => {
    setSelected(null);
    trigger.current?.focus({ preventScroll: true });
  };

  const toggle = (id: string) =>
    setOpen((s) => {
      const next = new Set(s);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  return (
    <div
      className={active ? "event-workspace has-inspector" : "event-workspace"}
    >
      <div className="table-wrap">
        <CardTable className="table">
          <caption className="sr-only">{caption}</caption>
          <thead>
            <tr>
              <th scope="col" className="col-check">
                <span className="sr-only">Expandir</span>
              </th>
              <th scope="col">Observado em</th>
              <th scope="col">Fonte</th>
              <th scope="col">Dispositivo</th>
              {chosen ? (
                chosen.map((c) => (
                  <th key={c} scope="col" className="mono">
                    {c}
                  </th>
                ))
              ) : (
                <th scope="col">Resumo</th>
              )}
            </tr>
          </thead>
          <tbody>
            {items.map((row, i) => {
              const key = `${row.event_id}-${i}`;
              const expanded = inspector ? active === row : open.has(key);
              const detailId = `ev-${i}-${row.event_id}`.replace(
                /[^A-Za-z0-9_-]/g,
                "_",
              );
              return (
                <Fragment key={key}>
                  <tr
                    className={
                      row.event_id === highlight || (inspector && expanded)
                        ? "row-highlight"
                        : undefined
                    }
                  >
                    <td className="col-check">
                      <button
                        type="button"
                        className="btn-icon"
                        aria-expanded={expanded}
                        aria-controls={
                          expanded
                            ? inspector
                              ? panelID
                              : detailId
                            : undefined
                        }
                        aria-label={
                          inspector
                            ? expanded
                              ? "Fechar detalhes do evento"
                              : "Inspecionar evento"
                            : expanded
                              ? "Recolher evento"
                              : "Expandir evento"
                        }
                        onClick={(e) => {
                          if (!inspector) toggle(key);
                          else if (expanded) close();
                          else {
                            trigger.current = e.currentTarget;
                            setSelected(row);
                          }
                        }}
                      >
                        <Icon
                          name={expanded ? "chevronDown" : "chevronRight"}
                          size={14}
                        />
                      </button>
                    </td>
                    <td>
                      <Time value={row.observed_at} />
                      {row.time_flag ? (
                        <>
                          {" "}
                          <Badge
                            tone="warning"
                            title="Marcação de horário informada pelo servidor"
                          >
                            {row.time_flag}
                          </Badge>
                        </>
                      ) : null}
                    </td>
                    <td className="mono">
                      {row.feed}
                      {row.related_by ? (
                        <div className="muted small">
                          {
                            {
                              guid: "Mesmo processo (GUID)",
                              pid: "Mesmo PID",
                              device: "Mesmo dispositivo",
                            }[row.related_by]
                          }
                        </div>
                      ) : null}
                    </td>
                    <td>
                      <Link
                        to={`/devices/${encodeURIComponent(row.device_id)}`}
                      >
                        {row.hostname || shortId(row.device_id)}
                      </Link>
                    </td>
                    {chosen ? (
                      chosen.map((c) => (
                        <td
                          key={c}
                          className="mono truncate"
                          title={row.columns?.[c] ?? undefined}
                        >
                          {row.columns?.[c] ?? <span className="muted">∅</span>}
                        </td>
                      ))
                    ) : (
                      <td className="mono truncate" title={eventPreview(row)}>
                        {row.feed === "process_events" &&
                        cmdlineQuality(
                          row.columns?.path,
                          row.columns?.cmdline,
                        ) !== "complete" ? (
                          <>
                            <Badge
                              tone="neutral"
                              title={CMDLINE_INCOMPLETE_HINT}
                            >
                              linha de comando incompleta
                            </Badge>{" "}
                          </>
                        ) : null}
                        {eventPreview(row)}
                      </td>
                    )}
                  </tr>
                  {expanded && !inspector ? (
                    <tr className="row-details" id={detailId}>
                      <td colSpan={4 + (chosen?.length ?? 1)}>
                        <EventDetails row={row} />
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              );
            })}
          </tbody>
        </CardTable>
      </div>
      {active ? (
        <aside
          className="event-inspector"
          id={panelID}
          aria-label="Detalhes do evento"
          onKeyDown={(e) => {
            if (e.key === "Escape") close();
          }}
        >
          <div className="event-inspector-head">
            <div>
              <h3>Detalhes do evento</h3>
              <p className="muted small">
                <Time value={active.observed_at} /> · {active.feed}
              </p>
            </div>
            <button
              ref={closeButton}
              type="button"
              className="btn-icon"
              aria-label="Fechar detalhes"
              onClick={close}
            >
              <Icon name="close" />
            </button>
          </div>
          <EventDetails row={active} compact />
        </aside>
      ) : null}
    </div>
  );
}
