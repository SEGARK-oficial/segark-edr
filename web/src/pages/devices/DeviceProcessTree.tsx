import { useEffect, useState, type FormEvent } from "react";
import { Link, useSearchParams } from "react-router";
import { devicesApi } from "../../api/endpoints";
import type { ProcessGap, ProcessInfo, ProcessTree } from "../../api/types";
import { Icon } from "../../components/icons";
import { Badge, Card, Field, Loadable, Time } from "../../components/ui";
import { useAsync } from "../../hooks/useAsync";
import { isoToLocalInput, localInputToIso, stringify } from "../../lib/format";
import {
  liveAncestryHref,
  processStoryHref,
  processTreeParams,
} from "../../lib/routes";
import { ContextLink } from "../../components/ContextLink";
import { DateTimeInput } from "../../components/DateTimeInput";
import {
  CMDLINE_INCOMPLETE_HINT,
  cmdlineQuality,
  idOrUnknown,
  SENTINEL_ID_KEYS,
} from "../../lib/telemetry";

/** Process nodes are events (`columns` holds pid, ppid, path, cmdline…) or flat records. */
function fields(p: ProcessInfo): Record<string, unknown> {
  const cols = p.columns;
  if (cols && typeof cols === "object" && !Array.isArray(cols)) {
    return {
      ...(cols as Record<string, unknown>),
      observed_at: p.observed_at,
      event_id: p.event_id,
      feed: p.feed,
    };
  }
  return p;
}

function str(p: ProcessInfo | null | undefined, ...keys: string[]): string {
  if (!p) return "";
  const f = fields(p);
  for (const k of keys) {
    const v = f[k];
    if (v !== undefined && v !== null && v !== "") return stringify(v);
  }
  return "";
}

const NAME_KEYS = ["exe", "path", "name", "comm"];
const TIME_KEYS = ["start_time", "started_at", "observed_at", "at", "time"];

/** The process guid of a node: `process_guid` of an exec event, `guid` of a lineage node (contract deteccao-contexto). */
function guidOf(p: ProcessInfo | null | undefined): string {
  return str(p, "process_guid", "guid");
}

/** The ancestors from the root down, and how many of them came from a detection's lineage (not telemetry).
 *
 * The API returns the telemetry ancestors nearest first (`openedr.search`), and so does a lineage ([0] = the alert's
 * process). The lineage is the agent's reading of the host when a detection fired, so it reaches the root even for
 * daemons the telemetry never saw. It joins the chain at the highest process both know (the process itself, or one
 * of its telemetry ancestors): below that the telemetry rows, above it the lineage; if the lineage ends there, the
 * telemetry ancestors above continue the chain. */
export function rootFirstAncestors(
  t: ProcessTree,
  guid: string,
): { nodes: ProcessInfo[]; fromLineage: number } {
  const telemetry = t.ancestors ?? [];
  const lineage = t.lineage ?? [];
  const plain = { nodes: [...telemetry].reverse(), fromLineage: 0 };
  if (lineage.length === 0) return plain;
  // chain[0] = the process (by the guid asked for), chain[i] = telemetry[i - 1]
  const chainGuids = [guid || guidOf(t.process), ...telemetry.map(guidOf)];
  for (let i = chainGuids.length - 1; i >= 0; i -= 1) {
    const g = chainGuids[i];
    const at = g ? lineage.findIndex((n) => n.guid === g) : -1;
    if (at < 0) continue;
    const above = lineage.slice(at + 1) as ProcessInfo[];
    const rest = above.length === 0 ? telemetry.slice(i) : [];
    return {
      nodes: [...telemetry.slice(0, i), ...above, ...rest].reverse(),
      fromLineage: above.length,
    };
  }
  // No common process (an older alert's lineage without guids): the alert's chain, above its own process.
  const above = lineage.slice(1) as ProcessInfo[];
  return { nodes: above.reverse(), fromLineage: above.length };
}

/** A row of the agent's process inventory: the process was already running when the sensor started (or still was
 *  at the daily inventory). Its time is when it was inventoried, not when it started. */
function isSnapshot(p: ProcessInfo | null | undefined): boolean {
  return (
    str(p, "action").toLowerCase() === "snapshot" ||
    str(p, "mode").toLowerCase() === "snapshot"
  );
}

/** A process known only by its guid (`<boot>:<pid>:<ticks>` or `win:<pid>:<FILETIME>`): the pid, and the start when
 *  the guid carries a wall-clock instant (Windows). */
export function gapOfGuid(guid: string): ProcessGap {
  const [kind, pid, created] = guid.split(":");
  let start: string | null = null;
  if (kind === "win" && /^\d+$/.test(created ?? "")) {
    const seconds =
      (BigInt(created) - BigInt("116444736000000000")) / BigInt(10_000_000);
    if (seconds > BigInt(0))
      start = new Date(Number(seconds) * 1000).toISOString();
  }
  return {
    pid: /^\d+$/.test(pid ?? "") ? Number(pid) : null,
    guid,
    start,
    reason: "not_recorded",
  };
}

/** An API from before `gap`: the parent of a process with no ancestor found, from its own row. */
function legacyGap(
  t: ProcessTree,
  ancestors: ProcessInfo[],
): ProcessGap | null {
  const ppid = str(t.process, "ppid");
  if (
    !t.process ||
    ancestors.length > 0 ||
    !/^\d+$/.test(ppid) ||
    Number(ppid) <= 1
  )
    return null;
  const parentGuid = str(t.process, "parent_guid");
  return {
    pid: Number(ppid),
    guid: parentGuid,
    start: null,
    reason: parentGuid ? "not_recorded" : "no_identity",
  };
}

function GapCard({
  gap,
  label = "Pai sem registro",
}: {
  gap: ProcessGap;
  label?: string;
}) {
  const os = gap.guid.startsWith("win:") ? "windows" : "linux";
  return (
    <div className="proc proc-gap" role="note" aria-label={label}>
      <div className="proc-head">
        <strong>{label}</strong>
        <span className="muted">
          {" "}
          PID {gap.pid ?? "?"}
          {gap.start ? (
            <>
              {" "}
              · iniciado <Time value={gap.start} />
            </>
          ) : null}
        </span>
      </div>
      <p className="small muted proc-note">
        {gap.reason === "not_recorded"
          ? "Já rodava quando o sensor começou a observar o host, ou saiu antes disso. Agentes com o inventário de processos registram esse processo."
          : "O agente deste host não envia a identidade dos processos: o pai foi indicado só pelo PID."}
      </p>
      {gap.pid ? (
        <Link
          className="btn btn-small"
          to={liveAncestryHref(gap.pid, os)}
          title="Com o dispositivo online. O PID pode já ser de outro processo: confira o início."
        >
          Ver a cadeia ao vivo
        </Link>
      ) : null}
    </div>
  );
}

function ProcessCard({
  p,
  current,
  onPick,
}: {
  p: ProcessInfo;
  current?: boolean;
  onPick?: (p: ProcessInfo) => void;
}) {
  const pid = str(p, "pid");
  const [open, setOpen] = useState(false);
  const snapshot = isSnapshot(p);
  return (
    <div
      className={`proc ${current ? "proc-current" : ""}`}
      aria-current={current ? "true" : undefined}
    >
      <div className="proc-head">
        {onPick && (pid || guidOf(p)) ? (
          <button
            type="button"
            className="link-button"
            onClick={() => onPick(p)}
          >
            {str(p, ...NAME_KEYS) || "(processo)"}
          </button>
        ) : (
          <strong>{str(p, ...NAME_KEYS) || "(processo)"}</strong>
        )}
        <span className="muted">
          {" "}
          PID {pid || "?"}
          {str(p, "ppid") ? ` · PPID ${str(p, "ppid")}` : ""}
          {str(p, "user", "uid") ? ` · usuário ${str(p, "user", "uid")}` : ""}
        </span>
        {str(p, ...TIME_KEYS) ? (
          <>
            {" "}
            · {snapshot ? "inventariado " : ""}
            <Time value={str(p, ...TIME_KEYS)} />
          </>
        ) : null}
        {snapshot ? (
          <>
            {" "}
            <Badge
              tone="neutral"
              title="Já rodava quando o sensor começou a observar: visto no inventário de processos do agente, não no início."
            >
              inventário
            </Badge>
          </>
        ) : null}
      </div>
      {str(p, "cmdline", "args") ? (
        <div className="mono pre-wrap proc-cmd">
          {str(p, "cmdline", "args")}
        </div>
      ) : null}
      {cmdlineQuality(str(p, "path", "exe"), str(p, "cmdline", "args")) !==
      "complete" ? (
        <p className="small muted proc-note">
          <Badge tone="neutral">linha de comando incompleta</Badge>{" "}
          {CMDLINE_INCOMPLETE_HINT}
        </p>
      ) : null}
      <button
        type="button"
        className="btn-link"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {open ? "Ocultar campos" : "Todos os campos"}
      </button>
      {open ? (
        <dl className="kv kv-dense">
          {Object.entries(fields(p)).map(([k, v]) => (
            <div key={k} className="kv-row">
              <dt className="mono">{k}</dt>
              <dd className="mono pre-wrap">
                {SENTINEL_ID_KEYS.has(k)
                  ? idOrUnknown(stringify(v))
                  : stringify(v) || "—"}
              </dd>
            </div>
          ))}
        </dl>
      ) : null}
    </div>
  );
}

/** The process tree of one process, inside the device's "Processos" tab (`?tab=processes&pid=…` or `&guid=…`).
 * The tab keeps its own address so that a link from a detection or the Data Lake lands on it. */
export function DeviceProcessTree({
  deviceId,
  onBack,
}: {
  deviceId: string;
  onBack: () => void;
}) {
  const [params, setParams] = useSearchParams();
  const pid = params.get("pid") ?? "";
  const at = params.get("at") ?? "";
  // From a detection with its context (contract deteccao-contexto): the exact process and the alert's lineage.
  const guid = params.get("guid") ?? "";
  const alertId = params.get("alert") ?? "";
  const [draftPid, setDraftPid] = useState(pid);
  const [draftAt, setDraftAt] = useState(isoToLocalInput(at));
  useEffect(() => {
    setDraftPid(pid);
    setDraftAt(isoToLocalInput(at));
  }, [pid, at]);

  const tree = useAsync(
    (signal) =>
      devicesApi.processTree(
        deviceId,
        guid
          ? { guid, alert_id: alertId || undefined, at: at || undefined }
          : { pid, at: at || undefined },
        signal,
      ),
    [deviceId, pid, at, guid, alertId],
    { enabled: !!pid || !!guid },
  );

  const go = (nextPid: string, nextAt: string) =>
    setParams(processTreeParams({ pid: nextPid, at: nextAt }));
  // A node with a guid opens by guid (exact); the alert stays when the node is on its lineage (its ancestry there).
  const pickNode = (t: ProcessTree, node: ProcessInfo) => {
    const nextGuid = guidOf(node);
    if (!nextGuid) {
      const nextPid = str(node, "pid");
      if (nextPid) go(nextPid, at);
      return;
    }
    const onLineage =
      !!alertId && (t.lineage ?? []).some((n) => n.guid === nextGuid);
    setParams(
      processTreeParams({
        guid: nextGuid,
        alert: onLineage ? alertId : null,
        at,
      }),
    );
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (/^\d+$/.test(draftPid.trim()))
      go(draftPid.trim(), localInputToIso(draftAt) ?? "");
  };

  return (
    <>
      <Card
        title="Árvore de processos"
        actions={
          <button type="button" className="btn btn-small" onClick={onBack}>
            <Icon name="arrowLeft" /> Processos recentes
          </button>
        }
      >
        {alertId ? (
          <p className="muted small">
            Aberta a partir da{" "}
            <Link to={`/alerts/${encodeURIComponent(alertId)}`}>detecção</Link>:
            a cadeia do alerta é a ascendência do processo.
          </p>
        ) : null}
        <form
          className="filters filters-plain"
          onSubmit={submit}
          aria-label="Processo"
        >
          <Field label="PID">
            <input
              inputMode="numeric"
              pattern="[0-9]+"
              value={draftPid}
              onChange={(e) => setDraftPid(e.target.value)}
              required
            />
          </Field>
          <Field
            label="Momento (hora local)"
            hint="Os PIDs são reutilizados: o momento escolhe a instância certa."
          >
            <DateTimeInput value={draftAt} onChange={setDraftAt} />
          </Field>
          <div className="filters-actions">
            <button type="submit" className="btn btn-primary">
              Mostrar árvore
            </button>
          </div>
        </form>
      </Card>
      {!pid && !guid ? (
        <p className="muted">Informe um PID para ver ancestrais e filhos.</p>
      ) : (
        <Loadable state={tree} loadingText="Montando a árvore…">
          {(t) => {
            const { nodes: ancestors, fromLineage } = rootFirstAncestors(
              t,
              guid,
            );
            const pick = (node: ProcessInfo) => pickNode(t, node);
            // The story needs the exact process: the guid asked for, or the one of the exec found by pid.
            const storyGuid = guid || guidOf(t.process);
            // The parent the telemetry could not find, unless a detection's lineage already shows it (and above).
            const found = t.gap === undefined ? legacyGap(t, ancestors) : t.gap;
            const gap =
              found &&
              !ancestors.some((a) => found.guid && guidOf(a) === found.guid)
                ? found
                : null;
            const top = gap ? 1 : 0;
            return (
              <Card
                title={guid ? `Processo ${guid}` : `Processo ${pid}`}
                actions={
                  storyGuid ? (
                    <ContextLink
                      className="btn btn-small"
                      to={processStoryHref(deviceId, {
                        guid: storyGuid,
                        alert: guid ? alertId : null,
                        at: at || null,
                      })}
                    >
                      História do incidente
                    </ContextLink>
                  ) : null
                }
              >
                {t.process === null && guid ? (
                  <GapCard
                    gap={gapOfGuid(guid)}
                    label="Processo sem registro"
                  />
                ) : null}
                {t.process === null && !guid ? (
                  <p className="muted">
                    Processo não encontrado nos dados deste momento.
                  </p>
                ) : null}
                {t.process && !guidOf(t.process) ? (
                  <p className="state state-info small" role="note">
                    Ligação aproximada: o agente não enviou a identidade deste
                    processo (GUID), então pai e filhos foram ligados por PID e
                    horário. Um PID reutilizado pode trazer o processo errado.
                  </p>
                ) : null}
                {fromLineage > 0 && t.lineage_alert_id ? (
                  <p className="muted small">
                    {fromLineage === 1
                      ? "O ancestral do topo vem"
                      : `Os ${fromLineage} ancestrais do topo vêm`}{" "}
                    da{" "}
                    <Link
                      to={`/alerts/${encodeURIComponent(t.lineage_alert_id)}`}
                    >
                      detecção
                    </Link>{" "}
                    deste processo (leitura do host no momento do alerta).
                  </p>
                ) : null}
                <ol className="tree" aria-label="Ancestrais, processo e filhos">
                  {gap ? (
                    <li key="gap">
                      <GapCard gap={gap} />
                    </li>
                  ) : null}
                  {ancestors.map((p, i) => (
                    <li
                      key={`a-${i}`}
                      style={{ marginLeft: `${(i + top) * 1.25}rem` }}
                    >
                      <ProcessCard p={p} onPick={pick} />
                    </li>
                  ))}
                  {t.process ? (
                    <li
                      style={{
                        marginLeft: `${(ancestors.length + top) * 1.25}rem`,
                      }}
                    >
                      <ProcessCard p={t.process} current />
                    </li>
                  ) : null}
                  {(t.children ?? []).map((p, i) => (
                    <li
                      key={`c-${i}`}
                      style={{
                        marginLeft: `${(ancestors.length + top + 1) * 1.25}rem`,
                      }}
                    >
                      <ProcessCard p={p} onPick={pick} />
                    </li>
                  ))}
                </ol>
                {(t.children ?? []).length === 0 ? (
                  <p className="muted">Sem processos filhos registrados.</p>
                ) : null}
              </Card>
            );
          }}
        </Loadable>
      )}
    </>
  );
}
