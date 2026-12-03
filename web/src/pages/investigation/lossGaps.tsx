import type { ReactNode } from "react";
import type { StoryGap, StoryLosses } from "../../api/story";
import { Time } from "../../components/ui";
import { formatNumber } from "../../lib/format";

/** Why the sensor was not collecting (agent contract telemetria-perdas §5.1). */
const RESTART_LABEL: Record<string, string> = {
  stop: "parada ou atualização",
  planned: "reinício planejado",
  crash: "queda do sensor",
  reboot: "host reiniciado",
};

/** Event types limited at the origin (§8, §9), in the analyst's words; anything else is shown as the agent named it. */
const LIMIT_LABEL: Record<string, string> = {
  connect: "conexões",
  dns: "DNS",
  tls: "TLS",
  script: "scripts",
  timestomp: "mudanças de data de arquivo",
  file_open: "aberturas de arquivo",
  file_modify: "escritas em arquivo",
  dns_packet: "pacotes DNS",
  tls_hello: "handshakes TLS",
};

const MAX_LISTED = 3;

function Between({ from, to }: { from: string; to: string }) {
  return (
    <>
      entre <Time value={from} /> e <Time value={to} />
    </>
  );
}

function span(gaps: StoryGap[]): { from: string; to: string } {
  return {
    from: gaps.reduce((m, g) => (g.from < m ? g.from : m), gaps[0].from),
    to: gaps.reduce((m, g) => (g.to > m ? g.to : m), gaps[0].to),
  };
}

function total(gaps: StoryGap[]): number {
  return gaps.reduce((n, g) => n + g.count, 0);
}

function events(n: number): string {
  return `${formatNumber(n)} ${n === 1 ? "evento" : "eventos"}`;
}

const isProcess = (g: StoryGap) =>
  g.source === "lifecycle" ||
  (g.source === "ringbuf" && g.detail === "lifecycle");
const isLimit = (g: StoryGap) =>
  g.source === "kernel_rate" || g.source === "kernel_pressure";

/**
 * The sensor's own loss intervals that cross the window, one note per kind: no collection (restart), process events
 * (the tree may miss nodes), events that never reached the engine, the limit at the origin (who and what), the rest.
 * Plus the two counters without an interval of their own (losses without a gap, rows pruned on the host).
 */
export function gapNotes(l: StoryLosses): { key: string; node: ReactNode }[] {
  const notes: { key: string; node: ReactNode }[] = [];
  const items = l.gaps?.items ?? [];
  const restarts = items.filter((g) => g.source === "restart");
  const process = items.filter(isProcess);
  const engine = items.filter((g) => g.source === "engine_queue");
  const limited = items.filter(isLimit);
  const other = items.filter(
    (g) =>
      !restarts.includes(g) &&
      !process.includes(g) &&
      !engine.includes(g) &&
      !limited.includes(g),
  );

  for (const g of restarts.slice(0, MAX_LISTED)) {
    notes.push({
      key: `restart-${g.from}`,
      node: (
        <>
          Sensor sem coleta <Between from={g.from} to={g.to} /> (
          {RESTART_LABEL[g.detail ?? ""] ?? "reinício"}).
        </>
      ),
    });
  }
  if (restarts.length > MAX_LISTED)
    notes.push({
      key: "restart-more",
      node: `E mais ${restarts.length - MAX_LISTED} períodos sem coleta.`,
    });
  if (process.length > 0) {
    notes.push({
      key: "process",
      node: (
        <>
          {events(total(process))} de processo perdidos{" "}
          <Between {...span(process)} />: a árvore pode ter nós faltando.
        </>
      ),
    });
  }
  if (engine.length > 0) {
    notes.push({
      key: "engine",
      node: (
        <>
          {events(total(engine))} não passaram pelo motor de detecção{" "}
          <Between {...span(engine)} />.
        </>
      ),
    });
  }
  // One line per (type, scope): who was limited and what.
  const byWho = new Map<string, StoryGap[]>();
  for (const g of limited)
    byWho.set(`${g.detail ?? ""}|${g.scope ?? ""}`, [
      ...(byWho.get(`${g.detail ?? ""}|${g.scope ?? ""}`) ?? []),
      g,
    ]);
  const groups = [...byWho.values()].sort((a, b) => total(b) - total(a));
  for (const group of groups.slice(0, MAX_LISTED)) {
    const g = group[0];
    const what = LIMIT_LABEL[g.detail ?? ""] ?? g.detail ?? "eventos";
    const who =
      g.scope === "host" || !g.scope ? (
        "no host"
      ) : (
        <>
          de <span className="mono">{g.scope}</span>
        </>
      );
    notes.push({
      key: `limit-${g.detail}-${g.scope}`,
      node: (
        <>
          Limite na origem: {what} {who}, {formatNumber(total(group))}{" "}
          {total(group) === 1 ? "descarte" : "descartes"}{" "}
          <Between {...span(group)} />.
        </>
      ),
    });
  }
  if (groups.length > MAX_LISTED)
    notes.push({
      key: "limit-more",
      node: `E mais ${groups.length - MAX_LISTED} limitações na origem.`,
    });
  if (other.length > 0) {
    notes.push({
      key: "other",
      node: (
        <>
          {events(total(other))} perdidos pelo sensor{" "}
          <Between {...span(other)} />.
        </>
      ),
    });
  }
  if (l.gaps?.truncated)
    notes.push({
      key: "gaps-truncated",
      node: "Há mais lacunas do sensor do que as listadas.",
    });
  const evicted = l.collection.gaps_evicted ?? 0;
  if (evicted > 0)
    notes.push({
      key: "evicted",
      node: `${events(evicted)} perdidos sem registro de quando: podem ser desta janela.`,
    });
  const pruned = l.queue.rows_pruned ?? 0;
  if (pruned > 0) {
    notes.push({
      key: "pruned",
      node: `${formatNumber(pruned)} ${pruned === 1 ? "linha antiga podada" : "linhas antigas podadas"} no host antes do envio: podem ser desta janela.`,
    });
  }
  return notes;
}
