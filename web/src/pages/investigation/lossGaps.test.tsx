import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { StoryGap, StoryLosses } from "../../api/story";
import { gapNotes } from "./lossGaps";

const zero = {
  sensor_samples: 0,
  sensor_events: 0,
  sensor_alerts: 0,
  dropped_rows: 0,
  sensor_restarts: 0,
  from: null,
  to: null,
};
const queue = {
  queue_batches: 0,
  queue_items: 0,
  queue_ttl: 0,
  queue_quota: 0,
  queue_corrupt: 0,
  queue_too_large: 0,
  from: null,
  to: null,
};

function losses(
  items: StoryGap[],
  extra: Partial<StoryLosses> = {},
): StoryLosses {
  return {
    tracked_since: "2026-11-24T00:00:00Z",
    covers_window: true,
    collection: zero,
    queue,
    gaps: {
      tracked_since: "2026-11-24T00:00:00Z",
      covers_window: true,
      items,
      truncated: false,
    },
    truncated: false,
    ...extra,
  };
}

const gap = (
  source: string,
  count: number,
  more: Partial<StoryGap> = {},
): StoryGap => ({
  source,
  detail: null,
  scope: null,
  from: "2026-11-24T10:00:00Z",
  to: "2026-11-24T10:00:05Z",
  count,
  ...more,
});

function texts(l: StoryLosses): string[] {
  render(
    <ul>
      {gapNotes(l).map((n) => (
        <li key={n.key}>{n.node}</li>
      ))}
    </ul>,
  );
  return screen.queryAllByRole("listitem").map((li) => li.textContent ?? "");
}

describe("lacunas do sensor na investigação", () => {
  it("one note per kind: no collection, process tree, engine, who was limited, the rest", () => {
    const notes = texts(
      losses([
        gap("restart", 0, { detail: "crash" }),
        gap("lifecycle", 2, { detail: "exec" }),
        gap("ringbuf", 1, { detail: "lifecycle" }),
        gap("engine_queue", 4),
        gap("kernel_rate", 900, {
          detail: "connect",
          scope: "/system.slice/docker-3c60d3f2440c.scope",
        }),
        gap("kernel_rate", 100, {
          detail: "connect",
          scope: "/system.slice/docker-3c60d3f2440c.scope",
        }),
        gap("kernel_rate", 7, { detail: "dns_packet", scope: "host" }),
        gap("perf", 30, { detail: "file.open" }),
        gap("future_source", 5),
      ]),
    );
    expect(notes).toHaveLength(6);
    expect(notes[0]).toMatch(
      /^Sensor sem coleta entre .* \(queda do sensor\)\.$/,
    );
    expect(notes[1]).toMatch(
      /^3 eventos de processo perdidos entre .*: a árvore pode ter nós faltando\.$/,
    );
    expect(notes[2]).toMatch(/^4 eventos não passaram pelo motor de detecção/);
    expect(notes[3]).toMatch(
      /^Limite na origem: conexões de \/system\.slice\/docker-3c60d3f2440c\.scope, 1\.000 descartes entre/,
    );
    expect(notes[4]).toMatch(
      /^Limite na origem: pacotes DNS no host, 7 descartes entre/,
    );
    expect(notes[5]).toMatch(/^35 eventos perdidos pelo sensor entre/);
  });

  it("counters without an interval are said as such; nothing to say is no note", () => {
    expect(
      texts(
        losses([], {
          collection: { ...zero, gaps_evicted: 2 },
          queue: { ...queue, rows_pruned: 40 },
        }),
      ),
    ).toEqual([
      "2 eventos perdidos sem registro de quando: podem ser desta janela.",
      "40 linhas antigas podadas no host antes do envio: podem ser desta janela.",
    ]);
    expect(gapNotes(losses([]))).toEqual([]);
    expect(gapNotes({ ...losses([]), gaps: undefined })).toEqual([]);
  });
});
