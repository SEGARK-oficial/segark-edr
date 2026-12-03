import { useCallback, useEffect, useState } from 'react';
import { huntApi, type HuntRun } from '../../api/hunt';
import { isAbort } from '../../lib/errors';

/** Tunable for tests: how often a running query is asked for its progress, and how many rows come per request. */
export const huntConfig = { pollMs: 1000, pageSize: 1000, retries: 2 };

export interface HuntRunState {
  /** The last answer (columns and progress); its `rows` are in `rows`, whole. */
  run: HuntRun | undefined;
  rows: unknown[][];
  error: unknown;
  /** Rows of a finished run still arriving ("Carregando 2.000 de 8.000 linhas…"). */
  loadingRows: { loaded: number; total: number } | null;
  /** Asks again now (after cancelling). */
  refresh: () => void;
}

interface Inner {
  id: string | null;
  run?: HuntRun;
  rows: unknown[][];
  error: unknown;
  loadingRows: { loaded: number; total: number } | null;
}

const wait = (ms: number) => new Promise<void>((resolve) => window.setTimeout(resolve, ms));

/** A request that survives a blip (a 502 between two polls): two more tries, with growing pauses. */
async function withRetry<T>(call: () => Promise<T>, signal: AbortSignal): Promise<T> {
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await call();
    } catch (err) {
      const status = (err as { status?: number } | null)?.status;
      const fatal = status !== undefined && status >= 400 && status < 500 && status !== 429;
      if (signal.aborted || isAbort(err) || fatal || attempt >= huntConfig.retries) throw err;
      await wait(huntConfig.pollMs * 2 ** attempt);
    }
  }
}

/**
 * Follows one data lake run: polls while it runs (progress only, one row per request), then loads every stored row (the
 * API pages them). Pauses while the tab is hidden. The run lives on the server for 24 h, so the id in the URL brings it
 * back.
 */
export function useHuntRun(runId: string | null): HuntRunState {
  const [state, setState] = useState<Inner>({ id: null, rows: [], error: undefined, loadingRows: null });
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (!runId) return;
    const ctrl = new AbortController();
    let timer: number | undefined;
    let first = true;

    const loadRows = async (head: HuntRun) => {
      const rows = first ? [...head.rows] : [];
      while (rows.length < head.row_count) {
        setState((s) => ({ ...s, id: runId, run: head, loadingRows: { loaded: rows.length, total: head.row_count } }));
        const next = await withRetry(() => huntApi.run(runId, { offset: rows.length, limit: huntConfig.pageSize }, ctrl.signal), ctrl.signal);
        if (ctrl.signal.aborted) return;
        if (next.rows.length === 0) break;
        rows.push(...next.rows);
      }
      setState({ id: runId, run: { ...head, rows: [] }, rows, error: undefined, loadingRows: null });
    };

    const tick = async () => {
      if (document.hidden) {
        timer = window.setTimeout(() => void tick(), huntConfig.pollMs);
        return;
      }
      try {
        const head = await withRetry(
          () => huntApi.run(runId, { offset: 0, limit: first ? huntConfig.pageSize : 1 }, ctrl.signal),
          ctrl.signal,
        );
        if (ctrl.signal.aborted) return;
        if (head.status === 'running') {
          first = false;
          setState({ id: runId, run: head, rows: [], error: undefined, loadingRows: null });
          timer = window.setTimeout(() => void tick(), huntConfig.pollMs);
          return;
        }
        await loadRows(head);
      } catch (error) {
        if (ctrl.signal.aborted || isAbort(error)) return;
        setState((s) => ({ id: runId, run: s.id === runId ? s.run : undefined, rows: [], error, loadingRows: null }));
      }
    };

    const onVisible = () => {
      if (!document.hidden && timer !== undefined) {
        window.clearTimeout(timer);
        void tick();
      }
    };
    document.addEventListener('visibilitychange', onVisible);
    void tick();
    return () => {
      ctrl.abort();
      window.clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [runId, nonce]);

  const refresh = useCallback(() => setNonce((n) => n + 1), []);
  // Another run's data is never shown under this id.
  const mine = runId !== null && state.id === runId;
  return {
    run: mine ? state.run : undefined,
    rows: mine ? state.rows : [],
    error: mine ? state.error : undefined,
    loadingRows: mine ? state.loadingRows : null,
    refresh,
  };
}
