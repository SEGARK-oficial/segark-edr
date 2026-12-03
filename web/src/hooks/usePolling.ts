import { useEffect, useRef, useState } from 'react';

/** Shortest period the console polls with (the API has no event stream for lists). */
export const MIN_POLL_MS = 15_000;

/**
 * Calls `tick` every `ms` (never faster than MIN_POLL_MS) while `enabled` and the tab is visible.
 * A hidden tab does not poll; when it becomes visible again after a full period, it ticks at once.
 * The caller's state changes only re-render its own page (no global store).
 */
export function usePolling(tick: () => void, ms: number, enabled = true): void {
  const ref = useRef(tick);
  ref.current = tick;

  useEffect(() => {
    if (!enabled) return;
    const period = Math.max(MIN_POLL_MS, ms);
    let last = Date.now();
    let timer: number | undefined;
    const stop = () => {
      if (timer !== undefined) window.clearInterval(timer);
      timer = undefined;
    };
    const run = () => {
      last = Date.now();
      ref.current();
    };
    const start = () => {
      stop();
      timer = window.setInterval(() => {
        if (document.visibilityState === 'visible') run();
      }, period);
    };
    const onVisibility = () => {
      if (document.visibilityState !== 'visible') {
        stop();
        return;
      }
      if (Date.now() - last >= period) run();
      start();
    };
    if (document.visibilityState === 'visible') start();
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      stop();
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [ms, enabled]);
}

/** When the data last finished loading (for "Atualizado às …"). */
export function useUpdatedAt(loading: boolean, data: unknown): number | null {
  const [at, setAt] = useState<number | null>(null);
  useEffect(() => {
    if (!loading && data !== undefined) setAt(Date.now());
  }, [loading, data]);
  return at;
}
