import { useCallback, useEffect, useRef, useState, type DependencyList } from 'react';
import { isAbort } from '../lib/errors';

export interface AsyncState<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
  reload: () => void;
  setData: (update: (current: T | undefined) => T | undefined) => void;
}

interface Inner<T> {
  data: T | undefined;
  error: unknown;
  loading: boolean;
}

function sameDeps(a: DependencyList | null, b: DependencyList): boolean {
  return a !== null && a.length === b.length && a.every((value, i) => Object.is(value, b[i]));
}

/**
 * Runs `load` when `deps` change (and on reload()). Aborts the previous request; stale responses
 * are ignored. `enabled: false` skips loading entirely. A failed reload with unchanged deps keeps the
 * previous data alongside the error.
 */
export function useAsync<T>(
  load: (signal: AbortSignal) => Promise<T>,
  deps: DependencyList,
  options: { enabled?: boolean } = {},
): AsyncState<T> {
  const enabled = options.enabled ?? true;
  const [state, setState] = useState<Inner<T>>({ data: undefined, error: undefined, loading: enabled });
  const [nonce, setNonce] = useState(0);
  const loadRef = useRef(load);
  loadRef.current = load;
  // The deps the data on screen was loaded for.
  const loadedDeps = useRef<DependencyList | null>(null);

  useEffect(() => {
    if (!enabled) {
      setState((s) => (s.loading ? { ...s, loading: false } : s));
      return;
    }
    const ctrl = new AbortController();
    const requested = deps;
    setState((s) => ({ data: s.data, error: undefined, loading: true }));
    loadRef.current(ctrl.signal).then(
      (data) => {
        if (ctrl.signal.aborted) return;
        loadedDeps.current = requested;
        setState({ data, error: undefined, loading: false });
      },
      (error: unknown) => {
        if (ctrl.signal.aborted || isAbort(error)) return;
        // A failed reload of the same thing (a background refresh hitting 429/5xx) keeps what is on
        // screen, flagged by Loadable; data loaded for other deps (another device, page or filter) is
        // never shown next to this error.
        const same = sameDeps(loadedDeps.current, requested);
        setState((s) => ({ data: same ? s.data : undefined, error, loading: false }));
      },
    );
    return () => ctrl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, nonce, enabled]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  const setData = useCallback(
    (update: (current: T | undefined) => T | undefined) => setState((s) => ({ ...s, data: update(s.data) })),
    [],
  );

  return { data: state.data, error: state.error, loading: state.loading, reload, setData };
}
