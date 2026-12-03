import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useSearchParams } from 'react-router';
import type { MatchMode } from '../../api/liveDiscover';
import { DEFAULT_PERIOD, periodFromParams, periodToParams, zoneFromParams, type Period, type PeriodPreset, type Zone } from './period';
import { valuesFromParams } from './model';

const MATCH_SET = new Set<string>(['exact', 'contains', 'prefix']);
export const LIMITS = [1000, 5000, 10000];

/**
 * The page's state that lives in the URL (contract section 5.5), with the typing kept apart: a variable typed is on
 * screen at once and goes to the URL 200 ms after the last keystroke (one history entry per edit, not per key).
 */
export function useWorkspaceParams(defaults: Record<string, string>, defaultRange: string, maxRows: number) {
  const [params, setParams] = useSearchParams();
  const { state } = useLocation();
  const setRef = useRef(setParams);
  setRef.current = setParams;
  const stateRef = useRef(state);
  stateRef.current = state;

  /** A functional write: always on the latest URL, and the router's `state` (a restored SQL) travels along. */
  const setParam = useCallback((fn: (p: URLSearchParams) => void, replace = true) => {
    setRef.current(
      (prev) => {
        const next = new URLSearchParams(prev);
        fn(next);
        return next;
      },
      { replace, state: stateRef.current },
    );
  }, []);

  const [pending, setPending] = useState<Record<string, string>>({});
  useEffect(() => {
    if (Object.keys(pending).length === 0) return;
    const timer = window.setTimeout(() => {
      setParam((p) => {
        for (const [name, value] of Object.entries(pending)) {
          if (value === (defaults[name] ?? '')) p.delete(`v.${name}`);
          else p.set(`v.${name}`, value);
        }
      });
      setPending({});
    }, 200);
    return () => window.clearTimeout(timer);
  }, [pending, defaults, setParam]);

  const fromUrl = useMemo(() => valuesFromParams(params), [params]);
  const values = useMemo(() => ({ ...defaults, ...fromUrl, ...pending }), [defaults, fromUrl, pending]);
  const setValue = useCallback((name: string, value: string) => setPending((p) => ({ ...p, [name]: value })), []);

  const matches = useMemo(() => {
    const out: Record<string, MatchMode> = {};
    for (const [k, v] of params) if (k.startsWith('m.') && MATCH_SET.has(v)) out[k.slice(2)] = v as MatchMode;
    return out;
  }, [params]);
  const setMatch = useCallback((name: string, mode: MatchMode) => setParam((p) => p.set(`m.${name}`, mode)), [setParam]);

  const preset = (['15m', '1h', '24h', '7d', '30d'].includes(defaultRange) ? defaultRange : DEFAULT_PERIOD.preset) as PeriodPreset;
  const period = useMemo(() => periodFromParams(params, { preset }), [params, preset]);
  const zone = zoneFromParams(params);
  const setPeriod = useCallback((next: Period) => setParam((p) => periodToParams(next, p)), [setParam]);
  const setZone = useCallback((z: Zone) => setParam((p) => (z === 'utc' ? p.delete('tz') : p.set('tz', z))), [setParam]);

  const asked = Number(params.get('limit'));
  const limit = LIMITS.includes(asked) && asked <= maxRows ? asked : Math.min(1000, maxRows);
  const setLimit = useCallback((n: number) => setParam((p) => (n === 1000 ? p.delete('limit') : p.set('limit', String(n)))), [setParam]);

  return {
    params,
    setParam,
    values,
    setValue,
    matches,
    setMatch,
    period,
    setPeriod,
    zone,
    setZone,
    limit,
    setLimit,
    runId: params.get('run'),
    design: params.get('mode') === 'design',
    tab: params.get('tab') === 'sql' ? ('sql' as const) : params.get('tab') === 'results' ? ('results' as const) : null,
    panel: params.get('panel') === 'schema' ? ('schema' as const) : null,
  };
}
