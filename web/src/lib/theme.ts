import { useCallback, useEffect, useState } from 'react';

/** The user's choice; "system" follows the operating system's light/dark setting. */
export type ThemePref = 'light' | 'dark' | 'system';
export const THEME_PREFS: ThemePref[] = ['light', 'dark', 'system'];
export const THEME_LABEL: Record<ThemePref, string> = { light: 'Claro', dark: 'Escuro', system: 'Do sistema' };

const KEY = 'openedr.theme';
const QUERY = '(prefers-color-scheme: dark)';

// Browser storage holds only per-viewer conveniences (theme, sidebar); it can be missing or throw.
export function readPref<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const value = window.localStorage.getItem(key);
    return value && (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
  } catch {
    return fallback;
  }
}

export function writePref(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value);
  } catch {
    // private window or blocked storage: the choice lasts for this page only
  }
}

function systemDark(): boolean {
  return typeof window.matchMedia === 'function' && window.matchMedia(QUERY).matches;
}

export function resolveTheme(pref: ThemePref): 'light' | 'dark' {
  if (pref === 'system') return systemDark() ? 'dark' : 'light';
  return pref;
}

/** Sets data-theme on <html>; called before the first render (main.tsx) and on every change. */
export function applyTheme(pref: ThemePref = readPref(KEY, THEME_PREFS, 'light')): void {
  document.documentElement.dataset.theme = resolveTheme(pref);
}

export function useTheme(): [ThemePref, (next: ThemePref) => void] {
  const [pref, setPref] = useState<ThemePref>(() => readPref(KEY, THEME_PREFS, 'light'));

  useEffect(() => {
    applyTheme(pref);
    if (pref !== 'system' || typeof window.matchMedia !== 'function') return;
    const media = window.matchMedia(QUERY);
    const follow = () => applyTheme('system');
    media.addEventListener('change', follow);
    return () => media.removeEventListener('change', follow);
  }, [pref]);

  const choose = useCallback((next: ThemePref) => {
    writePref(KEY, next);
    setPref(next);
  }, []);
  return [pref, choose];
}

/** Table density: a per-viewer preference, like the theme (data-density on <html>). */
export type DensityPref = 'comfortable' | 'compact';
export const DENSITY_PREFS: DensityPref[] = ['comfortable', 'compact'];
export const DENSITY_LABEL: Record<DensityPref, string> = { comfortable: 'Confortável', compact: 'Compacta' };
const DENSITY_KEY = 'openedr.density';

export function applyDensity(pref: DensityPref = readPref(DENSITY_KEY, DENSITY_PREFS, 'comfortable')): void {
  document.documentElement.dataset.density = pref;
}

export function useDensity(): [DensityPref, (next: DensityPref) => void] {
  const [pref, setPref] = useState<DensityPref>(() => readPref(DENSITY_KEY, DENSITY_PREFS, 'comfortable'));
  useEffect(() => applyDensity(pref), [pref]);
  const choose = useCallback((next: DensityPref) => {
    writePref(DENSITY_KEY, next);
    setPref(next);
  }, []);
  return [pref, choose];
}

/** An on/off per-viewer preference (filter panel shown, automatic refresh…). */
export function useTogglePref(key: string, fallback: boolean): [boolean, (next: boolean) => void] {
  const [on, setOn] = useState(() => readPref(key, ['on', 'off'], fallback ? 'on' : 'off') === 'on');
  const set = useCallback(
    (next: boolean) => {
      writePref(key, next ? 'on' : 'off');
      setOn(next);
    },
    [key],
  );
  return [on, set];
}
