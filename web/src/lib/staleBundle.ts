/**
 * A tab open across a deploy still runs the old bundle: the first page chunk it lazy-loads no longer exists
 * (the server answers 404) and the page fails. Vite reports it as `vite:preloadError`; the console then reloads
 * once to get the current bundle. A second failure within `RETRY_MS` is left to the page's error state
 * (components/Layout.tsx `PageBoundary`), so a missing chunk never loops reloads.
 */
const KEY = 'openedr.staleBundleReload';
export const RETRY_MS = 60_000;

export function reloadOnStaleBundle(event: Event, storage: Pick<Storage, 'getItem' | 'setItem'>, reload: () => void, now = Date.now()) {
  let last: number;
  try {
    last = Number(storage.getItem(KEY)) || 0;
  } catch {
    return;
  }
  if (now - last < RETRY_MS) return;
  try {
    storage.setItem(KEY, String(now));
  } catch {
    return;
  }
  event.preventDefault();
  reload();
}

export function installStaleBundleReload() {
  window.addEventListener('vite:preloadError', (event) =>
    reloadOnStaleBundle(event, window.sessionStorage, () => window.location.reload()));
}
