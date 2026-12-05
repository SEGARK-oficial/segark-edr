import { describe, expect, it, vi } from 'vitest';
import { RETRY_MS, reloadOnStaleBundle } from './staleBundle';

function memory() {
  const data = new Map<string, string>();
  return { getItem: (k: string) => data.get(k) ?? null, setItem: (k: string, v: string) => void data.set(k, v) };
}

describe('reloadOnStaleBundle', () => {
  it('reloads once for a chunk the deploy removed, and leaves a second failure to the page', () => {
    const storage = memory();
    const reload = vi.fn();
    const first = new Event('vite:preloadError', { cancelable: true });
    reloadOnStaleBundle(first, storage, reload, 1_000_000);
    expect(reload).toHaveBeenCalledTimes(1);
    expect(first.defaultPrevented).toBe(true);

    const again = new Event('vite:preloadError', { cancelable: true });
    reloadOnStaleBundle(again, storage, reload, 1_000_000 + RETRY_MS - 1);
    expect(reload).toHaveBeenCalledTimes(1);
    expect(again.defaultPrevented).toBe(false);

    reloadOnStaleBundle(new Event('vite:preloadError', { cancelable: true }), storage, reload, 1_000_000 + RETRY_MS);
    expect(reload).toHaveBeenCalledTimes(2);
  });

  it('never reloads when the tab cannot remember it did (storage blocked)', () => {
    const reload = vi.fn();
    const blocked = { getItem: () => { throw new Error('blocked'); }, setItem: () => undefined };
    reloadOnStaleBundle(new Event('vite:preloadError', { cancelable: true }), blocked, reload);
    expect(reload).not.toHaveBeenCalled();
  });
});
