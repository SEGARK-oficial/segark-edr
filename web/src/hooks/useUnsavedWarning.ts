import { useEffect } from 'react';

/**
 * While `dirty`, closing or reloading the tab asks first (the browser's own dialog). Navigation
 * inside the console is a different mechanism: components/NavigationGuard.tsx uses this hook and adds
 * the router's blocker, so screens use the guard, not this hook directly.
 */
export function useUnsavedWarning(dirty: boolean): void {
  useEffect(() => {
    if (!dirty) return;
    const handler = (e: BeforeUnloadEvent) => {
      e.preventDefault();
    };
    window.addEventListener('beforeunload', handler);
    return () => window.removeEventListener('beforeunload', handler);
  }, [dirty]);
}
