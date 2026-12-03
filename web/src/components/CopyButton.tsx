import { useEffect, useState } from 'react';

/** Copies a value to the clipboard and announces the outcome to screen readers. */
export function CopyButton({ value, label = 'Copiar', className = 'btn' }: { value: string; label?: string; className?: string }) {
  const [state, setState] = useState<'ok' | 'fail' | null>(null);
  // "Copiado." speaks of one value at one moment: it goes away by itself, and at once when the value
  // changes (curl/wget, another token), so it never claims something that was not copied.
  useEffect(() => setState(null), [value]);
  useEffect(() => {
    if (state !== 'ok') return;
    const timer = window.setTimeout(() => setState(null), 4000);
    return () => window.clearTimeout(timer);
  }, [state]);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setState('ok');
    } catch {
      setState('fail');
    }
  };
  return (
    <span className="copy">
      <button type="button" className={className} onClick={copy}>
        {label}
      </button>
      <span role="status" aria-live="polite" className="muted small">
        {state === 'ok' ? 'Copiado.' : state === 'fail' ? 'Não foi possível copiar; selecione o texto.' : ''}
      </span>
    </span>
  );
}
