import { useEffect, useId, useRef, type ReactNode } from 'react';
import { Icon } from './icons';
import './sidePanel.css';

/**
 * Slide-out preview next to a list (detections): the list stays usable behind it.
 * Esc closes; focus moves to the title for each new `focusKey` and back to the control that
 * opened it when the panel closes.
 */
export function SidePanel({
  title,
  onClose,
  children,
  actions,
  label,
  focusKey,
}: {
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  actions?: ReactNode;
  label: string;
  focusKey: string;
}) {
  const id = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const opener = useRef<Element | null>(null);

  useEffect(() => {
    if (!opener.current && document.activeElement && !heading.current?.closest('aside')?.contains(document.activeElement)) {
      opener.current = document.activeElement;
    }
    heading.current?.focus();
  }, [focusKey]);

  useEffect(
    () => () => {
      const el = opener.current as HTMLElement | null;
      if (el && typeof el.focus === 'function' && document.contains(el)) el.focus();
    },
    [],
  );

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // An Esc something inside already used (a menu, the editor's autocomplete) closes only that.
      if (e.key === 'Escape' && !e.defaultPrevented && !document.querySelector('[aria-modal="true"]')) onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <aside className="side-panel" aria-labelledby={`${id}-title`}>
      <header className="side-panel-head">
        <span className="side-panel-kicker">{label}</span>
        <h2 id={`${id}-title`} ref={heading} tabIndex={-1}>
          {title}
        </h2>
        <button type="button" className="btn-icon side-panel-close" aria-label="Fechar a pré-visualização" onClick={onClose}>
          <Icon name="close" />
        </button>
      </header>
      {actions ? <div className="side-panel-actions">{actions}</div> : null}
      <div className="side-panel-body">{children}</div>
    </aside>
  );
}
