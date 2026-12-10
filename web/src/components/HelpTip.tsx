import { useId, useState, type ReactNode } from 'react';
import { Icon } from './icons';
import './helpTip.css';

/**
 * Help on demand (disclosure): a small "?" button next to a label opens the explanation in place. The text stays in the
 * DOM while closed (`hidden`), so a control can keep pointing to it with `aria-describedby` and a screen reader still
 * reads it; the form stays quiet and the help opens only when someone needs it.
 */
export function useHelpTip(subject: string) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const button = (
    <button
      type="button"
      className="help-tip"
      aria-expanded={open}
      aria-controls={id}
      aria-label={`Ajuda: ${subject}`}
      title={open ? 'Fechar a ajuda' : 'Ajuda'}
      onClick={() => setOpen((o) => !o)}
    >
      <Icon name="help" size={16} />
    </button>
  );
  const panel = (children: ReactNode, className = '') => (
    <div id={id} className={`help-tip-panel ${className}`.trim()} hidden={!open}>
      {children}
    </div>
  );
  return { id, open, button, panel };
}
