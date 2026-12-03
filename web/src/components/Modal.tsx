import { useEffect, useId, useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Icon } from './icons';

const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

interface ModalProps {
  title: ReactNode;
  onClose: () => void;
  /**
   * For a dialog whose content cannot be shown again (a secret shown once): no close button, and
   * neither Escape nor a click outside closes it. Only the content's own control does ("Já guardei").
   */
  explicitCloseOnly?: boolean;
  children: ReactNode;
}

/**
 * Accessible modal dialog: focus moves inside, Tab is trapped, focus returns. It closes with
 * Escape, with the close button and with a click outside; the click outside is ignored once the
 * operator has typed or chosen something in the dialog, so a stray click never discards input.
 */
export function Modal({ title, onClose, explicitCloseOnly = false, children }: ModalProps) {
  const ref = useRef<HTMLDivElement>(null);
  const titleId = useId();
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const explicitOnly = useRef(explicitCloseOnly);
  explicitOnly.current = explicitCloseOnly;
  const edited = useRef(false);
  // A press that starts inside (selecting text) and ends on the backdrop is not a click outside.
  const pressedOutside = useRef(false);

  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const box = ref.current;
    // The close button comes first in the DOM, but the dialog opens on its own first control.
    const first = Array.from(box?.querySelectorAll<HTMLElement>(FOCUSABLE) ?? []).find(
      (el) => !el.classList.contains('modal-close'),
    );
    (first ?? box)?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        if (!explicitOnly.current) onCloseRef.current();
        return;
      }
      if (e.key !== 'Tab' || !box) return;
      const items = Array.from(box.querySelectorAll<HTMLElement>(FOCUSABLE));
      if (items.length === 0) return;
      const firstItem = items[0];
      const lastItem = items[items.length - 1];
      if (e.shiftKey && document.activeElement === firstItem) {
        e.preventDefault();
        lastItem.focus();
      } else if (!e.shiftKey && document.activeElement === lastItem) {
        e.preventDefault();
        firstItem.focus();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      previous?.focus();
    };
  }, []);

  return createPortal(
    <div
      className="modal-backdrop"
      onMouseDown={(e) => {
        pressedOutside.current = e.target === e.currentTarget;
      }}
      onClick={(e) => {
        const outside = pressedOutside.current && e.target === e.currentTarget;
        pressedOutside.current = false;
        if (outside && !explicitCloseOnly && !edited.current) onClose();
      }}
    >
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        ref={ref}
        tabIndex={-1}
        onInput={() => {
          edited.current = true;
        }}
      >
        <div className="modal-head">
          <h2 id={titleId} className="modal-title">
            {title}
          </h2>
          {explicitCloseOnly ? null : (
            <button type="button" className="btn-icon modal-close" aria-label="Fechar diálogo" onClick={onClose}>
              <Icon name="close" />
            </button>
          )}
        </div>
        {children}
      </div>
    </div>,
    document.body,
  );
}
