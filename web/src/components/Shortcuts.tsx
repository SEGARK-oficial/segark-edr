import { useEffect, type ReactNode } from 'react';
import { Modal } from './Modal';
import { Kbd } from './ui';

export interface Shortcut {
  keys: string[];
  label: ReactNode;
}

/** The console's global shortcuts (also listed by "?"). Pages keep Esc for their own panels. */
export const SHORTCUTS: Shortcut[] = [
  { keys: ['/'], label: 'Ir para a busca global (host, hash, IP, domínio ou detecção)' },
  { keys: ['?'], label: 'Mostrar esta lista de atalhos' },
  { keys: ['Esc'], label: 'Fechar o painel lateral, o menu ou o diálogo aberto' },
  { keys: ['['], label: 'Recolher ou expandir o menu lateral' },
  { keys: ['↑', '↓', 'Enter'], label: 'Escolher uma sugestão da busca global' },
  { keys: ['j', 'k'], label: 'Detecções: próxima e anterior com a pré-visualização aberta' },
];

/** True when the key press belongs to a text field (shortcuts must not steal typing). */
export function isTyping(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null;
  if (!el) return false;
  return el.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName) || !!el.closest?.('.xterm');
}

/** Global single-key shortcuts (no modifier, not while typing, not while a dialog is open). */
export function useGlobalShortcuts(handlers: Record<string, () => void>): void {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey || e.defaultPrevented || isTyping(e.target)) return;
      if (document.querySelector('[role="dialog"][aria-modal="true"]')) return;
      const handler = handlers[e.key];
      if (!handler) return;
      e.preventDefault();
      handler();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [handlers]);
}

export function ShortcutsDialog({ onClose }: { onClose: () => void }) {
  return (
    <Modal title="Atalhos de teclado" onClose={onClose}>
      <dl className="shortcut-list">
        {SHORTCUTS.map((s) => (
          <div key={s.keys.join('+')} style={{ display: 'contents' }}>
            <dt>
              {s.keys.map((k) => (
                <Kbd key={k}>{k}</Kbd>
              ))}
            </dt>
            <dd>{s.label}</dd>
          </div>
        ))}
      </dl>
      <p className="muted small">Os atalhos não funcionam enquanto você digita num campo ou no terminal do Live Response.</p>
      <div className="modal-actions">
        <button type="button" className="btn btn-primary" onClick={onClose}>
          Fechar
        </button>
      </div>
    </Modal>
  );
}
