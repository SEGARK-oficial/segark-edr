import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Icon, type IconName } from './icons';

type Kind = 'success' | 'error' | 'info' | 'warning';

export interface NoticeOptions {
  /** One follow-up step (e.g. "Ver a ação", "Tentar de novo"); the toast closes after it runs. */
  action?: { label: string; onClick: () => void };
}

interface Notice extends NoticeOptions {
  id: number;
  kind: Kind;
  text: string;
}

interface NoticeApi {
  notify: (kind: Kind, text: string, options?: NoticeOptions) => void;
}

const NoticeContext = createContext<NoticeApi>({ notify: () => undefined });

const ICON: Record<Kind, IconName> = { success: 'success', error: 'error', info: 'info', warning: 'warning' };
const KIND_LABEL: Record<Kind, string> = { success: 'Sucesso', error: 'Erro', info: 'Aviso', warning: 'Atenção' };
const LIFETIME_MS: Record<Kind, number> = { success: 6_000, info: 6_000, warning: 12_000, error: 12_000 };

/** One toast: closes by itself, but not while the pointer or the focus is on it (WCAG 2.2.1). */
function Toast({ notice, onDismiss }: { notice: Notice; onDismiss: (id: number) => void }) {
  const [held, setHeld] = useState(false);
  const remaining = useRef(LIFETIME_MS[notice.kind]);
  const started = useRef(Date.now());

  useEffect(() => {
    if (held) return;
    started.current = Date.now();
    const timer = window.setTimeout(() => onDismiss(notice.id), remaining.current);
    return () => {
      window.clearTimeout(timer);
      remaining.current = Math.max(1_500, remaining.current - (Date.now() - started.current));
    };
  }, [held, notice.id, onDismiss]);

  return (
    <div
      className={`notice notice-${notice.kind}`}
      role={notice.kind === 'error' ? 'alert' : 'status'}
      onMouseEnter={() => setHeld(true)}
      onMouseLeave={() => setHeld(false)}
      onFocus={() => setHeld(true)}
      onBlur={() => setHeld(false)}
    >
      <Icon name={ICON[notice.kind]} className="notice-icon" />
      <div className="notice-body">
        <span className="sr-only">{KIND_LABEL[notice.kind]}: </span>
        <span>{notice.text}</span>
        {notice.action ? (
          <div className="notice-action">
            <button
              type="button"
              className="btn btn-small"
              onClick={() => {
                notice.action?.onClick();
                onDismiss(notice.id);
              }}
            >
              {notice.action.label}
            </button>
          </div>
        ) : null}
      </div>
      <button type="button" className="notice-close" aria-label="Fechar aviso" onClick={() => onDismiss(notice.id)}>
        <Icon name="close" size={14} />
      </button>
    </div>
  );
}

/** Non-blocking toasts (bottom right): success and information; errors stay next to the form. */
export function NoticeProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<Notice[]>([]);
  const next = useRef(1);

  const dismiss = useCallback((id: number) => setItems((list) => list.filter((n) => n.id !== id)), []);

  const notify = useCallback((kind: Kind, text: string, options?: NoticeOptions) => {
    const id = next.current++;
    setItems((list) => [...list.slice(-3), { id, kind, text, ...options }]);
  }, []);

  const value = useMemo(() => ({ notify }), [notify]);
  return (
    <NoticeContext.Provider value={value}>
      {children}
      <div className="notices" aria-live="polite" aria-relevant="additions">
        {items.map((n) => (
          <Toast key={n.id} notice={n} onDismiss={dismiss} />
        ))}
      </div>
    </NoticeContext.Provider>
  );
}

export function useNotify(): NoticeApi['notify'] {
  return useContext(NoticeContext).notify;
}
