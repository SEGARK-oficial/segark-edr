import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { Link } from 'react-router';
import { useNotify } from '../../components/Notices';
import { DEFANGABLE, defang, dataLakeSearchHref, prevalenceHref, processTreeFor, type ValueKind } from './values';

/**
 * An atomic value (IP, SHA-256, path, user, host, guid…) that can be pivoted on with one click: the value is a button
 * that opens a small menu next to it (never a modal: it must work above the drawer too). Filter "=" / exclude "!=" act
 * on the result on screen; copy and copy defanged go to the clipboard; the links open the fleet prevalence (a ready
 * query), the data lake search and the process tree.
 */
export interface PivotTarget {
  kind: ValueKind;
  column: string;
  value: string;
  /** The row's device and time, for the process tree. */
  deviceId?: string | null;
  at?: string | null;
}

export function PivotValue({
  target,
  onFilter,
  children,
  className,
  tabbable = true,
}: {
  target: PivotTarget;
  onFilter: (op: 'eq' | 'neq') => void;
  children?: ReactNode;
  className?: string;
  /** In a table the pivots of the cells stay out of the Tab order (the row's detail button is the stop); the drawer's are tabbable. */
  tabbable?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const id = useId();
  const notify = useNotify();

  const close = (refocus: boolean) => {
    setOpen(false);
    if (refocus) trigger.current?.focus();
  };

  const toggle = () => {
    if (open) return close(false);
    const r = trigger.current?.getBoundingClientRect();
    const width = 224;
    const left = r ? Math.max(8, Math.min(r.left, window.innerWidth - width - 8)) : 8;
    const flip = r ? r.bottom + 260 > window.innerHeight : false;
    setPos({ top: r ? (flip ? Math.max(8, r.top - 260) : r.bottom + 4) : 8, left });
    setOpen(true);
  };

  useEffect(() => {
    if (!open) return;
    menu.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
    const away = (e: MouseEvent) => {
      if (!menu.current?.contains(e.target as Node) && !trigger.current?.contains(e.target as Node)) setOpen(false);
    };
    // Scrolling the page or the table moves the value away from the menu; scrolling the menu itself does not.
    const leave = (e: Event) => {
      if (!(e.target instanceof Node && menu.current?.contains(e.target))) setOpen(false);
    };
    document.addEventListener('mousedown', away);
    window.addEventListener('scroll', leave, true);
    window.addEventListener('resize', leave);
    return () => {
      document.removeEventListener('mousedown', away);
      window.removeEventListener('scroll', leave, true);
      window.removeEventListener('resize', leave);
    };
  }, [open]);

  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    const items = [...(menu.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];
    const at = items.indexOf(document.activeElement as HTMLElement);
    if (e.key === 'Escape') {
      // The drawer behind closes on Esc too: this one is for the menu alone.
      e.preventDefault();
      e.stopPropagation();
      e.nativeEvent.stopImmediatePropagation();
      close(true);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      items[(at + 1) % items.length]?.focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      items[(at - 1 + items.length) % items.length]?.focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      items[0]?.focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      items[items.length - 1]?.focus();
    } else if (e.key === 'Tab') {
      setOpen(false);
    }
  };

  const copy = async (text: string, what: string) => {
    try {
      await navigator.clipboard.writeText(text);
      notify('success', `${what} copiado.`);
    } catch {
      notify('error', 'Não foi possível copiar; selecione o texto.');
    }
    close(true);
  };

  const { kind, value } = target;
  const prevalence = prevalenceHref(kind, value);
  const tree = kind === 'guid' ? processTreeFor(target.deviceId ?? null, value, target.at) : null;

  const filterWith = (op: 'eq' | 'neq') => {
    onFilter(op);
    // The value may leave the table with the filter; the trigger keeps the focus when it is still there.
    close(true);
  };

  return (
    <span className={`q-pivot${className ? ` ${className}` : ''}`}>
      <button
        ref={trigger}
        type="button"
        className="q-pivot-trigger"
        tabIndex={tabbable ? undefined : -1}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        aria-label={`${value}: pivô`}
        title={`${value} — pivô: filtrar, excluir, copiar, buscar`}
        onClick={toggle}
        onKeyDown={(e) => {
          if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && !open) {
            e.preventDefault();
            toggle();
          }
        }}
      >
        {children ?? value}
      </button>
      {open && pos ? (
        <div
          ref={menu}
          id={id}
          className="q-pivot-menu"
          role="menu"
          aria-label={`Pivô sobre ${value}`}
          style={{ top: pos.top, left: pos.left }}
          onKeyDown={onKey}
        >
          <button type="button" role="menuitem" tabIndex={-1} onClick={() => filterWith('eq')}>
            Filtrar = <span className="mono">{clip(value)}</span>
          </button>
          <button type="button" role="menuitem" tabIndex={-1} onClick={() => filterWith('neq')}>
            Excluir != <span className="mono">{clip(value)}</span>
          </button>
          <button type="button" role="menuitem" tabIndex={-1} onClick={() => void copy(value, 'Valor')}>
            Copiar
          </button>
          {DEFANGABLE.has(kind) ? (
            <button type="button" role="menuitem" tabIndex={-1} onClick={() => void copy(defang(value), 'Valor defanged')}>
              Copiar defanged
            </button>
          ) : null}
          {prevalence ? (
            <Link role="menuitem" tabIndex={-1} to={prevalence} onClick={() => close(false)}>
              Prevalência na frota
            </Link>
          ) : null}
          <Link role="menuitem" tabIndex={-1} to={dataLakeSearchHref(kind, value)} onClick={() => close(false)}>
            Ver eventos com este valor
          </Link>
          {tree ? (
            <Link role="menuitem" tabIndex={-1} to={tree} onClick={() => close(false)}>
              Abrir árvore do processo
            </Link>
          ) : null}
        </div>
      ) : null}
    </span>
  );
}


function clip(value: string): string {
  return value.length > 28 ? `${value.slice(0, 27)}…` : value;
}
