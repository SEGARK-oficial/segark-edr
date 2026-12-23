import {
  Children,
  cloneElement,
  forwardRef,
  useEffect,
  useId,
  useRef,
  type ButtonHTMLAttributes,
  type CSSProperties,
  type InputHTMLAttributes,
  type ReactElement,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from 'react';
import { Link, useLocation } from 'react-router';
import type { ActionState, AlertStatus, DeviceState, IsolationState, PolicyVersionState, Severity } from '../api/types';
import type { AsyncState } from '../hooks/useAsync';
import { describeError, errorKind } from '../lib/errors';
import { formatLocal, formatLocalShort, formatNumber, formatUtc, parseDate, prettyJson } from '../lib/format';
import {
  ACTION_STATE_LABEL,
  ALERT_STATUS_LABEL,
  DEVICE_STATE_LABEL,
  ISOLATION_LABEL,
  SEVERITY_LABEL,
  VERSION_STATE_LABEL,
  label,
} from '../lib/labels';
import { Icon, type IconName } from './icons';

const cx = (...names: (string | false | null | undefined)[]) => names.filter(Boolean).join(' ');

/**
 * A few secondary actions behind one button (disclosure, not an ARIA menu: its items are ordinary links and buttons in
 * tab order). Closes on Escape, on a click outside and after an item is used, so it never stays open over the page.
 */
export function MenuDisclosure({ label, children, className, align = 'end' }: { label: ReactNode; children: ReactNode; className?: string; align?: 'start' | 'end' }) {
  const ref = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const close = (e: MouseEvent | KeyboardEvent) => {
      const el = ref.current;
      if (!el?.open) return;
      if (e instanceof KeyboardEvent) {
        if (e.key !== 'Escape') return;
        el.open = false;
        el.querySelector('summary')?.focus();
        return;
      }
      if (!el.contains(e.target as Node)) el.open = false;
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', close);
    };
  }, []);
  return (
    <details ref={ref} className={cx('menu-disclosure', `align-${align}`, className)}>
      <summary className="btn">
        {label} <Icon name="chevronDown" size={14} />
      </summary>
      <div
        className="menu-disclosure-body"
        onClick={(e) => {
          if ((e.target as HTMLElement).closest('a, button') && ref.current) ref.current.open = false;
        }}
      >
        {children}
      </div>
    </details>
  );
}

// ------------------------------------------------------------------ layout pieces

export interface BreadcrumbItem {
  label: ReactNode;
  /** Omitted for the current page (the last item). */
  to?: string;
}

/** Where a detail page sits: area › list › item. The last item is the current page. */
export function Breadcrumbs({ items, backTo }: { items: BreadcrumbItem[]; backTo?: string | false }) {
  const location = useLocation();
  if (items.length === 0) return null;
  const origin: unknown = location.state?.returnTo;
  const safeOrigin = typeof origin === 'string' && /^\/(?!\/)[^\\\s]*$/.test(origin) && origin !== location.pathname + location.search;
  const parent = items.slice(0, -1).findLast((item) => item.to)?.to;
  const back = backTo === false ? undefined : safeOrigin ? origin : backTo ?? parent;
  return (
    <nav className="breadcrumbs" aria-label="Trilha de navegação">
      {back ? <Link to={back} className="breadcrumbs-back"><Icon name="arrowLeft" /> Voltar</Link> : null}
      <ol>
        {items.map((item, i) => {
          const last = i === items.length - 1;
          return (
            <li key={i}>
              {item.to && !last && item.to !== location.pathname ? <Link to={item.to}>{item.label}</Link>
                : <span className={last ? undefined : 'breadcrumb-parent'} aria-current={last ? 'page' : undefined}>{item.label}</span>}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

/** Title, optional trail and meta line, and the page's actions (one primary per page). */
export function PageHeader({
  title,
  subtitle,
  actions,
  breadcrumbs,
  backTo,
  meta,
  icon,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  breadcrumbs?: BreadcrumbItem[];
  backTo?: string | false;
  /** Badges or facts under the title (state, health, owner). */
  meta?: ReactNode;
  icon?: IconName;
}) {
  return (
    <header className="page-header">
      <div className="page-header-main">
        {breadcrumbs ? <Breadcrumbs items={breadcrumbs} backTo={backTo} /> : null}
        <h1>
          {icon ? (
            <span className="entity-icon" aria-hidden="true">
              <Icon name={icon} size={20} />
            </span>
          ) : null}
          {title}
        </h1>
        {subtitle ? <p className="page-subtitle">{subtitle}</p> : null}
        {meta ? <div className="page-meta">{meta}</div> : null}
      </div>
      {actions ? <div className="page-actions">{actions}</div> : null}
    </header>
  );
}

export function Card({
  title,
  subtitle,
  actions,
  children,
  className,
  flush,
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  /** Header and body separated by a rule; the body owns its padding (tables edge to edge). */
  flush?: boolean;
}) {
  const id = useId();
  return (
    <section className={cx('card', flush && 'card-flush', className)} aria-labelledby={title ? id : undefined}>
      {title || actions ? (
        <div className="card-head">
          {title ? (
            <div>
              <h2 id={id}>{title}</h2>
              {subtitle ? <p className="card-subtitle">{subtitle}</p> : null}
            </div>
          ) : (
            <span />
          )}
          {actions ? <div className="card-actions">{actions}</div> : null}
        </div>
      ) : null}
      {children}
    </section>
  );
}

/** Filters and actions above a list: controls on the left, `end` pushed to the right. */
export function Toolbar({ label, children, end }: { label: string; children?: ReactNode; end?: ReactNode }) {
  return (
    <div className="toolbar" role="group" aria-label={label}>
      {children}
      {end ? <div className="toolbar-end">{end}</div> : null}
    </div>
  );
}

// ------------------------------------------------------------------ buttons

export type ButtonVariant = 'default' | 'primary' | 'secondary' | 'danger' | 'ghost';
export type ButtonSize = 'sm' | 'md' | 'lg';

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  icon?: IconName;
  /** Busy: the button is disabled and shows a spinner (the label stays, for screen readers). */
  loading?: boolean;
}

export function buttonClass(variant: ButtonVariant = 'default', size: ButtonSize = 'md', extra?: string): string {
  return cx('btn', variant !== 'default' && `btn-${variant}`, size === 'sm' && 'btn-small', size === 'lg' && 'btn-large', extra);
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'default', size = 'md', icon, loading, disabled, className, children, type = 'button', ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      className={buttonClass(variant, size, className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <span className="spinner btn-spinner" aria-hidden="true" /> : icon ? <Icon name={icon} /> : null}
      {children}
    </button>
  );
});

/** A button with only an icon: the label is required (accessible name and tooltip). */
export const IconButton = forwardRef<
  HTMLButtonElement,
  Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'children'> & { icon: IconName; label: string; size?: 'sm' | 'md' }
>(function IconButton({ icon, label, size = 'md', className, type = 'button', ...rest }, ref) {
  return (
    <button
      ref={ref}
      type={type}
      className={cx('btn-icon', size === 'sm' && 'btn-small', className)}
      aria-label={label}
      title={label}
      {...rest}
    >
      <Icon name={icon} size={size === 'sm' ? 14 : 16} />
    </button>
  );
});

// ------------------------------------------------------------------ form controls

export const TextInput = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function TextInput(
  { className, type = 'text', ...rest },
  ref,
) {
  return <input ref={ref} type={type} className={cx('input', className)} {...rest} />;
});

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(function Select(
  { className, ...rest },
  ref,
) {
  return <select ref={ref} className={cx('select', className)} {...rest} />;
});

export const TextArea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(function TextArea(
  { className, ...rest },
  ref,
) {
  return <textarea ref={ref} className={cx('textarea', className)} {...rest} />;
});

/** A search box with the magnifier inside (the label is the accessible name). */
export const SearchInput = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement> & { label: string }>(
  function SearchInput({ label, className, ...rest }, ref) {
    return (
      <span className={cx('search-input', className)}>
        <Icon name="search" />
        <input ref={ref} type="search" aria-label={label} {...rest} />
      </span>
    );
  },
);

/**
 * Mutually exclusive options shown as a switch (radio group). An option with `disabled` (the reason, in words) stays
 * focusable and announced (`aria-disabled`, described by the reason, which is also its tooltip) but cannot be chosen.
 */
export function Segmented<V extends string>({
  legend,
  options,
  value,
  onChange,
  showLegend,
}: {
  legend: string;
  options: { value: V; label: ReactNode; disabled?: string }[];
  value: V;
  onChange: (next: V) => void;
  /** Writes the legend above the options too, where two of these controls sit together. */
  showLegend?: boolean;
}) {
  const name = useId();
  const hint = (i: number) => `${name}-hint-${i}`;
  const control = (
    <fieldset className="segmented">
      <legend>{legend}</legend>
      {options.map((o, i) => (
        <label key={o.value} className={o.disabled ? 'is-disabled' : undefined} title={o.disabled || undefined}>
          <input
            type="radio"
            name={name}
            value={o.value}
            checked={value === o.value}
            aria-disabled={o.disabled ? true : undefined}
            aria-describedby={o.disabled ? hint(i) : undefined}
            onChange={() => {
              if (!o.disabled) onChange(o.value);
            }}
          />
          {o.label}
        </label>
      ))}
      {options.map((o, i) =>
        o.disabled ? (
          <span key={o.value} id={hint(i)} className="sr-only">
            {o.disabled}
          </span>
        ) : null,
      )}
    </fieldset>
  );
  if (!showLegend) return control;
  return (
    <div className="segmented-field">
      <span aria-hidden="true">{legend}</span>
      {control}
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return <kbd className="kbd">{children}</kbd>;
}

// ------------------------------------------------------------------ badges

export type Tone = 'neutral' | 'info' | 'success' | 'warning' | 'danger' | 'pending' | 'critical';

export function Badge({ tone = 'neutral', children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={`badge badge-${tone}`} title={title}>
      {children}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const known = Object.prototype.hasOwnProperty.call(SEVERITY_LABEL, severity) ? severity : 'unknown';
  return <span className={`sev sev-${known}`}>{label(SEVERITY_LABEL, severity)}</span>;
}

const ALERT_STATUS_TONE: Record<AlertStatus, Tone> = {
  new: 'info',
  in_progress: 'warning',
  resolved: 'success',
  false_positive: 'neutral',
};

export function AlertStatusBadge({ status }: { status: AlertStatus | string }) {
  return <Badge tone={ALERT_STATUS_TONE[status as AlertStatus] ?? 'neutral'}>{label(ALERT_STATUS_LABEL, status)}</Badge>;
}

const ACTION_TONE: Record<ActionState, Tone> = {
  requested: 'pending',
  queued: 'pending',
  delivered: 'info',
  accepted: 'info',
  succeeded: 'success',
  failed: 'danger',
  rejected: 'danger',
  expired: 'neutral',
  cancelled: 'neutral',
};

export function ActionStateBadge({ state }: { state: ActionState | string }) {
  return <Badge tone={ACTION_TONE[state as ActionState] ?? 'neutral'}>{label(ACTION_STATE_LABEL, state)}</Badge>;
}

const DEVICE_TONE: Record<DeviceState, Tone> = {
  active: 'success',
  blocked: 'danger',
  deregistered: 'neutral',
  revoked: 'neutral',
  superseded: 'neutral',
};

export function DeviceStateBadge({ state }: { state: DeviceState | string }) {
  return <Badge tone={DEVICE_TONE[state as DeviceState] ?? 'neutral'}>{label(DEVICE_STATE_LABEL, state)}</Badge>;
}

export function OnlineBadge({ online }: { online: boolean }) {
  return <Badge tone={online ? 'success' : 'neutral'}>{online ? 'Online' : 'Offline'}</Badge>;
}

/** Pending states are shown as pending: the platform only marks a host isolated after the agent
 * confirms (the Isolation action succeeded). */
export function IsolationBadge({ state, subject = 'host' }: { state: IsolationState | string; subject?: 'host' | 'container' }) {
  const text = label(ISOLATION_LABEL, state);
  const stillIsolated = subject === 'container' ? 'O contêiner continua isolado.' : 'O host continua isolado.';
  switch (state) {
    case 'isolated':
      return <Badge tone="critical">{text}</Badge>;
    case 'isolation_pending':
      return (
        <Badge tone="pending" title="Pedido enviado; o agente ainda não confirmou o isolamento.">
          {text} · aguardando o agente
        </Badge>
      );
    case 'release_pending':
      return (
        <Badge tone="pending" title={`Pedido enviado; o agente ainda não confirmou a liberação. ${stillIsolated}`}>
          {text} · aguardando o agente
        </Badge>
      );
    case 'not_isolated':
      return <Badge tone="neutral">{text}</Badge>;
    default:
      return <Badge tone="warning">{text}</Badge>;
  }
}

const VERSION_TONE: Record<PolicyVersionState, Tone> = {
  draft: 'neutral',
  pending_approval: 'pending',
  published: 'success',
  superseded: 'neutral',
  rejected: 'danger',
};

export function VersionStateBadge({ state }: { state: PolicyVersionState | string }) {
  return <Badge tone={VERSION_TONE[state as PolicyVersionState] ?? 'neutral'}>{label(VERSION_STATE_LABEL, state)}</Badge>;
}

// ------------------------------------------------------------------ values

/** Local time of the browser; UTC on hover. */
export function Time({ value, fallback = '—' }: { value: string | number | null | undefined; fallback?: string }) {
  const date = parseDate(value);
  if (!date) {
    return value ? <span>{String(value)}</span> : <span className="muted">{fallback}</span>;
  }
  return (
    <time dateTime={date.toISOString()} title={`${formatLocal(date)} · ${formatUtc(date)}`}>
      {formatLocalShort(date)}
    </time>
  );
}

export function Num({ value }: { value: number | null | undefined }) {
  return <>{formatNumber(value)}</>;
}

export function Mono({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <code className="mono" title={title}>
      {children}
    </code>
  );
}

export function JsonBlock({ value, label: aria }: { value: unknown; label?: string }) {
  return (
    <pre className="json" tabIndex={0} aria-label={aria ?? 'JSON'}>
      {prettyJson(value)}
    </pre>
  );
}

export function KeyValue({ items }: { items: [ReactNode, ReactNode][] }) {
  return (
    <dl className="kv">
      {items.map(([k, v], i) => (
        <div key={i} className="kv-row">
          <dt>{k}</dt>
          <dd>{v === null || v === undefined || v === '' ? <span className="muted">—</span> : v}</dd>
        </div>
      ))}
    </dl>
  );
}

// ------------------------------------------------------------------ states

/** A grey placeholder in the shape of the content that is loading (decorative). */
export function Skeleton({
  width,
  height,
  className,
  circle,
}: {
  width?: number | string;
  height?: number | string;
  className?: string;
  circle?: boolean;
}) {
  const style: CSSProperties = { width, height };
  return <span className={cx('skeleton', circle && 'skeleton-circle', className)} style={style} aria-hidden="true" />;
}

const LINE_WIDTHS = ['92%', '78%', '64%', '86%', '55%'];

export function SkeletonText({ lines = 3 }: { lines?: number }) {
  return (
    <span className="skeleton-lines" aria-hidden="true">
      {Array.from({ length: lines }, (_, i) => (
        <Skeleton key={i} width={LINE_WIDTHS[i % LINE_WIDTHS.length]} />
      ))}
    </span>
  );
}

export function SkeletonTable({ rows = 6, columns = 5 }: { rows?: number; columns?: number }) {
  return (
    <div className="skeleton-table" aria-hidden="true" style={{ '--skeleton-cols': `repeat(${columns}, minmax(0, 1fr))` } as CSSProperties}>
      {Array.from({ length: rows + 1 }, (_, r) => (
        <div key={r} className="skeleton-row">
          {Array.from({ length: columns }, (_, c) => (
            <Skeleton key={c} width={r === 0 ? '45%' : LINE_WIDTHS[(r + c) % LINE_WIDTHS.length]} height={r === 0 ? 8 : 10} />
          ))}
        </div>
      ))}
    </div>
  );
}

export type SkeletonKind = 'lines' | 'table' | 'card' | 'kpis' | 'page';

function SkeletonOf({ kind }: { kind: SkeletonKind }) {
  switch (kind) {
    case 'table':
      return <SkeletonTable />;
    case 'card':
      return (
        <div className="skeleton-card" aria-hidden="true">
          <Skeleton width="30%" height={14} />
          <div style={{ height: 12 }} />
          <SkeletonText lines={4} />
        </div>
      );
    case 'kpis':
      return (
        <div className="skeleton-kpis" aria-hidden="true">
          {Array.from({ length: 5 }, (_, i) => (
            <Skeleton key={i} className="skeleton-block" height={84} />
          ))}
        </div>
      );
    case 'page':
      return (
        <div className="skeleton-page" aria-hidden="true">
          <Skeleton width="22%" height={22} />
          <Skeleton width="48%" height={12} />
          <SkeletonOf kind="table" />
        </div>
      );
    default:
      return (
        <div className="skeleton-card" aria-hidden="true">
          <SkeletonText />
        </div>
      );
  }
}

/** Loading state: a skeleton of the content (no lone spinner) plus the text for screen readers.
 * `inline` keeps a small spinner and visible text (inside a sentence or a tight space). */
export function Loading({ text = 'Carregando…', kind = 'lines', inline }: { text?: string; kind?: SkeletonKind; inline?: boolean }) {
  if (inline) {
    return (
      <div className="state state-flex state-loading" role="status" aria-live="polite">
        <span className="spinner" aria-hidden="true" /> {text}
      </div>
    );
  }
  return (
    <div className="state-skeleton" role="status" aria-live="polite" aria-busy="true">
      <span className="sr-only">{text}</span>
      <SkeletonOf kind={kind} />
    </div>
  );
}

/** Empty state with the next step: an icon, a title, a short text and (optionally) an action. */
export function EmptyState({
  title,
  children,
  icon = 'inbox',
  action,
  compact,
  className,
  role,
}: {
  title?: ReactNode;
  children?: ReactNode;
  icon?: IconName;
  action?: ReactNode;
  compact?: boolean;
  className?: string;
  role?: 'alert' | 'status';
}) {
  return (
    <div className={cx('empty-state', compact && 'compact', className)} role={role}>
      <span className="empty-state-icon" aria-hidden="true">
        <Icon name={icon} size={compact ? 16 : 20} />
      </span>
      <div className="state-body">
        {title ? <p className="empty-state-title">{title}</p> : null}
        {children ? <div className="empty-state-text">{children}</div> : null}
        {action ? <div className="empty-state-action">{action}</div> : null}
      </div>
    </div>
  );
}

/** Short empty message inside a card or list (the compact empty state). */
export function Empty({ children, action }: { children: ReactNode; action?: ReactNode }) {
  return (
    <EmptyState compact action={action} className="state-empty">
      {children}
    </EmptyState>
  );
}

/** The server's code and message, folded: technical, in English, for support. */
function TechDetails({ error }: { error: unknown }) {
  const text = describeError(error);
  if (!text.code && !text.detail) return null;
  return (
    <details className="tech-details">
      <summary>Detalhes técnicos</summary>
      <code>
        {[text.code ? `${text.code}${text.status ? ` (HTTP ${text.status})` : ''}` : null, text.detail].filter(Boolean).join(' · ')}
      </code>
    </details>
  );
}

/** Error of a list or a record. 403: what the role cannot see (no retry); 404: neutral (it may
 * be another tenant's); anything else: the message in Portuguese and "Tentar de novo". */
export function ErrorBox({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const text = describeError(error);
  const kind = errorKind(error);
  if (kind === 'forbidden') {
    return (
      <EmptyState icon="lock" role="alert" className="state-forbidden" title="Sem permissão para ver isto">
        <p>
          {text.title} O seu papel não dá acesso a estas informações; se precisar delas, peça acesso a um administrador
          do tenant.
        </p>
        <TechDetails error={error} />
      </EmptyState>
    );
  }
  if (kind === 'not_found') {
    return (
      <EmptyState icon="inbox" role="alert" className="state-notfound" title="Item não encontrado">
        <p>{text.title}</p>
      </EmptyState>
    );
  }
  return (
    <div className="state state-error state-with-icon" role="alert">
      <Icon name="error" className="state-icon" />
      <div className="state-body">
        <strong>{text.title}</strong>
        <TechDetails error={error} />
      </div>
      {onRetry ? (
        <div className="state-actions">
          <Button size="sm" icon="refresh" onClick={onRetry}>
            Tentar de novo
          </Button>
        </div>
      ) : null}
    </div>
  );
}

/** Error next to the form or button that caused it. */
export function InlineError({ error }: { error: unknown }) {
  if (!error) return null;
  const text = describeError(error);
  return (
    <div className="inline-error" role="alert">
      {text.title}
      <TechDetails error={error} />
    </div>
  );
}

/** Loading (skeleton) / error / empty states for a list or a record. */
export function Loadable<T>({
  state,
  isEmpty,
  empty,
  loadingText,
  skeleton = 'lines',
  children,
}: {
  state: AsyncState<T>;
  isEmpty?: (data: T) => boolean;
  empty?: ReactNode;
  loadingText?: string;
  skeleton?: SkeletonKind;
  children: (data: T) => ReactNode;
}) {
  // A transient failure while refreshing data already on screen (429, 5xx, offline) keeps it, flagged;
  // losing access (403) or the record (404) replaces it.
  const kind = state.error ? errorKind(state.error) : null;
  const stale = state.data !== undefined && (kind === 'rate_limited' || kind === 'offline' || kind === 'other');
  if (state.error && !stale) return <ErrorBox error={state.error} onRetry={state.reload} />;
  if (state.data === undefined) {
    return state.loading ? <Loading text={loadingText} kind={skeleton} /> : <Empty>Nada para mostrar.</Empty>;
  }
  if (isEmpty && isEmpty(state.data) && !stale) return <Empty>{empty ?? 'Nenhum item encontrado.'}</Empty>;
  return (
    <div className={state.loading ? 'is-refreshing' : undefined} aria-busy={state.loading}>
      {stale ? (
        <div className="inline-error stale-notice" role="status">
          Não foi possível atualizar agora; mostrando os últimos dados.{' '}
          <button type="button" className={buttonClass('default', 'sm')} onClick={state.reload}>
            Tentar de novo
          </button>
          <TechDetails error={state.error} />
        </div>
      ) : null}
      {isEmpty && isEmpty(state.data) ? <Empty>{empty ?? 'Nenhum item encontrado.'}</Empty> : children(state.data)}
    </div>
  );
}

// ------------------------------------------------------------------ data display

/** A KPI that opens the filtered list (dashboard). */
export function StatTile({
  title,
  value,
  to,
  hint,
  tone,
  icon,
}: {
  title: string;
  value: number | undefined;
  to: string;
  hint?: ReactNode;
  tone?: 'danger' | 'warning' | 'success' | 'info';
  icon?: IconName;
}) {
  return (
    // Value first in the DOM ("8 Detecções abertas" as the link name); the grid shows the title on top.
    <Link className={cx('kpi', tone && `kpi-${tone}`)} to={to}>
      <span className="kpi-value">{formatNumber(value ?? 0)}</span>
      <span className="kpi-title">{title}</span>
      {icon ? (
        <span className="kpi-icon" aria-hidden="true">
          <Icon name={icon} size={18} />
        </span>
      ) : null}
      {hint ? <span className="kpi-hint">{hint}</span> : null}
    </Link>
  );
}

/** "Atualizado às 14:03:12" with a live dot while automatic refresh is on. */
export function UpdatedAt({ at, live }: { at: number | null; live?: boolean }) {
  if (!at) return null;
  const date = new Date(at);
  return (
    <span className="updated-at" title={formatUtc(date)}>
      <span className={cx('live-dot', !live && 'paused')} aria-hidden="true" />
      Atualizado às {date.toLocaleTimeString('pt-BR')}
      {live ? <span className="sr-only"> (atualização automática ligada)</span> : null}
    </span>
  );
}

// ------------------------------------------------------------------ forms

/** Label + one form control (+ optional hint linked with aria-describedby, outside the label so it
 * does not become part of the control's accessible name). */
export function Field({
  label: text,
  hint,
  error,
  required,
  children,
  className,
}: {
  label: ReactNode;
  hint?: ReactNode;
  /** Validation message next to the field (sets aria-invalid on the control). */
  error?: ReactNode;
  /** Shows the required mark (the control keeps its own `required`). */
  required?: boolean;
  children: ReactElement<{ id?: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean | 'true' | 'false' }>;
  className?: string;
}) {
  const autoId = useId();
  const child = Children.only(children);
  const id = child.props.id ?? autoId;
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const describedBy =
    [child.props['aria-describedby'], error ? errorId : undefined, hint ? hintId : undefined].filter(Boolean).join(' ') ||
    undefined;
  return (
    <div className={cx('field', className)}>
      {/* The required mark is CSS (::after): not part of the label's text or accessible name. */}
      <label className={cx('field-label', required && 'is-required')} htmlFor={id}>
        {text}
      </label>
      {cloneElement(child, {
        id,
        'aria-describedby': describedBy,
        ...(error ? { 'aria-invalid': true } : {}),
      })}
      {error ? (
        <span id={errorId} className="field-error">
          <Icon name="warning" size={12} />
          {error}
        </span>
      ) : null}
      {hint ? (
        <span id={hintId} className="field-hint">
          {hint}
        </span>
      ) : null}
    </div>
  );
}

export function CheckboxGroup<V extends string>({
  legend,
  options,
  value,
  onChange,
}: {
  legend: string;
  options: { value: V; label: ReactNode }[];
  value: V[];
  onChange: (next: V[]) => void;
}) {
  return (
    <fieldset className="checkbox-group">
      <legend>{legend}</legend>
      {options.map((opt) => (
        <label key={opt.value} className="check">
          <input
            type="checkbox"
            checked={value.includes(opt.value)}
            onChange={(e) =>
              onChange(e.target.checked ? [...value, opt.value] : value.filter((v) => v !== opt.value))
            }
          />
          {opt.label}
        </label>
      ))}
    </fieldset>
  );
}

// ------------------------------------------------------------------ pagination

export function OffsetPager({
  total,
  limit,
  offset,
  onChange,
}: {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
}) {
  const first = total === 0 ? 0 : offset + 1;
  const last = Math.min(offset + limit, total);
  return (
    <nav className="pager" aria-label="Paginação">
      <span className="tabular">
        {formatNumber(first)}–{formatNumber(last)} de {formatNumber(total)}
      </span>
      <Button size="sm" disabled={offset === 0} onClick={() => onChange(Math.max(0, offset - limit))}>
        Anterior
      </Button>
      <Button size="sm" disabled={offset + limit >= total} onClick={() => onChange(offset + limit)}>
        Próxima
      </Button>
    </nav>
  );
}

/** Cursor paging: keeps the stack of cursors already visited. */
export function CursorPager({
  page,
  hasNext,
  onPrevious,
  onNext,
  info,
}: {
  page: number;
  hasNext: boolean;
  onPrevious: () => void;
  onNext: () => void;
  info?: ReactNode;
}) {
  return (
    <nav className="pager" aria-label="Paginação">
      <span>
        Página {page + 1}
        {info ? <> · {info}</> : null}
      </span>
      <button type="button" className="btn btn-small" disabled={page === 0} onClick={onPrevious}>
        Anterior
      </button>
      <button type="button" className="btn btn-small" disabled={!hasNext} onClick={onNext}>
        Próxima
      </button>
    </nav>
  );
}
