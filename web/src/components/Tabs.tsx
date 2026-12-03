import { useId, useRef, type KeyboardEvent, type ReactNode, type RefObject } from 'react';

export interface TabDef<K extends string> {
  key: K;
  label: ReactNode;
  /** Starts a quieter group of tabs (e.g. "Operação"): a visual label before it; the arrow keys still go through all. */
  group?: string;
}

/**
 * The tab strip alone: WAI-ARIA tabs (arrow keys, Home/End), the caller owns the state and the panels.
 * Use it directly when the panels need something `Tabs` does not do (a panel kept mounted while hidden,
 * a strip sharing its row with another control); otherwise use `Tabs`.
 *
 * Tab ids are `${idBase}-tab-${key}`; `panelId` says which panel each tab controls.
 */
export function TabList<K extends string>({
  tabs,
  current,
  onChange,
  label,
  idBase,
  panelId,
}: {
  tabs: TabDef<K>[];
  current: K;
  onChange: (key: K) => void;
  label: string;
  idBase: string;
  panelId: (key: K) => string;
}) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const index = Math.max(0, tabs.findIndex((t) => t.key === current));
  const firstGrouped = tabs.findIndex((t) => t.group);
  const grouped = (i: number) => firstGrouped >= 0 && i >= firstGrouped;

  const move = (e: KeyboardEvent<HTMLDivElement>) => {
    const last = tabs.length - 1;
    let next = -1;
    if (e.key === 'ArrowRight') next = index === last ? 0 : index + 1;
    else if (e.key === 'ArrowLeft') next = index === 0 ? last : index - 1;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = last;
    if (next < 0) return;
    e.preventDefault();
    if (next !== index) onChange(tabs[next].key);
    refs.current[next]?.focus();
  };

  return (
    <div className="tabs tabs-underline" role="tablist" aria-label={label} onKeyDown={move}>
      {tabs.map((t, i) => [
        t.group ? (
          <span key={`g-${t.key}`} className="tab-group-label" aria-hidden="true">
            {t.group}
          </span>
        ) : null,
        <button
          key={t.key}
          ref={(el) => {
            refs.current[i] = el;
          }}
          type="button"
          role="tab"
          id={tabId(idBase, t.key)}
          aria-selected={i === index}
          aria-controls={panelId(t.key)}
          tabIndex={i === index ? 0 : -1}
          className={`tab${i === index ? ' active' : ''}${grouped(i) ? ' tab-secondary' : ''}`}
          onClick={() => { if (i !== index) onChange(t.key); }}
        >
          {t.label}
        </button>,
      ])}
    </div>
  );
}

/** Id of the tab button `TabList` renders for `key` (what a panel's `aria-labelledby` points at). */
export const tabId = (idBase: string, key: string) => `${idBase}-tab-${key}`;

/** Tab strip plus its single panel; the caller owns the state (e.g. kept in the URL). */
export function Tabs<K extends string>({
  tabs,
  current,
  onChange,
  label,
  children,
  panelRef,
}: {
  tabs: TabDef<K>[];
  current: K;
  onChange: (key: K) => void;
  label: string;
  children: ReactNode;
  panelRef?: RefObject<HTMLDivElement>;
}) {
  const id = useId();
  const active = tabs.find((t) => t.key === current) ?? tabs[0];
  return (
    <>
      <TabList tabs={tabs} current={current} onChange={onChange} label={label} idBase={id} panelId={() => `${id}-panel`} />
      <div role="tabpanel" id={`${id}-panel`} aria-labelledby={active ? tabId(id, active.key) : undefined} className="tab-panel"
        ref={panelRef} tabIndex={panelRef ? -1 : undefined}>
        {children}
      </div>
    </>
  );
}
