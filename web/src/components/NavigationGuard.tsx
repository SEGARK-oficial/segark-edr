import { useContext, type ReactNode } from 'react';
import { UNSAFE_DataRouterContext, useBlocker } from 'react-router';
import { useUnsavedWarning } from '../hooks/useUnsavedWarning';
import { Modal } from './Modal';

interface GuardProps {
  /** Something would be lost by leaving now (unsaved edits, a live session). */
  when: boolean;
  includeTab?: boolean;
  title: string;
  children: ReactNode;
  /** The button that leaves anyway. */
  leaveLabel: string;
  /** The button that stays (default: "Continuar aqui"). */
  stayLabel?: string;
}

function Blocker({ when, includeTab, title, children, leaveLabel, stayLabel = 'Continuar aqui' }: GuardProps) {
  // Only a change of page: the screen's own tabs and filters live in the query string.
  const blocker = useBlocker(({ currentLocation, nextLocation }) =>
    when && (currentLocation.pathname !== nextLocation.pathname ||
      (!!includeTab && new URLSearchParams(currentLocation.search).get('tab') !== new URLSearchParams(nextLocation.search).get('tab'))),
  );
  if (blocker.state !== 'blocked') return null;
  return (
    <Modal title={title} onClose={() => blocker.reset()}>
      <div className="stack">
        <div className="modal-text">{children}</div>
        <div className="modal-actions">
          <button type="button" className="btn btn-primary" onClick={() => blocker.reset()}>
            {stayLabel}
          </button>
          <button type="button" className="btn" onClick={() => blocker.proceed()}>
            {leaveLabel}
          </button>
        </div>
      </div>
    </Modal>
  );
}

/**
 * Asks before the operator leaves a screen where leaving loses something: a link, the menu or the
 * browser's back button inside the console (the dialog below), and a reload or a closed tab (the
 * browser's own dialog). Under a plain router (a component test) only the second applies.
 */
export function NavigationGuard(props: GuardProps) {
  const dataRouter = useContext(UNSAFE_DataRouterContext);
  useUnsavedWarning(props.when);
  return dataRouter ? <Blocker {...props} /> : null;
}
