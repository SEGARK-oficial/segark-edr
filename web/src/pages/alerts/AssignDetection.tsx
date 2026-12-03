import { useState } from 'react';
import { alertsApi } from '../../api/endpoints';
import type { Alert } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { PeopleList } from '../../components/AssigneePicker';
import { Button, InlineError } from '../../components/ui';

/** What the dialog asks its owner to save: one person, or the removal of the assignee. */
export type AssignChange = { assignee_id: string } | { unassign: true };

/**
 * Picks the person responsible: the dialog lists the people of the SOC directory and a click on a
 * name saves it (no select, no second confirmation). Typing narrows the list as it is typed.
 * One detection (queue row → "Atribuir…" → person) or the several selected in the queue.
 */
export function AssignDialog({
  title,
  currentId,
  canUnassign,
  save,
  onClose,
  onSaved,
}: {
  title: string;
  /** The current assignee, marked in the list (one detection only). */
  currentId?: string | null;
  canUnassign: boolean;
  save: (change: AssignChange) => Promise<unknown>;
  onClose: () => void;
  /** `name` is null when the assignee was removed. */
  onSaved: (person: { id: string; name: string } | null, result: unknown) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const run = async (change: AssignChange, person: { id: string; name: string } | null) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      onSaved(person, await save(change));
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  return (
    <Modal title={title} onClose={() => { if (!busy) onClose(); }}>
      <div className="stack">
        <PeopleList
          currentId={currentId}
          currentHint="responsável atual"
          disabled={busy}
          onPick={(person) => void run({ assignee_id: person.id }, person)}
        />
        <InlineError error={error} />
        <div className="modal-actions">
          {canUnassign ? (
            <Button variant="ghost" disabled={busy} onClick={() => void run({ unassign: true }, null)}>
              Remover atribuição
            </Button>
          ) : null}
          <Button onClick={onClose} disabled={busy}>Cancelar</Button>
        </div>
      </div>
    </Modal>
  );
}

export function AssignDetection({ alert, onSaved }: { alert: Alert; onSaved: () => void }) {
  const auth = useAuth();
  const notify = useNotify();
  const [open, setOpen] = useState(false);
  if (!auth.can('analyst')) return null;
  return (
    <>
      <Button onClick={() => setOpen(true)}>Atribuir…</Button>
      {open ? (
        <AssignDialog
          title="Atribuir detecção"
          currentId={alert.assignee_id}
          canUnassign={!!alert.assignee_id}
          save={(change) =>
            alertsApi.patch(alert.id, 'unassign' in change ? { assignee_id: null, unassign: true } : change)
          }
          onClose={() => setOpen(false)}
          onSaved={(person) => {
            notify(
              'success',
              !person
                ? 'Atribuição removida.'
                : person.id === auth.user?.id
                  ? 'Detecção atribuída a você.'
                  : `Detecção atribuída a ${person.name}.`,
            );
            setOpen(false);
            onSaved();
          }}
        />
      ) : null}
    </>
  );
}
