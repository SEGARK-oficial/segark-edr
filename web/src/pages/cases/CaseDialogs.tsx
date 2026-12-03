import { useState, type FormEvent } from 'react';
import { useLocation, useNavigate } from 'react-router';
import { CASE_PRIORITIES, casesApi, caseHref, type CasePriority, type InvestigationCase } from '../../api/cases';
import type { Severity } from '../../api/types';
import { SEVERITY_LABEL } from '../../lib/labels';
import { useAuth } from '../../auth/AuthContext';
import { AssigneePicker } from '../../components/AssigneePicker';
import { ContextLink } from '../../components/ContextLink';
import { Modal } from '../../components/Modal';
import { useNotify } from '../../components/Notices';
import { Button, CursorPager, Field, InlineError, Loadable, MenuDisclosure, SearchInput, Select } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';

export function CreateCaseDialog({
  alert, onClose, onCreated,
}: {
  alert?: { id: string; title: string; severity?: Severity };
  onClose: () => void;
  onCreated: (c: InvestigationCase) => void;
}) {
  const { user } = useAuth();
  const [priority, setPriority] = useState<CasePriority>(CASE_PRIORITIES.find((p) => p === alert?.severity) ?? 'medium');
  const [title, setTitle] = useState(alert?.title.slice(0, 160) ?? '');
  const [assignee, setAssignee] = useState(user?.id ?? '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!title.trim() || busy) return;
    setBusy(true);
    setError(null);
    try {
      onCreated(await casesApi.create({ title: title.trim(), priority, assignee_id: assignee || undefined, alert_id: alert?.id }));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title="Criar caso" onClose={() => { if (!busy) onClose(); }}>
      <form className="stack" onSubmit={(e) => void submit(e)}>
        {alert ? <p className="muted">A detecção “{alert.title}” será vinculada ao caso.</p> : null}
        <Field label="Título">
          <input required maxLength={160} value={title} onChange={(e) => setTitle(e.target.value)} />
        </Field>
        <Field label="Prioridade">
          <Select value={priority} onChange={(e) => setPriority(e.target.value as CasePriority)}>
            {CASE_PRIORITIES.map((key) => <option key={key} value={key}>{SEVERITY_LABEL[key]}</option>)}
          </Select>
        </Field>
        <AssigneePicker value={assignee} onChange={setAssignee}
          initial={user ? { id: user.id, name: user.full_name || user.username } : undefined} disabled={busy} />
        <InlineError error={error} />
        <div className="modal-actions">
          <Button onClick={onClose} disabled={busy}>Cancelar</Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!title.trim()}>Criar caso</Button>
        </div>
      </form>
    </Modal>
  );
}

/** Links one detection, or the several selected in the queue, to an open case. */
export function LinkCaseDialog({ alertIds, onClose, onLinked }: { alertIds: string[]; onClose: () => void; onLinked: (c: InvestigationCase) => void }) {
  const [text, setText] = useState('');
  const [query, setQuery] = useState('');
  const [cursors, setCursors] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const cursor = cursors.at(-1);
  const list = useAsync((signal) => casesApi.list({ q: query, cursor }, signal), [query, cursor]);
  const link = async (id: string) => {
    setBusy(true);
    setError(null);
    try {
      onLinked(alertIds.length === 1 ? await casesApi.link(id, alertIds[0]) : await casesApi.linkMany(id, alertIds));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal title={alertIds.length === 1 ? 'Vincular a caso' : `Vincular ${alertIds.length} detecções a um caso`} onClose={() => { if (!busy) onClose(); }}>
      <div className="stack">
        <form className="button-row" onSubmit={(e) => { e.preventDefault(); setQuery(text.trim()); setCursors([]); }}>
          <SearchInput label="Título do caso" placeholder="Buscar caso aberto" value={text} maxLength={160} onChange={(e) => setText(e.target.value)} />
          <Button type="submit" disabled={busy}>Buscar</Button>
        </form>
        <Loadable state={list} isEmpty={(d) => d.items.length === 0} empty="Nenhum caso aberto corresponde à busca.">
          {(d) => (
            <>
              <ul className="case-picker">
                {d.items.map((c) => <li key={c.id}><span>{c.title}</span><Button size="sm" onClick={() => void link(c.id)} disabled={busy}>Vincular</Button></li>)}
              </ul>
              <CursorPager page={cursors.length} hasNext={!!d.next_cursor} onPrevious={() => setCursors((p) => p.slice(0, -1))}
                onNext={() => { if (d.next_cursor) setCursors((p) => [...p, d.next_cursor as string]); }} />
            </>
          )}
        </Loadable>
        <InlineError error={error} />
        <div className="modal-actions"><Button onClick={onClose} disabled={busy}>Cancelar</Button></div>
      </div>
    </Modal>
  );
}

export function AlertCaseControls({
  alert,
  stayHere,
  onChanged,
  compact,
}: {
  alert: { id: string; title: string; severity?: Severity; case_id?: string | null };
  /** In the triage queue: keep the analyst on the queue and offer the case in the toast. */
  stayHere?: boolean;
  onChanged?: () => void;
  /** One "Caso" button with both choices behind it (the detection's header, where the investigation is the action). */
  compact?: boolean;
}) {
  const auth = useAuth();
  const navigate = useNavigate();
  const { pathname, search } = useLocation();
  const notify = useNotify();
  const [dialog, setDialog] = useState<'create' | 'link' | null>(null);
  if (!auth.can('analyst')) return null;
  if (alert.case_id) return <ContextLink className={compact ? 'btn' : 'btn btn-primary'} to={caseHref(alert.case_id)}>Abrir caso</ContextLink>;
  const done = (c: InvestigationCase) => {
    setDialog(null);
    const open = () => navigate(caseHref(c.id), { state: { returnTo: pathname + search } });
    const text = dialog === 'create' ? 'Caso criado.' : 'Detecção vinculada.';
    if (stayHere) {
      notify('success', text, { action: { label: 'Abrir caso', onClick: open } });
      onChanged?.();
      return;
    }
    notify('success', text);
    open();
  };
  return (
    <>
      {compact ? (
        <MenuDisclosure label="Caso">
          <button type="button" onClick={() => setDialog('create')}>
            Criar caso com esta detecção…
          </button>
          <button type="button" onClick={() => setDialog('link')}>
            Vincular a um caso existente…
          </button>
        </MenuDisclosure>
      ) : (
        <>
          <Button onClick={() => setDialog('link')}>Vincular a caso</Button>
          <Button variant="primary" onClick={() => setDialog('create')}>Criar caso</Button>
        </>
      )}
      {dialog === 'create' ? <CreateCaseDialog alert={alert} onClose={() => setDialog(null)} onCreated={done} /> : null}
      {dialog === 'link' ? <LinkCaseDialog alertIds={[alert.id]} onClose={() => setDialog(null)} onLinked={done} /> : null}
    </>
  );
}
