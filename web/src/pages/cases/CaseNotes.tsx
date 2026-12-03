import { useState, type ClipboardEvent, type FormEvent } from 'react';
import { Link } from 'react-router';
import { saveBlob } from '../../api/client';
import { casesApi, type CaseNote } from '../../api/cases';
import { Modal } from '../../components/Modal';
import { Button, buttonClass, Card, CursorPager, Field, InlineError, Loadable, Mono, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';

/** An investigation the platform attached (`POST …/incident-story/snapshot`): it opens in the console, not only as a file. */
function isStory(attachment: NonNullable<CaseNote['attachment']>): boolean {
  return attachment.media_type === 'application/json' && attachment.filename.startsWith('historia-');
}

function NoteEntry({ caseId, note }: { caseId: string; note: CaseNote }) {
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<string>();
  const attachment = note.attachment;
  const getEvidence = async (showImage = false) => {
    if (!attachment) return;
    setBusy(true);
    setError(null);
    try {
      const file = await casesApi.evidence(caseId, attachment.id);
      if (showImage) {
        const reader = new FileReader();
        setPreview(await new Promise<string>((resolve, reject) => {
          reader.onload = () => resolve(String(reader.result));
          reader.onerror = () => reject(reader.error);
          reader.readAsDataURL(file.blob);
        }));
      } else {
        saveBlob(file.blob, file.filename || attachment.filename);
      }
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <li className="case-note-entry">
      <div><strong>{note.actor}</strong> <span className="muted small">· <Time value={note.at} /></span></div>
      <p className="pre-wrap">{note.body}</p>
      {attachment ? (
        <div className="stack-tight">
          <div className="button-row">
            {isStory(attachment) ? (
              <Link className={buttonClass('primary', 'sm')} to={`/cases/${caseId}/evidence/${attachment.id}`} state={{ sha256: attachment.sha256 }}>
                Abrir investigação
              </Link>
            ) : null}
            <Button icon="download" size="sm" loading={busy} onClick={() => void getEvidence()}>Baixar {attachment.filename}</Button>
            {attachment.media_type.startsWith('image/') ? (
              <Button size="sm" disabled={busy} onClick={() => void getEvidence(true)}>Visualizar imagem</Button>
            ) : null}
            <span className="muted small">{Math.max(1, Math.round(attachment.size / 1024))} KiB</span>
          </div>
          <span className="muted small">SHA-256 <Mono title={attachment.sha256}>{attachment.sha256.slice(0, 16)}…</Mono></span>
          <InlineError error={error} />
        </div>
      ) : null}
      {preview && attachment ? <Modal title={attachment.filename} onClose={() => setPreview(undefined)}>
        <img className="case-evidence-image" src={preview} alt={attachment.filename} />
        <div className="modal-actions"><Button onClick={() => setPreview(undefined)}>Fechar</Button></div>
      </Modal> : null}
    </li>
  );
}

export function CaseNotes({ caseId, closed, onSaved }: { caseId: string; closed: boolean; onSaved: () => void }) {
  const [body, setBody] = useState('');
  const [file, setFile] = useState<File>();
  const [inputVersion, setInputVersion] = useState(0);
  const [pages, setPages] = useState<number[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const before = pages.at(-1);
  const notes = useAsync((signal) => casesApi.notes(caseId, before, signal), [caseId, before]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!body.trim() || busy) return;
    if (file && file.size > 8 * 1024 * 1024) {
      setError(new Error('Anexe um arquivo de até 8 MiB.'));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await casesApi.note(caseId, body.trim(), file);
      setBody('');
      setFile(undefined);
      setInputVersion((v) => v + 1);
      setPages([]);
      notes.reload();
      onSaved();
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const paste = (event: ClipboardEvent<HTMLTextAreaElement>) => {
    const screenshot = [...event.clipboardData.files].find((item) => item.type.startsWith('image/'));
    if (screenshot) {
      event.preventDefault();
      setFile(screenshot);
      setInputVersion((v) => v + 1);
    }
  };
  return (
    <Card title="Notas e evidências">
      {!closed ? (
        <form className="stack case-note-form" onSubmit={(event) => void submit(event)}>
          <Field label="Nota da equipe"><textarea rows={4} maxLength={4000} onPaste={paste} value={body} onChange={(e) => setBody(e.target.value)} /></Field>
          <Field label="Anexo (opcional)" hint="Cole uma captura no campo da nota ou selecione PNG, JPEG, WebP, PDF ou texto UTF-8 de até 8 MiB.">
            <input key={inputVersion} type="file" accept="image/png,image/jpeg,image/webp,application/pdf,.txt,.log,.csv" onChange={(e) => setFile(e.target.files?.[0])} />
          </Field>
          {file ? <div className="button-row"><span className="muted small">Anexo selecionado · {file.name}</span>
            <Button size="sm" disabled={busy} onClick={() => { setFile(undefined); setInputVersion((v) => v + 1); }}>Remover anexo</Button>
          </div> : null}
          <InlineError error={error} />
          <div><Button type="submit" variant="primary" loading={busy} disabled={!body.trim()}>Adicionar nota</Button></div>
        </form>
      ) : null}
      <Loadable state={notes} isEmpty={(data) => !data.items.length && !before} empty="Nenhuma nota registrada neste caso.">
        {(data) => (
          <>
            <ol className="case-note-list">
              {data.items.map((note) => <NoteEntry key={note.id} note={note} caseId={caseId} />)}
            </ol>
            <CursorPager page={pages.length} hasNext={data.next_before !== null}
              onPrevious={() => setPages((p) => p.slice(0, -1))}
              onNext={() => { if (data.next_before !== null) setPages([...pages, data.next_before]); }} />
          </>
        )}
      </Loadable>
    </Card>
  );
}
