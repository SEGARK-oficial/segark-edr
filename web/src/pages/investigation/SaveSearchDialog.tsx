import { useState, type FormEvent } from 'react';
import { savedSearchesApi, type SavedSearch, type SearchDefinition, type Visibility } from '../../api/datalake';
import { Modal } from '../../components/Modal';
import { Field, InlineError, Segmented } from '../../components/ui';

const VISIBILITY_OPTIONS: { value: Visibility; label: string }[] = [
  { value: 'private', label: 'Só eu' },
  { value: 'tenant', label: 'Toda a organização' },
];

export function parseTags(raw: string): string[] {
  const out: string[] = [];
  for (const t of raw.split(',').map((x) => x.trim().replace(/\s+/g, ' '))) {
    if (t && !out.some((x) => x.toLowerCase() === t.toLowerCase())) out.push(t);
  }
  return out;
}

/**
 * Name, description, visibility and tags of a saved search. With `existing` (an open saved search the user may
 * change), the default is to update it; "Salvar como nova" keeps both. Without `definition`, only the details
 * of `existing` are edited (the list's "Editar").
 */
export function SaveSearchDialog({
  definition,
  existing,
  onClose,
  onSaved,
}: {
  definition?: SearchDefinition;
  existing?: SavedSearch | null;
  onClose: () => void;
  onSaved: (saved: SavedSearch) => void;
}) {
  const editable = existing?.can_edit ? existing : null;
  const [mode, setMode] = useState<'update' | 'new'>(editable ? 'update' : 'new');
  const [name, setName] = useState(editable ? editable.name : '');
  const [description, setDescription] = useState(editable?.description ?? '');
  const [visibility, setVisibility] = useState<Visibility>(editable?.visibility ?? 'private');
  const [tags, setTags] = useState((editable?.tags ?? []).join(', '));
  const [error, setError] = useState<unknown>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const n = name.trim();
    if (n.length < 3 || n.length > 120) {
      setProblem('O nome tem de 3 a 120 caracteres.');
      return;
    }
    const tagList = parseTags(tags);
    if (tagList.length > 10) {
      setProblem('No máximo 10 etiquetas.');
      return;
    }
    if (tagList.some((t) => t.length > 32)) {
      setProblem('Cada etiqueta tem até 32 caracteres.');
      return;
    }
    setProblem(null);
    setError(null);
    setBusy(true);
    const details = { name: n, description: description.trim() || null, visibility, tags: tagList };
    try {
      const saved =
        mode === 'update' && editable
          ? await savedSearchesApi.update(editable.id, definition ? { ...details, definition } : details)
          : await savedSearchesApi.create({ ...details, definition: (definition ?? existing?.definition) as SearchDefinition });
      onSaved(saved);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const title = definition ? 'Salvar busca' : 'Editar busca salva';
  return (
    <Modal title={title} onClose={onClose}>
      <form className="stack" onSubmit={submit} aria-label={title} noValidate>
        {editable && definition ? (
          <Segmented
            legend="Como salvar"
            value={mode}
            onChange={(m) => {
              setMode(m);
              if (m === 'new') setName((current) => (current === editable.name ? `${editable.name} (cópia)` : current));
            }}
            options={[
              { value: 'update', label: `Atualizar “${editable.name}”` },
              { value: 'new', label: 'Salvar como nova' },
            ]}
          />
        ) : null}
        <Field label="Nome">
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={120} required autoComplete="off" />
        </Field>
        <Field label="Descrição (opcional)" hint="O que a busca procura e quando usá-la.">
          <textarea value={description} onChange={(e) => setDescription(e.target.value)} maxLength={1000} rows={3} />
        </Field>
        <Segmented legend="Quem vê" value={visibility} onChange={setVisibility} options={VISIBILITY_OPTIONS} />
        <p className="muted small">
          {visibility === 'tenant'
            ? 'Todos da organização veem e executam esta busca; só você e os administradores alteram.'
            : 'Só você vê esta busca.'}
        </p>
        <Field label="Etiquetas (opcional)" hint="Separe por vírgula, até 10 (ex.: c2, incidente-42).">
          <input value={tags} onChange={(e) => setTags(e.target.value)} maxLength={400} autoComplete="off" />
        </Field>
        {problem ? (
          <div className="inline-error" role="alert">
            {problem}
          </div>
        ) : null}
        <InlineError error={error} />
        <div className="button-row">
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Salvando…' : mode === 'update' && editable ? 'Salvar alterações' : 'Salvar'}
          </button>
          <button type="button" className="btn" onClick={onClose}>
            Cancelar
          </button>
        </div>
      </form>
    </Modal>
  );
}
