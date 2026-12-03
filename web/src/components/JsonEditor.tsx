import { useId } from 'react';

/** Parses the editor text; the content must be a JSON object. */
export function parseJsonObject(text: string): { value: Record<string, unknown> } | { error: string } {
  if (!text.trim()) return { error: 'O conteúdo está vazio.' };
  try {
    const value: unknown = JSON.parse(text);
    if (value === null || typeof value !== 'object' || Array.isArray(value)) {
      return { error: 'O conteúdo precisa ser um objeto JSON ({ … }).' };
    }
    return { value: value as Record<string, unknown> };
  } catch (err) {
    return { error: `JSON inválido: ${err instanceof Error ? err.message : String(err)}` };
  }
}

/** Plain textarea with client-side JSON validation (the server validates the content itself). */
export function JsonEditor({
  label,
  value,
  onChange,
  rows = 14,
}: {
  label: string;
  value: string;
  onChange: (text: string) => void;
  rows?: number;
}) {
  const id = useId();
  const parsed = parseJsonObject(value);
  const error = 'error' in parsed ? parsed.error : null;
  return (
    <div className="field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <textarea
        id={id}
        className="mono json-editor"
        rows={rows}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        spellCheck={false}
        aria-invalid={!!error}
        aria-describedby={`${id}-status`}
      />
      <div id={`${id}-status`} className={error ? 'inline-error' : 'field-hint text-success'} role={error ? 'alert' : undefined}>
        {error ?? 'JSON válido. O servidor ainda valida as regras de cada tipo de política.'}
        {!error ? (
          <button
            type="button"
            className="btn-link"
            onClick={() => {
              const p = parseJsonObject(value);
              if ('value' in p) onChange(JSON.stringify(p.value, null, 2));
            }}
          >
            Formatar
          </button>
        ) : null}
      </div>
    </div>
  );
}
