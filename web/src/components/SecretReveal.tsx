import { useId, useState, type ReactNode } from 'react';

/**
 * Shows a secret the server returns only once (enrollment token, temporary password). The value
 * lives only in the parent's state until the operator dismisses it; it is never stored or logged.
 */
export function SecretReveal({
  title,
  value,
  onDismiss,
  children,
}: {
  title: string;
  value: string;
  onDismiss: () => void;
  children?: ReactNode;
}) {
  const [copied, setCopied] = useState<'ok' | 'fail' | null>(null);
  const id = useId();

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied('ok');
    } catch {
      setCopied('fail');
    }
  };

  return (
    <section className="secret" aria-labelledby={id} role="region">
      <h3 id={id}>{title}</h3>
      <p className="secret-warning">
        <strong>Exibido uma única vez.</strong> Copie e guarde agora: o servidor não mostra este valor de novo.
      </p>
      {children}
      <div className="secret-row">
        <input
          className="mono secret-value"
          readOnly
          value={value}
          aria-label={title}
          onFocus={(e) => e.currentTarget.select()}
          spellCheck={false}
        />
        <button type="button" className="btn btn-primary" onClick={copy}>
          Copiar
        </button>
      </div>
      <div className="secret-row">
        <span role="status" aria-live="polite" className="muted">
          {copied === 'ok' ? 'Copiado para a área de transferência.' : null}
          {copied === 'fail' ? 'Não foi possível copiar automaticamente; selecione o texto e copie.' : null}
        </span>
        <button type="button" className="btn" onClick={onDismiss}>
          Já guardei, ocultar
        </button>
      </div>
    </section>
  );
}
