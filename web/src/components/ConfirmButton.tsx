import { useState, type FormEvent, type ReactNode } from 'react';
import { Modal } from './Modal';
import { Field, InlineError } from './ui';

interface Props {
  /** Button text. */
  label: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  confirmLabel?: string;
  tone?: 'primary' | 'danger' | 'default';
  /**
   * Draw the trigger as a neutral button and keep the tone for the dialog's confirm button. For a
   * destructive action that repeats (one per table row) or sits beside the page's primary action:
   * the solid red belongs to the confirmation, not to every place the action can start from.
   */
  quietTrigger?: boolean;
  /** The trigger's own classes (replaces the tone's), e.g. `btn-danger-outline`. */
  triggerClassName?: string;
  /** Accessible name of the trigger when its label is an icon or is not specific enough. */
  triggerLabel?: string;
  small?: boolean;
  disabled?: boolean;
  /** Why the button is disabled (shown as tooltip and to screen readers). */
  disabledReason?: string;
  /** Ask for a reason (text) before confirming. */
  reason?: { label: string; minLength?: number; maxLength?: number; placeholder?: string; defaultValue?: string };
  /** Ask the operator to type this text to confirm (irreversible operations). */
  typeToConfirm?: string;
  /** Ask for a fresh TOTP code (step-up of risky operations); passed as the second argument. */
  mfaCode?: boolean;
  onConfirm: (reason: string, mfaCode: string) => Promise<unknown>;
  onDone?: (result: unknown) => void;
}

/** A button that opens a confirmation dialog and runs an async operation, showing its error. */
export function ConfirmButton({
  label,
  title,
  description,
  confirmLabel = 'Confirmar',
  tone = 'default',
  quietTrigger,
  triggerClassName,
  triggerLabel,
  small,
  disabled,
  disabledReason,
  reason,
  typeToConfirm,
  mfaCode,
  onConfirm,
  onDone,
}: Props) {
  const [open, setOpen] = useState(false);
  const initialText = reason?.defaultValue ?? '';
  const [text, setText] = useState(initialText);
  const [code, setCode] = useState('');
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const close = () => {
    if (busy) return;
    setOpen(false);
    setText(initialText);
    setTyped('');
    setCode('');
    setError(null);
  };

  const minLength = reason?.minLength ?? 0;
  const reasonOk = !reason || text.trim().length >= minLength;
  const typedOk = !typeToConfirm || typed.trim() === typeToConfirm;
  const codeOk = !mfaCode || /^[0-9]{6}$/.test(code);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!reasonOk || !typedOk || !codeOk) return;
    setBusy(true);
    setError(null);
    try {
      const result = await onConfirm(text.trim(), code);
      setBusy(false);
      setOpen(false);
      setText(initialText);
      setTyped('');
      setCode('');
      onDone?.(result);
    } catch (err) {
      setBusy(false);
      setError(err);
    }
  };

  const triggerTone = quietTrigger ? '' : tone === 'danger' ? 'btn-danger' : tone === 'primary' ? 'btn-primary' : '';
  const btnClass = `btn ${triggerClassName ?? triggerTone} ${small ? 'btn-small' : ''}`;
  return (
    <>
      <button
        type="button"
        className={btnClass}
        disabled={disabled}
        title={disabled ? disabledReason : undefined}
        aria-label={triggerLabel}
        onClick={() => setOpen(true)}
      >
        {label}
      </button>
      {open ? (
        <Modal title={title} onClose={close}>
          <form onSubmit={submit} className="stack">
            {description ? <div className="modal-text">{description}</div> : null}
            {reason ? (
              <Field label={reason.label} hint={minLength > 0 ? `Mínimo de ${minLength} caracteres.` : undefined}>
                <textarea
                  value={text}
                  onChange={(e) => setText(e.target.value)}
                  minLength={minLength || undefined}
                  maxLength={reason.maxLength}
                  placeholder={reason.placeholder}
                  rows={3}
                  required={minLength > 0}
                />
              </Field>
            ) : null}
            {typeToConfirm ? (
              <Field
                label={
                  <>
                    Para confirmar, digite <strong className="mono">{typeToConfirm}</strong>
                  </>
                }
              >
                <input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
              </Field>
            ) : null}
            {mfaCode ? (
              <Field label="Código do autenticador (MFA)" hint="Um código novo do seu aplicativo: o do login não vale aqui.">
                <input
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9]{6}"
                  maxLength={6}
                  value={code}
                  onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
                  required
                />
              </Field>
            ) : null}
            <InlineError error={error} />
            <div className="modal-actions">
              <button type="button" className="btn" onClick={close} disabled={busy}>
                Voltar
              </button>
              <button
                type="submit"
                className={`btn ${tone === 'danger' ? 'btn-danger' : 'btn-primary'}`}
                disabled={busy || !reasonOk || !typedOk || !codeOk}
              >
                {busy ? 'Aguarde…' : confirmLabel}
              </button>
            </div>
          </form>
        </Modal>
      ) : null}
    </>
  );
}
