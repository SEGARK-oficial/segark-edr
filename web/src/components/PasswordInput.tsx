import { useState, type InputHTMLAttributes } from 'react';
import { Icon } from './icons';

/**
 * Password field with the show/hide control inside it (an eye at the right edge), so the field keeps
 * the width of the other fields of the form. The button says what it does to screen readers and keeps
 * `aria-pressed`; the label stays the caller's (`id` + `<label htmlFor>`).
 */
export function PasswordInput(props: Omit<InputHTMLAttributes<HTMLInputElement>, 'type'> & { id: string }) {
  const [shown, setShown] = useState(false);
  const { className, ...rest } = props;
  return (
    <div className="password-field">
      <input {...rest} type={shown ? 'text' : 'password'} className={className} />
      <button
        type="button"
        className="password-toggle"
        aria-label={shown ? 'Ocultar a senha' : 'Mostrar a senha'}
        title={shown ? 'Ocultar a senha' : 'Mostrar a senha'}
        aria-pressed={shown}
        aria-controls={props.id}
        onClick={() => setShown((v) => !v)}
      >
        <Icon name={shown ? 'eyeOff' : 'eye'} />
      </button>
    </div>
  );
}
