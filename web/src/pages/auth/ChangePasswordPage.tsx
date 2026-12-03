import { useId, useState, type FormEvent, type ReactNode } from 'react';
import { useAuth } from '../../auth/AuthContext';
import { BrandLogo, BrandName } from '../../components/Brand';
import { InlineError } from '../../components/ui';
import { usePageTitle } from '../../hooks/usePageTitle';
import { PASSWORD_POLICY } from '../../lib/errors';

export function passwordChecks(password: string, username: string) {
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(password)).length;
  const lower = password.toLowerCase();
  return {
    length: password.length >= 12 && password.length <= 256,
    noUsername: !!password && !!username && !lower.includes(username.toLowerCase()),
    classes: classes >= 3,
  };
}

/**
 * Current password, new password and its confirmation, with the policy checklist. Used by the
 * forced change (temporary password) and by "Minha conta" (a change the person decides to make).
 */
export function PasswordChangeForm({
  currentLabel,
  submitLabel,
  block,
  autoFocus,
  onChanged,
  children,
}: {
  currentLabel: string;
  submitLabel: string;
  /** Full-width buttons (the auth card). */
  block?: boolean;
  autoFocus?: boolean;
  onChanged?: () => void;
  /** More buttons after the submit one (Sair, Cancelar). */
  children?: ReactNode;
}) {
  const auth = useAuth();
  const policyId = useId();
  const username = auth.user?.username ?? '';
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const checks = passwordChecks(next, username);
  const matches = next.length > 0 && next === confirm;
  const differs = next.length > 0 && next !== current;
  const valid = checks.length && checks.noUsername && checks.classes && matches && differs && current.length > 0;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid) return;
    setBusy(true);
    setError(null);
    try {
      await auth.changePassword(current, next);
      // The forced change unmounts this form here (the console opens); the voluntary one goes on.
      onChanged?.();
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  const item = (ok: boolean, text: string) => (
    <li className={ok ? 'check-ok' : 'check-pending'}>
      <span aria-hidden="true">{ok ? '✓' : '•'}</span> {text}
      <span className="sr-only">{ok ? ' (atendido)' : ' (pendente)'}</span>
    </li>
  );
  const buttonClass = block ? 'btn btn-primary btn-block' : 'btn btn-primary';

  return (
    <form onSubmit={submit} className="stack" aria-label="Trocar a senha">
      <input type="text" name="username" autoComplete="username" value={username} readOnly hidden />
      <label className="field">
        <span className="field-label">{currentLabel}</span>
        <input
          type="password"
          autoComplete="current-password"
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          required
          maxLength={256}
          autoFocus={autoFocus}
        />
      </label>
      <label className="field">
        <span className="field-label">Nova senha</span>
        <input
          type="password"
          autoComplete="new-password"
          value={next}
          onChange={(e) => setNext(e.target.value)}
          required
          maxLength={256}
          aria-describedby={policyId}
        />
      </label>
      <label className="field">
        <span className="field-label">Confirme a nova senha</span>
        <input
          type="password"
          autoComplete="new-password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          required
          maxLength={256}
        />
      </label>
      <div id={policyId}>
        <p className="field-hint">{PASSWORD_POLICY}</p>
        <ul className="checklist">
          {item(checks.length, 'De 12 a 256 caracteres')}
          {item(checks.noUsername, 'Não contém o nome de usuário')}
          {item(checks.classes, 'Pelo menos 3 tipos: minúsculas, maiúsculas, dígitos, símbolos')}
          {item(differs, 'Diferente da senha atual')}
          {item(matches, 'Confirmação igual à nova senha')}
        </ul>
      </div>
      <InlineError error={error} />
      {block ? (
        <>
          <button type="submit" className={buttonClass} disabled={busy || !valid}>
            {busy ? 'Salvando…' : submitLabel}
          </button>
          {children}
        </>
      ) : (
        <div className="button-row">
          <button type="submit" className={buttonClass} disabled={busy || !valid}>
            {busy ? 'Salvando…' : submitLabel}
          </button>
          {children}
        </div>
      )}
    </form>
  );
}

/** Shown before anything else while the server says must_change_password. */
export function ChangePasswordPage() {
  usePageTitle('Trocar senha');
  const auth = useAuth();
  const username = auth.user?.username ?? '';
  return (
    <div className="auth-page">
      <main className="auth-card">
        <div className="brand brand-large">
          <BrandLogo />
          <BrandName />
        </div>
        <h1>Troca de senha obrigatória</h1>
        <p>
          Olá, <strong>{username}</strong>. Sua senha é temporária ou foi redefinida por um administrador: defina uma
          nova senha para usar o console.
        </p>
        <PasswordChangeForm currentLabel="Senha atual (temporária)" submitLabel="Trocar senha e continuar" block autoFocus>
          <button type="button" className="btn btn-block" onClick={() => void auth.logout()}>
            Sair
          </button>
        </PasswordChangeForm>
      </main>
    </div>
  );
}
