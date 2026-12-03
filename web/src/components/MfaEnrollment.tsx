import { useState, type FormEvent } from 'react';
import { authApi } from '../api/endpoints';
import type { MfaSetup } from '../api/types';
import { CopyButton } from './CopyButton';
import { QrCode } from './QrCode';
import { Field, InlineError } from './ui';

/** "JBSWY3DPEHPK3PXP" -> "JBSW Y3DP EHPK 3PXP" (easier to type by hand). */
export function groupSecret(secret: string): string {
  return secret.replace(/\s+/g, '').replace(/(.{4})(?=.)/g, '$1 ');
}

/** Keeps digits only: "123 456" -> "123456". */
export function normaliseCode(code: string): string {
  return code.replace(/\D/g, '');
}

/**
 * TOTP enrollment: setup (secret + QR code) -> activation with a code -> recovery codes shown once.
 * The secret and the recovery codes live only in this component's state.
 */
export function MfaEnrollment({ onFinished, onCancel }: { onFinished: () => void | Promise<void>; onCancel?: () => void }) {
  const [setup, setSetup] = useState<MfaSetup | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState('');
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const start = async () => {
    setBusy(true);
    setError(null);
    setCode('');
    try {
      setSetup(await authApi.mfaSetup());
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const activate = async (e: FormEvent) => {
    e.preventDefault();
    const digits = normaliseCode(code);
    if (digits.length !== (setup?.digits ?? 6)) return;
    setBusy(true);
    setError(null);
    try {
      const res = await authApi.mfaActivate(digits);
      setSetup(null); // the secret is not needed (nor shown) any more
      setCodes(res.recovery_codes ?? []);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  const finish = async () => {
    setBusy(true);
    try {
      await onFinished();
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };

  if (codes) {
    const all = codes.join('\n');
    return (
      <section className="secret" aria-labelledby="mfa-recovery-title">
        <h3 id="mfa-recovery-title">MFA ativado. Códigos de recuperação</h3>
        <p className="secret-warning">
          <strong>Exibidos uma única vez.</strong> Cada código entra uma vez no lugar do código do aplicativo, se você
          perder o celular. Guarde-os agora em local seguro (cofre de senhas, papel guardado); o servidor não mostra estes
          códigos de novo.
        </p>
        <ol className="recovery-codes mono" aria-label="Códigos de recuperação">
          {codes.map((c) => (
            <li key={c}>{c}</li>
          ))}
        </ol>
        <div className="button-row">
          <CopyButton value={all} label="Copiar todos" className="btn btn-primary" />
        </div>
        <label className="check">
          <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
          Guardei os códigos de recuperação em local seguro.
        </label>
        <InlineError error={error} />
        <div>
          <button type="button" className="btn btn-primary" disabled={!saved || busy} onClick={finish}>
            Concluir
          </button>
        </div>
      </section>
    );
  }

  if (!setup) {
    return (
      <div className="stack">
        <p>
          Você vai precisar de um aplicativo autenticador TOTP no celular (por exemplo Google Authenticator, Microsoft
          Authenticator, FreeOTP ou o de um cofre de senhas). O console gera um segredo, você o cadastra no aplicativo e
          confirma com o código de 6 dígitos que ele mostrar.
        </p>
        <InlineError error={error} />
        <div className="button-row">
          <button type="button" className="btn btn-primary" onClick={start} disabled={busy}>
            {busy ? 'Gerando…' : 'Gerar segredo'}
          </button>
          {onCancel ? (
            <button type="button" className="btn" onClick={onCancel} disabled={busy}>
              Cancelar
            </button>
          ) : null}
        </div>
      </div>
    );
  }

  return (
    <div className="stack">
      <ol className="steps">
        <li>Abra o aplicativo autenticador e escolha adicionar uma conta.</li>
        <li>Leia o QR code ou digite o segredo abaixo (TOTP, SHA-1, {setup.digits} dígitos, a cada {setup.period} s).</li>
        <li>Digite o código que o aplicativo mostrar para confirmar.</li>
      </ol>
      <div className="mfa-setup">
        <QrCode value={setup.otpauth_uri} label="QR code para cadastrar o MFA no aplicativo autenticador" />
        <div className="stack">
          <div>
            <span className="field-label">Segredo (digitação manual)</span>
            <div className="secret-row">
              <code className="mono secret-text" aria-label="Segredo do MFA">
                {groupSecret(setup.secret)}
              </code>
              <CopyButton value={setup.secret} label="Copiar segredo" />
            </div>
          </div>
          <div>
            <span className="field-label">URI otpauth</span>
            <div className="secret-row">
              <code className="mono secret-text small" aria-label="URI otpauth">
                {setup.otpauth_uri}
              </code>
              <CopyButton value={setup.otpauth_uri} label="Copiar URI" />
            </div>
          </div>
          <p className="field-hint">
            Não compartilhe o segredo nem o QR code: quem os tiver gera os seus códigos. Depois de ativado, o servidor não
            mostra o segredo de novo.
          </p>
        </div>
      </div>
      <form onSubmit={activate} className="inline-form" aria-label="Ativar MFA">
        <Field label={`Código de ${setup.digits} dígitos`}>
          <input
            value={code}
            onChange={(e) => setCode(e.target.value)}
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={16}
            className="mono code-input"
            autoFocus
          />
        </Field>
        <button
          type="submit"
          className="btn btn-primary"
          disabled={busy || normaliseCode(code).length !== setup.digits}
        >
          {busy ? 'Verificando…' : 'Ativar MFA'}
        </button>
        <button type="button" className="btn" onClick={start} disabled={busy}>
          Gerar outro segredo
        </button>
        {onCancel ? (
          <button type="button" className="btn" onClick={onCancel} disabled={busy}>
            Cancelar
          </button>
        ) : null}
      </form>
      <InlineError error={error} />
    </div>
  );
}
