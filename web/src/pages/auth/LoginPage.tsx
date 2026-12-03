import { useId, useState, type FormEvent } from 'react';
import { isApiError } from '../../api/client';
import { useAuth } from '../../auth/AuthContext';
import { BrandLogo, BrandName } from '../../components/Brand';
import { normaliseCode } from '../../components/MfaEnrollment';
import { usePageTitle } from '../../hooks/usePageTitle';
import { describeError } from '../../lib/errors';
import { PasswordInput } from '../../components/PasswordInput';

/** The server accepts the second step for 5 minutes after the password step. */
export const MFA_CHALLENGE_TTL_MS = 5 * 60_000;

function loginErrorText(err: unknown): string {
  if (isApiError(err, 429)) {
    return 'Muitas tentativas de login a partir deste endereço. Aguarde cerca de um minuto e tente novamente.';
  }
  if (isApiError(err, 401)) {
    return 'Usuário ou senha inválidos. Após várias falhas o acesso fica bloqueado por alguns minutos.';
  }
  if (isApiError(err, 400)) return 'Informe um usuário válido (letras, dígitos e . _ @ -) e a senha.';
  return describeError(err).title;
}

function mfaErrorText(err: unknown): string {
  if (isApiError(err, 401)) {
    return (
      'Código inválido, já usado ou expirado. Use o código atual do aplicativo (cada código vale uma vez). ' +
      'Após várias tentativas erradas a verificação fica bloqueada por alguns minutos.'
    );
  }
  if (isApiError(err, 429)) return 'Muitas tentativas. Aguarde cerca de um minuto e tente novamente.';
  return describeError(err).title;
}

interface Challenge {
  token: string;
  startedAt: number;
}

export function LoginPage() {
  usePageTitle('Entrar');
  const auth = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  // The MFA challenge token lives only here, in memory, for at most 5 minutes.
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [useRecovery, setUseRecovery] = useState(false);
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const backToPassword = (message: string | null) => {
    setChallenge(null);
    setCode('');
    setUseRecovery(false);
    setPassword('');
    setInfo(message);
    setError(null);
  };

  const submitPassword = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setInfo(null);
    try {
      const next = await auth.login(username.trim(), password);
      if (next) {
        setChallenge({ token: next.mfaToken, startedAt: Date.now() });
        setPassword('');
        setBusy(false);
      }
    } catch (err) {
      setError(loginErrorText(err));
      setBusy(false);
      setPassword('');
    }
  };

  const submitCode = async (e: FormEvent) => {
    e.preventDefault();
    if (!challenge) return;
    if (Date.now() - challenge.startedAt > MFA_CHALLENGE_TTL_MS) {
      backToPassword('O tempo para informar o segundo fator (5 minutos) acabou. Entre novamente.');
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await auth.verifyMfa(challenge.token, useRecovery ? { recovery_code: code.trim() } : { code: normaliseCode(code) });
    } catch (err) {
      setError(mfaErrorText(err));
      setCode('');
      setBusy(false);
    }
  };

  const passwordId = useId();
  const [capsLock, setCapsLock] = useState(false);
  const notice = info ?? (auth.notice && !error ? auth.notice : null);
  const codeReady = useRecovery ? code.trim().length >= 8 : normaliseCode(code).length === 6;

  return (
    <div className="auth-page">
      <main className="auth-card">
        <div className="brand brand-large">
          <BrandLogo />
          <BrandName />
        </div>
        <h1>{challenge ? 'Verificação em duas etapas' : 'Entrar no console'}</h1>
        {notice && !error ? (
          <div className="state state-info" role="status">
            {notice}
          </div>
        ) : null}
        {error ? (
          <div className="state state-error" role="alert">
            {error}
          </div>
        ) : null}
        {challenge ? (
          <form onSubmit={submitCode} className="stack" aria-label="Segundo fator">
            <p>
              {useRecovery
                ? 'Digite um dos seus códigos de recuperação. Cada código vale uma única vez.'
                : 'Digite o código de 6 dígitos que o seu aplicativo autenticador mostra agora.'}
            </p>
            <label className="field">
              <span className="field-label">{useRecovery ? 'Código de recuperação' : 'Código de 6 dígitos'}</span>
              <input
                key={useRecovery ? 'recovery' : 'totp'}
                name={useRecovery ? 'recovery_code' : 'code'}
                className="mono code-input"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                inputMode={useRecovery ? 'text' : 'numeric'}
                autoComplete={useRecovery ? 'off' : 'one-time-code'}
                maxLength={useRecovery ? 32 : 16}
                placeholder={useRecovery ? 'xxxx-xxxx-xxxx-xxxx' : '123456'}
                spellCheck={false}
                required
                autoFocus
              />
            </label>
            <button type="submit" className="btn btn-primary btn-block" disabled={busy || !codeReady}>
              {busy ? 'Verificando…' : 'Verificar'}
            </button>
            <button
              type="button"
              className="btn btn-block"
              onClick={() => {
                setUseRecovery(!useRecovery);
                setCode('');
                setError(null);
              }}
            >
              {useRecovery ? 'Usar o código do aplicativo' : 'Usar código de recuperação'}
            </button>
            <button type="button" className="btn btn-block" onClick={() => backToPassword(null)}>
              Voltar
            </button>
          </form>
        ) : (
          <form onSubmit={submitPassword} className="stack" aria-label="Usuário e senha">
            <label className="field">
              <span className="field-label">Usuário</span>
              <input
                name="username"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                maxLength={128}
                placeholder="nome@tenant"
                autoFocus
              />
            </label>
            <div className="field">
              <label className="field-label" htmlFor={passwordId}>
                Senha
              </label>
              <PasswordInput
                id={passwordId}
                name="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                onKeyUp={(e) => setCapsLock(e.getModifierState('CapsLock'))}
                onBlur={() => setCapsLock(false)}
                required
                maxLength={256}
                aria-describedby={capsLock ? `${passwordId}-caps` : undefined}
              />
              {capsLock ? (
                <span id={`${passwordId}-caps`} className="field-hint" role="status">
                  Caps Lock está ligado.
                </span>
              ) : null}
            </div>
            {/* Always enabled while idle: the fields are `required`, so the browser says what is
                missing, instead of a button that looks unavailable before anything was typed. */}
            <button type="submit" className="btn btn-primary btn-block" disabled={busy}>
              {busy ? 'Entrando…' : 'Entrar'}
            </button>
            <p className="field-hint auth-help">
              Esqueceu a senha? Peça a um administrador da sua organização para redefini-la.
            </p>
          </form>
        )}
      </main>
    </div>
  );
}
