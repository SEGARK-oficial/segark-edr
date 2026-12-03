import { useState, type FormEvent } from 'react';
import { Link } from 'react-router';
import { isApiError } from '../../api/client';
import { authApi } from '../../api/endpoints';
import { settingsApi } from '../../api/settings';
import { useAuth } from '../../auth/AuthContext';
import { MfaEnrollment, normaliseCode } from '../../components/MfaEnrollment';
import { useNotify } from '../../components/Notices';
import { ScopeBadge } from '../../components/ScopeBadge';
import { Badge, Card, Field, InlineError, KeyValue, PageHeader, Time } from '../../components/ui';
import { useAsync } from '../../hooks/useAsync';
import { usePageTitle } from '../../hooks/usePageTitle';
import { describeError } from '../../lib/errors';
import { PasswordChangeForm } from '../auth/ChangePasswordPage';
import { ROLE_LABEL } from '../../lib/labels';

function disableErrorText(err: unknown): string {
  if (isApiError(err, 401)) return 'Senha ou código incorretos. Lembre que cada código do aplicativo vale uma única vez.';
  if (isApiError(err, 403) && err.code === 'mfa_required') {
    return (
      'O seu tenant exige MFA para o seu papel: o segundo fator não pode ser desativado. Se perdeu o celular, ' +
      'entre com um código de recuperação ou peça a um administrador para redefinir o seu MFA.'
    );
  }
  return describeError(err).title;
}

function DisableMfa({ onDone }: { onDone: () => Promise<void> }) {
  const notify = useNotify();
  const [password, setPassword] = useState('');
  const [code, setCode] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await authApi.mfaDisable(password, normaliseCode(code));
      setPassword('');
      setCode('');
      notify('success', 'MFA desativado.');
      await onDone();
    } catch (err) {
      setError(disableErrorText(err));
      setCode('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="stack" aria-label="Desativar MFA">
      <p className="muted">Para desativar, confirme a senha e um código atual do aplicativo.</p>
      <div className="grid grid-2">
        <Field label="Senha">
          <input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </Field>
        <Field label="Código de 6 dígitos">
          <input
            className="mono code-input"
            inputMode="numeric"
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            maxLength={16}
            required
          />
        </Field>
      </div>
      {error ? (
        <div className="inline-error" role="alert">
          {error}
        </div>
      ) : null}
      <div>
        <button type="submit" className="btn btn-danger" disabled={busy || !password || normaliseCode(code).length !== 6}>
          {busy ? 'Desativando…' : 'Desativar MFA'}
        </button>
      </div>
    </form>
  );
}

export function AccountPage() {
  usePageTitle('Minha conta');
  const auth = useAuth();
  const notify = useNotify();
  const user = auth.user;
  const [enrolling, setEnrolling] = useState(false);
  const [changingPassword, setChangingPassword] = useState(false);
  const [error, setError] = useState<unknown>(null);
  // The organization's rules for every account (analysts and up read them; viewers see their own account only).
  const policy = useAsync((signal) => settingsApi.get(signal), [], { enabled: auth.can('analyst') });
  if (!user) return null;
  const rule = (key: string) => policy.data?.settings.find((s) => s.key === key)?.value;
  const idle = rule('session_idle_minutes');
  const maxHours = rule('session_max_hours');

  const reload = async () => {
    setError(null);
    try {
      await auth.reloadUser();
    } catch (err) {
      setError(err);
    }
  };

  return (
    <>
      <PageHeader
        title="Minha conta"
        icon="user"
        subtitle="Seus dados de acesso e o segundo fator de autenticação."
        meta={<ScopeBadge scope="account" />}
      />
      <div className="grid grid-2">
        <Card title="Conta">
          <KeyValue
            items={[
              ['Usuário', <span key="u" className="mono">{user.username}</span>],
              ['Nome', user.full_name],
              ['E-mail', user.email],
              ['Papel', ROLE_LABEL[user.role] ?? user.role],
              ['Administrador da plataforma', user.is_platform_admin ? 'Sim' : 'Não'],
              ['Tenant', auth.tenant?.name ?? null],
              ['Último login', <Time key="l" value={user.last_login_at} />],
            ]}
          />
        </Card>
        <Card
          title="Segundo fator (MFA)"
          subtitle="Aplicativo autenticador (TOTP) e códigos de recuperação."
          actions={user.mfa_enabled ? <Badge tone="success">Ativo</Badge> : <Badge tone="warning">Não cadastrado</Badge>}
        >
          {user.mfa_enabled ? (
            <>
              <p className="field-hint">
                Ao entrar, o console pede o código do aplicativo (ou um código de recuperação). Se o seu tenant exigir MFA
                para o seu papel, o servidor não permite desativar.
              </p>
              <DisableMfa onDone={reload} />
            </>
          ) : enrolling ? (
            <MfaEnrollment
              onCancel={() => setEnrolling(false)}
              onFinished={async () => {
                setEnrolling(false);
                notify('success', 'MFA ativado.');
                await reload();
              }}
            />
          ) : (
            <>
              <p className="field-hint">
                Proteja a conta com um aplicativo autenticador: além da senha, o login passa a pedir um código de 6 dígitos.
              </p>
              <button type="button" className="btn btn-primary" onClick={() => setEnrolling(true)}>
                Ativar MFA
              </button>
            </>
          )}
          <InlineError error={error} />
        </Card>
      </div>
      <Card
        title="Senha"
        subtitle="Ao trocar, as outras sessões desta conta são encerradas; esta continua aberta."
        actions={
          changingPassword ? null : (
            <button type="button" className="btn btn-small" onClick={() => setChangingPassword(true)}>
              Trocar senha
            </button>
          )
        }
      >
        {changingPassword ? (
          <div className="form-measure">
          <PasswordChangeForm
            currentLabel="Senha atual"
            submitLabel="Trocar senha"
            autoFocus
            onChanged={() => {
              setChangingPassword(false);
              notify('success', 'Senha alterada.');
            }}
          >
            <button type="button" className="btn" onClick={() => setChangingPassword(false)}>
              Cancelar
            </button>
          </PasswordChangeForm>
          </div>
        ) : (
          <p className="field-hint">A senha nunca é exibida. Se a esqueceu, um administrador pode redefini-la em Usuários.</p>
        )}
      </Card>
      {policy.data ? (
        <Card
          title="Regras da organização para todas as contas"
          subtitle="Definidas pelos administradores em Configurações › Segurança da organização."
          actions={
            <Link to="/settings/security" className="btn btn-small">
              Ver configurações
            </Link>
          }
        >
          <KeyValue
            items={[
              ['Sessão sem uso termina após', idle ? (Number(idle) % 60 === 0 ? `${Number(idle) / 60} h` : `${idle} min`) : 'Sem limite'],
              ['Duração máxima da sessão', `${maxHours} h`],
              ['Política de senha', `${policy.data.server.password_min_length}+ caracteres, ${policy.data.server.password_min_classes} tipos de caractere`],
            ]}
          />
        </Card>
      ) : null}
    </>
  );
}
