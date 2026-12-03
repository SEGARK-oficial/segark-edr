import { useAuth } from '../../auth/AuthContext';
import { BrandLogo, BrandName } from '../../components/Brand';
import { MfaEnrollment } from '../../components/MfaEnrollment';
import { usePageTitle } from '../../hooks/usePageTitle';

/** Shown before anything else while the server says mfa_enrollment_required. */
export function MfaEnrollPage() {
  usePageTitle('Cadastro do MFA');
  const auth = useAuth();
  return (
    <div className="auth-page">
      <main className="auth-card auth-card-wide">
        <div className="brand brand-large">
          <BrandLogo />
          <BrandName />
        </div>
        <h1>Cadastro obrigatório do segundo fator (MFA)</h1>
        <p>
          Olá, <strong>{auth.user?.username}</strong>. O seu tenant exige um segundo fator para o seu papel: cadastre um
          aplicativo autenticador para usar o console. Até lá o servidor recusa as demais operações.
        </p>
        <MfaEnrollment onFinished={auth.reloadUser} />
        <hr />
        <button type="button" className="btn btn-block" onClick={() => void auth.logout()}>
          Sair
        </button>
      </main>
    </div>
  );
}
