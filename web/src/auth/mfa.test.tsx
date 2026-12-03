import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { apiError, installFetch, json, makeUser, sequence, session, sessionRoutes, type Route } from '../test/mockFetch';
import { renderApp } from '../test/render';

const dashboardRoutes: Route[] = [
  [
    'GET',
    '/api/dashboard',
    () => json(200, { devices: { total: 1, online: 1, isolated: 0, by_state: { active: 1 } }, alerts: { open_by_severity: {} }, ingest_24h: [] }),
  ],
  ['GET', '/api/alerts/stats', () => json(200, { by_severity: {}, by_status: {}, open_total: 0 })],
];

const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const URI = `otpauth://totp/SEGARK%20EDR%3Aana%40acme?secret=${SECRET}&issuer=SEGARK%20EDR&algorithm=SHA1&digits=6&period=30`;
const RECOVERY = Array.from({ length: 10 }, (_, i) => `abc${i}-defg-hijk-lmn${i}`);

function stubClipboard() {
  const writeText = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
  return writeText;
}

describe('login em duas etapas (MFA)', () => {
  it('asks for the TOTP code after the password and opens the session only after it', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ['POST', '/api/auth/refresh', () => apiError(401, 'unauthorized')],
      ['POST', '/api/auth/login', () => json(200, { mfa_required: true, mfa_token: 'mfa-tok-1' })],
      [
        'POST',
        '/api/auth/mfa/verify',
        sequence(
          () => apiError(401, 'invalid_credentials', 'invalid or expired second factor'),
          () => json(200, session(makeUser({ mfa_enabled: true }))),
        ),
      ],
      ['GET', '/api/auth/me', () => json(200, makeUser({ mfa_enabled: true }))],
      ...dashboardRoutes,
    ]);
    renderApp('/');
    await user.type(await screen.findByLabelText('Usuário'), 'ana@acme');
    await user.type(screen.getByLabelText('Senha'), 'S3nha-forte-2026');
    await user.click(screen.getByRole('button', { name: 'Entrar' }));

    expect(await screen.findByRole('heading', { name: 'Verificação em duas etapas' })).toBeInTheDocument();
    expect(screen.queryByRole('navigation', { name: 'Navegação principal' })).not.toBeInTheDocument();
    const code = screen.getByLabelText('Código de 6 dígitos');
    const verify = screen.getByRole('button', { name: 'Verificar' });
    await user.type(code, '12345');
    expect(verify).toBeDisabled();
    await user.type(code, '6');
    await user.click(verify);
    expect(await screen.findByRole('alert')).toHaveTextContent(/Código inválido, já usado ou expirado/);

    await user.type(screen.getByLabelText('Código de 6 dígitos'), '654 321');
    await user.click(screen.getByRole('button', { name: 'Verificar' }));
    expect(await screen.findByRole('heading', { name: 'Visão geral' })).toBeInTheDocument();

    const verifies = mock.to('POST', '/api/auth/mfa/verify');
    expect(verifies.map((c) => c.body)).toEqual([
      { mfa_token: 'mfa-tok-1', code: '123456' },
      { mfa_token: 'mfa-tok-1', code: '654321' },
    ]);
    // Nothing authenticated was called before the second factor.
    const firstVerify = mock.calls.indexOf(verifies[0]);
    expect(mock.calls.slice(0, firstVerify).some((c) => c.headers.get('Authorization'))).toBe(false);
  });

  it('accepts a recovery code instead', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ['POST', '/api/auth/refresh', () => apiError(401, 'unauthorized')],
      ['POST', '/api/auth/login', () => json(200, { mfa_required: true, mfa_token: 'mfa-tok-2' })],
      ['POST', '/api/auth/mfa/verify', () => json(200, session(makeUser({ mfa_enabled: true })))],
      ['GET', '/api/auth/me', () => json(200, makeUser())],
      ...dashboardRoutes,
    ]);
    renderApp('/');
    await user.type(await screen.findByLabelText('Usuário'), 'ana@acme');
    await user.type(screen.getByLabelText('Senha'), 'x');
    await user.click(screen.getByRole('button', { name: 'Entrar' }));
    await user.click(await screen.findByRole('button', { name: 'Usar código de recuperação' }));
    await user.type(screen.getByLabelText('Código de recuperação'), 'abcd-efgh-ijkl-mnop');
    await user.click(screen.getByRole('button', { name: 'Verificar' }));
    await screen.findByRole('heading', { name: 'Visão geral' });
    expect(mock.to('POST', '/api/auth/mfa/verify')[0].body).toEqual({ mfa_token: 'mfa-tok-2', recovery_code: 'abcd-efgh-ijkl-mnop' });
  });

  it('after 5 minutes the challenge is dropped and the password is asked again', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ['POST', '/api/auth/refresh', () => apiError(401, 'unauthorized')],
      ['POST', '/api/auth/login', () => json(200, { mfa_required: true, mfa_token: 'old' })],
    ]);
    renderApp('/login');
    await user.type(await screen.findByLabelText('Usuário'), 'ana@acme');
    await user.type(screen.getByLabelText('Senha'), 'x');
    await user.click(screen.getByRole('button', { name: 'Entrar' }));
    await user.type(await screen.findByLabelText('Código de 6 dígitos'), '123456');
    const later = Date.now() + 5 * 60_000 + 1000;
    vi.spyOn(Date, 'now').mockReturnValue(later);
    await user.click(screen.getByRole('button', { name: 'Verificar' }));
    expect(await screen.findByRole('heading', { name: 'Entrar no console' })).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(/5 minutos/);
    expect(mock.to('POST', '/api/auth/mfa/verify')).toHaveLength(0);
  });
});

describe('cadastro obrigatório do MFA', () => {
  it('setup → activate → recovery codes shown once → console', async () => {
    const user = userEvent.setup();
    const writeText = stubClipboard();
    const pending = makeUser({ role: 'admin', mfa_enrollment_required: true });
    const enrolled = { ...pending, mfa_enrollment_required: false, mfa_enabled: true };
    const mock = installFetch([
      ['POST', '/api/auth/refresh', () => json(200, session(pending))],
      ['GET', '/api/auth/me', sequence(() => json(200, pending), () => json(200, { ...enrolled, tenant: { id: 't', slug: 'acme', name: 'ACME' } }))],
      ['POST', '/api/auth/mfa/setup', () => json(200, { secret: SECRET, otpauth_uri: URI, digits: 6, period: 30 })],
      [
        'POST',
        '/api/auth/mfa/activate',
        sequence(
          () => apiError(400, 'invalid_code', 'the code does not match; check the device clock'),
          () => json(200, { enabled: true, recovery_codes: RECOVERY, note: 'shown once' }),
        ),
      ],
      ...dashboardRoutes,
    ]);
    renderApp('/devices');
    expect(await screen.findByRole('heading', { name: 'Cadastro obrigatório do segundo fator (MFA)' })).toBeInTheDocument();
    expect(screen.queryByRole('navigation', { name: 'Navegação principal' })).not.toBeInTheDocument();
    expect(mock.to('GET', '/api/devices')).toHaveLength(0);

    await user.click(screen.getByRole('button', { name: 'Gerar segredo' }));
    expect(await screen.findByLabelText('Segredo do MFA')).toHaveTextContent('JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP');
    expect(screen.getByLabelText('URI otpauth')).toHaveTextContent(URI);
    expect(screen.getByRole('img', { name: /QR code/ })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Copiar segredo' }));
    expect(writeText).toHaveBeenLastCalledWith(SECRET);

    const form = screen.getByRole('form', { name: 'Ativar MFA' });
    await user.type(within(form).getByLabelText('Código de 6 dígitos'), '111111');
    await user.click(within(form).getByRole('button', { name: 'Ativar MFA' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/Código incorreto/);
    await user.clear(within(form).getByLabelText('Código de 6 dígitos'));
    await user.type(within(form).getByLabelText('Código de 6 dígitos'), '222222');
    await user.click(within(form).getByRole('button', { name: 'Ativar MFA' }));

    const list = await screen.findByRole('list', { name: 'Códigos de recuperação' });
    expect(within(list).getAllByRole('listitem').map((li) => li.textContent)).toEqual(RECOVERY);
    expect(screen.getByText(/Exibidos uma única vez/)).toBeInTheDocument();
    // The secret is gone once activated.
    expect(screen.queryByLabelText('Segredo do MFA')).not.toBeInTheDocument();
    expect(mock.to('POST', '/api/auth/mfa/activate').map((c) => c.body)).toEqual([{ code: '111111' }, { code: '222222' }]);

    await user.click(screen.getByRole('button', { name: 'Copiar todos' }));
    expect(writeText).toHaveBeenLastCalledWith(RECOVERY.join('\n'));
    const finish = screen.getByRole('button', { name: 'Concluir' });
    expect(finish).toBeDisabled();
    await user.click(screen.getByLabelText('Guardei os códigos de recuperação em local seguro.'));
    await user.click(finish);

    expect(await screen.findByRole('heading', { name: 'Dispositivos', level: 1 })).toBeInTheDocument();
    expect(document.body.textContent).not.toContain(RECOVERY[0]);
    expect(document.body.textContent).not.toContain(SECRET.slice(0, 8));
  });

  it('comes after the forced password change', async () => {
    const user = userEvent.setup();
    const both = makeUser({ role: 'admin', must_change_password: true, mfa_enrollment_required: true });
    installFetch([
      ['POST', '/api/auth/refresh', () => json(200, session(both))],
      ['POST', '/api/auth/change-password', () => json(200, { status: 'changed' })],
      ['GET', '/api/auth/me', sequence(() => json(200, both), () => json(200, { ...both, must_change_password: false }))],
    ]);
    renderApp('/');
    expect(await screen.findByRole('heading', { name: 'Troca de senha obrigatória' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Senha atual (temporária)'), 'TempPass-123456');
    await user.type(screen.getByLabelText('Nova senha'), 'Outra-Senha-Forte-2026');
    await user.type(screen.getByLabelText('Confirme a nova senha'), 'Outra-Senha-Forte-2026');
    await user.click(screen.getByRole('button', { name: 'Trocar senha e continuar' }));
    expect(await screen.findByRole('heading', { name: 'Cadastro obrigatório do segundo fator (MFA)' })).toBeInTheDocument();
  });

  it('a 403 mfa_enrollment_required from any call switches to the enrollment screen', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices', () => apiError(403, 'mfa_enrollment_required', 'set up a second factor before continuing')],
    ]);
    renderApp('/devices');
    expect(await screen.findByRole('heading', { name: 'Cadastro obrigatório do segundo fator (MFA)' })).toBeInTheDocument();
  });
});

describe('Minha conta', () => {
  it('explains 403 mfa_required and keeps the session on a wrong password/code', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin', { mfa_enabled: true }),
      [
        'POST',
        '/api/auth/mfa/disable',
        sequence(
          () => apiError(401, 'invalid_credentials', 'invalid password or code'),
          () => apiError(403, 'mfa_required', 'your tenant requires a second factor for your role'),
        ),
      ],
    ]);
    renderApp('/account');
    expect(await screen.findByText('Ativo')).toBeInTheDocument();
    const form = screen.getByRole('form', { name: 'Desativar MFA' });
    await user.type(within(form).getByLabelText('Senha'), 'errada');
    await user.type(within(form).getByLabelText('Código de 6 dígitos'), '123456');
    await user.click(within(form).getByRole('button', { name: 'Desativar MFA' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(/Senha ou código incorretos/);
    expect(mock.to('POST', '/api/auth/refresh')).toHaveLength(1); // boot only: no refresh on the 401

    await user.type(within(form).getByLabelText('Código de 6 dígitos'), '654321');
    await user.click(within(form).getByRole('button', { name: 'Desativar MFA' }));
    expect(await within(form).findByRole('alert')).toHaveTextContent(/exige MFA para o seu papel/);
    expect(mock.to('POST', '/api/auth/mfa/disable')[1].body).toEqual({ password: 'errada', code: '654321' });
    expect(screen.getByRole('heading', { name: 'Minha conta' })).toBeInTheDocument();
  });

  it('the account page changes the password by choice, and the console stays open', async () => {
    const user = userEvent.setup();
    const base = makeUser({ role: 'analyst' });
    const mock = installFetch([
      ['POST', '/api/auth/refresh', () => json(200, session(base))],
      ['GET', '/api/auth/me', () => json(200, base)],
      ['POST', '/api/auth/change-password', sequence(() => apiError(400, 'invalid_credentials', 'current password is wrong'), () => json(200, { status: 'changed' }))],
    ]);
    renderApp('/account');
    await user.click(await screen.findByRole('button', { name: 'Trocar senha' }));
    const form = screen.getByRole('form', { name: 'Trocar a senha' });
    const submit = within(form).getByRole('button', { name: 'Trocar senha' });
    await user.type(within(form).getByLabelText('Senha atual'), 'Senha-Antiga-2025');
    await user.type(within(form).getByLabelText('Nova senha'), 'curta');
    await user.type(within(form).getByLabelText('Confirme a nova senha'), 'curta');
    expect(submit).toBeDisabled();
    await user.clear(within(form).getByLabelText('Nova senha'));
    await user.clear(within(form).getByLabelText('Confirme a nova senha'));
    await user.type(within(form).getByLabelText('Nova senha'), 'Outra-Senha-Forte-2026');
    await user.type(within(form).getByLabelText('Confirme a nova senha'), 'Outra-Senha-Forte-2026');
    // A wrong current password is an error of this form, not an expired session.
    await user.click(submit);
    expect(await within(form).findByRole('alert')).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Minha conta' })).toBeInTheDocument();
    await user.click(submit);
    expect(await screen.findByText('Senha alterada.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/auth/change-password')[1].body).toEqual({
      current_password: 'Senha-Antiga-2025',
      new_password: 'Outra-Senha-Forte-2026',
    });
    expect(screen.queryByRole('form', { name: 'Trocar a senha' })).not.toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Minha conta' })).toBeInTheDocument();
  });

  it('optional enrollment from the account page, then disable', async () => {
    const user = userEvent.setup();
    stubClipboard();
    const base = makeUser({ role: 'analyst' });
    let enabled = false;
    installFetch([
      ['POST', '/api/auth/refresh', () => json(200, session(base))],
      ['GET', '/api/auth/me', () => json(200, { ...base, mfa_enabled: enabled })],
      ['POST', '/api/auth/mfa/setup', () => json(200, { secret: SECRET, otpauth_uri: URI, digits: 6, period: 30 })],
      [
        'POST',
        '/api/auth/mfa/activate',
        () => {
          enabled = true;
          return json(200, { enabled: true, recovery_codes: RECOVERY });
        },
      ],
      [
        'POST',
        '/api/auth/mfa/disable',
        () => {
          enabled = false;
          return json(200, { enabled: false });
        },
      ],
    ]);
    renderApp('/account');
    expect(await screen.findByText('Não cadastrado')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Ativar MFA' }));
    await user.click(screen.getByRole('button', { name: 'Gerar segredo' }));
    const form = await screen.findByRole('form', { name: 'Ativar MFA' });
    await user.type(within(form).getByLabelText('Código de 6 dígitos'), '222222');
    await user.click(within(form).getByRole('button', { name: 'Ativar MFA' }));
    await user.click(await screen.findByLabelText('Guardei os códigos de recuperação em local seguro.'));
    await user.click(screen.getByRole('button', { name: 'Concluir' }));
    expect(await screen.findByText('Ativo')).toBeInTheDocument();

    const disable = screen.getByRole('form', { name: 'Desativar MFA' });
    await user.type(within(disable).getByLabelText('Senha'), 'S3nha-forte-2026');
    await user.type(within(disable).getByLabelText('Código de 6 dígitos'), '333333');
    await user.click(within(disable).getByRole('button', { name: 'Desativar MFA' }));
    await waitFor(() => expect(screen.getByText('Não cadastrado')).toBeInTheDocument());
  });
});
