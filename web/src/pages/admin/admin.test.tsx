import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { installFetch, json, makeUser, sequence, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const TOKEN_SECRET = 'oet_s3cr3t-value-only-once';

const tokenView = {
  id: 't1',
  name: 'servidores-web',
  prefix: 'oet_s3cr3t',
  group: 'web',
  tags: { env: 'prod' },
  max_uses: 10,
  uses: 0,
  allow_session_reauth: false,
  expires_at: '2026-11-20T20:00:00Z',
  revoked: false,
  created_at: '2026-10-21T20:00:00Z',
};

describe('Instalação', () => {
  it('shows a new enrollment token once, with a copy button, and never again', async () => {
    const user = userEvent.setup();
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/enrollment-tokens', sequence(() => json(200, { items: [] }), () => json(200, { items: [tokenView] }))],
      ['POST', '/api/enrollment-tokens', () => json(201, { ...tokenView, token: TOKEN_SECRET, note: 'shown once' })],
    ]);
    renderApp('/install');
    expect(await screen.findByText('Nenhum token criado.')).toBeInTheDocument();

    const form = screen.getByRole('form', { name: 'Novo token de registro' });
    await user.type(within(form).getByLabelText('Nome'), 'servidores-web');
    await user.type(within(form).getByLabelText('Grupo inicial (opcional)'), 'web');
    await user.type(within(form).getByLabelText('Máximo de usos (vazio = 100, o padrão)'), '10');
    await user.type(within(form).getByLabelText('Tags iniciais (chave=valor, uma por linha)'), 'env=prod');
    await user.click(within(form).getByRole('button', { name: 'Criar token' }));

    const secret = await screen.findByRole('region', { name: 'Token “servidores-web”' });
    expect(within(secret).getByRole('textbox')).toHaveValue(TOKEN_SECRET);
    expect(within(secret).getByText(/Exibido uma única vez/)).toBeInTheDocument();
    await user.click(within(secret).getByRole('button', { name: 'Copiar' }));
    expect(writeText).toHaveBeenCalledWith(TOKEN_SECRET);
    expect(await within(secret).findByText(/Copiado/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/enrollment-tokens')[0].body).toEqual({
      name: 'servidores-web',
      group: 'web',
      tags: { env: 'prod' },
      max_uses: 10,
      expires_in_days: 30,
      allow_session_reauth: false,
    });

    // The list shows only the prefix.
    expect(await screen.findByText('servidores-web')).toBeInTheDocument();
    await user.click(within(secret).getByRole('button', { name: 'Já guardei, ocultar' }));
    expect(screen.queryByRole('region', { name: /^Token “/ })).not.toBeInTheDocument();
    expect(document.body.textContent).not.toContain(TOKEN_SECRET);
    expect(screen.getByText('oet_s3cr3t…')).toBeInTheDocument();
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(TOKEN_SECRET);
  });

  it('downloads the site bundle through an authenticated fetch and a Blob URL', async () => {
    const user = userEvent.setup();
    const createObjectURL = vi.fn(() => 'blob:https://console.test/1');
    const revokeObjectURL = vi.fn();
    Object.assign(URL, { createObjectURL, revokeObjectURL });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined);
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/enrollment-tokens', () => json(200, { items: [] })],
      [
        'GET',
        '/api/site-bundle',
        () =>
          new Response(new Uint8Array([1, 2, 3]), {
            status: 200,
            headers: { 'content-type': 'application/gzip', 'content-disposition': 'attachment; filename="openedr-site.tar.gz"' },
          }),
      ],
    ]);
    renderApp('/install');
    await user.click(await screen.findByRole('button', { name: 'Baixar pacote do site' }));
    await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    expect(mock.to('GET', '/api/site-bundle')[0].headers.get('Authorization')).toBe('Bearer access-1');
  });

  it('explains a 503 when the site bundle is not configured', async () => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/enrollment-tokens', () => json(200, { items: [] })],
      ['GET', '/api/site-bundle', () => json(503, { error: { code: 'not_configured', message: 'OPENEDR_PUBLIC_GATEWAY_URL is not set' } })],
    ]);
    renderApp('/install');
    await user.click(await screen.findByRole('button', { name: 'Baixar pacote do site' }));
    expect(await screen.findByText(/Recurso não configurado no servidor/)).toBeInTheDocument();
  });
});

describe('Usuários', () => {
  it('creates a user and shows the temporary password once; self rows are locked', async () => {
    const user = userEvent.setup();
    const me = makeUser({ role: 'admin', username: 'chefe' });
    const created = makeUser({ id: 'u2', username: 'bruno', role: 'responder', must_change_password: true });
    const mock = installFetch([
      ...sessionRoutes('admin', { username: 'chefe' }),
      ['GET', '/api/users', sequence(() => json(200, { items: [me], total: 1 }), () => json(200, { items: [me, created], total: 2 }))],
      ['POST', '/api/users', () => json(201, { user: created, temporary_password: 'Tmp-Pass-0000-xyz', note: 'shown once' })],
      ['PATCH', '/api/users/u2', () => json(200, { ...created, role: 'analyst' })],
    ]);
    renderApp('/users');
    expect(await screen.findByLabelText('Papel de chefe')).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Desativar' })).toBeDisabled();

    await user.click(screen.getByRole('button', { name: 'Novo usuário' }));
    const form = screen.getByRole('form', { name: 'Novo usuário' });
    await user.type(within(form).getByLabelText(/^Usuário/), 'Bruno');
    await user.selectOptions(within(form).getByLabelText('Papel'), 'responder');
    await user.click(within(form).getByRole('button', { name: 'Criar usuário' }));
    const secret = await screen.findByRole('region', { name: 'Senha temporária de bruno' });
    expect(within(secret).getByRole('textbox')).toHaveValue('Tmp-Pass-0000-xyz');
    expect(mock.to('POST', '/api/users')[0].body).toEqual({ username: 'bruno', role: 'responder' });

    await user.click(within(secret).getByRole('button', { name: 'Já guardei, ocultar' }));
    // Choosing a role only proposes it: nothing is sent until the change is confirmed.
    await user.selectOptions(await screen.findByLabelText('Papel de bruno'), 'analyst');
    const confirm = await screen.findByRole('dialog', { name: 'Alterar o papel de bruno?' });
    expect(mock.to('PATCH', '/api/users/u2')).toHaveLength(0);
    await user.click(within(confirm).getByRole('button', { name: 'Voltar' }));
    expect(screen.getByLabelText('Papel de bruno')).toHaveValue('responder');
    await user.selectOptions(screen.getByLabelText('Papel de bruno'), 'analyst');
    await user.click(within(await screen.findByRole('dialog', { name: 'Alterar o papel de bruno?' })).getByRole('button', { name: 'Alterar papel' }));
    expect(await screen.findByText(/Papel de bruno alterado/)).toBeInTheDocument();
    expect(mock.to('PATCH', '/api/users/u2')[0].body).toEqual({ role: 'analyst' });
    expect(document.body.textContent).not.toContain('Tmp-Pass-0000-xyz');
  });
});

describe('Usuários: MFA', () => {
  it('shows the MFA column and resets a user\'s MFA (four-eyes warning); not for self or users without MFA', async () => {
    const user = userEvent.setup();
    const me = makeUser({ role: 'admin', username: 'chefe@acme', mfa_enabled: true });
    const bruno = makeUser({ id: 'u2', username: 'bruno@acme', role: 'responder', mfa_enabled: true });
    const carla = makeUser({ id: 'u3', username: 'carla@acme', role: 'viewer', mfa_enabled: false });
    const mock = installFetch([
      ...sessionRoutes('admin', { username: 'chefe@acme', mfa_enabled: true }),
      [
        'GET',
        '/api/users',
        sequence(
          () => json(200, { items: [me, bruno, carla], total: 3 }),
          () => json(200, { items: [me, { ...bruno, mfa_enabled: false }, carla], total: 3 }),
        ),
      ],
      ['POST', '/api/users/u2/reset-mfa', () => json(200, { mfa_enabled: false })],
    ]);
    renderApp('/users');
    const table = await screen.findByRole('table', { name: 'Usuários do tenant' });
    const row = (name: string) => within(table).getByText(name).closest('tr') as HTMLElement;
    expect(within(row('bruno@acme')).getByText('Sim')).toBeInTheDocument();
    expect(within(row('carla@acme')).getByText('Não')).toBeInTheDocument();
    expect(within(row('chefe@acme')).getByRole('button', { name: 'Redefinir MFA' })).toBeDisabled();
    expect(within(row('carla@acme')).getByRole('button', { name: 'Redefinir MFA' })).toBeDisabled();

    await user.click(within(row('bruno@acme')).getByRole('button', { name: 'Redefinir MFA' }));
    const dialog = screen.getByRole('dialog', { name: 'Redefinir o MFA de bruno@acme?' });
    expect(dialog).toHaveTextContent(/Quatro olhos/);
    expect(dialog).toHaveTextContent(/não poderá aprovar ações nem versões de política pedidas por você/);
    await user.click(within(dialog).getByRole('button', { name: 'Redefinir MFA' }));
    expect(await screen.findByText('MFA de bruno@acme redefinido.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/users/u2/reset-mfa')).toHaveLength(1);
    await waitFor(() => expect(within(row('bruno@acme')).getByText('Não')).toBeInTheDocument());
  });
});

describe('Auditoria', () => {
  const event = { id: 42, at: '2026-10-21T20:00:00Z', actor_type: 'user', actor_id: 'u1', action: 'auth.login', target_type: null, target_id: null, outcome: 'success', ip: '10.0.0.1', detail: {}, hash: 'abc' };

  it('filters by action, pages with before_id and verifies the chain (platform admin)', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin', { is_platform_admin: true }),
      ['GET', '/api/audit', (c) => json(200, { items: c.query.get('before_id') ? [] : Array.from({ length: 100 }, (_, i) => ({ ...event, id: 500 - i })) })],
      ['GET', '/api/audit/verify', () => json(200, { ok: false, checked: 410, first_bad_id: 77 })],
    ]);
    renderApp('/audit');
    expect(await screen.findByText('100 eventos carregados')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Carregar mais antigos' }));
    await waitFor(() => expect(mock.to('GET', '/api/audit').at(-1)!.query.get('before_id')).toBe('401'));

    const form = screen.getByRole('form', { name: 'Filtro da auditoria' });
    await user.type(within(form).getByLabelText('Ação (exata)'), 'auth.login');
    await user.click(within(form).getByRole('button', { name: 'Filtrar' }));
    await waitFor(() => expect(mock.to('GET', '/api/audit').at(-1)!.query.get('action')).toBe('auth.login'));

    await user.click(screen.getByRole('button', { name: 'Verificar cadeia' }));
    expect(await screen.findByText(/Cadeia QUEBRADA/)).toHaveTextContent('#77');
  });

  it('shows the actor by name and filters by the actor or the action of a row', async () => {
    const user = userEvent.setup();
    const named = { ...event, id: 9, actor_id: '11111111-1111-4111-8111-111111111111', actor_name: 'Marina Ribeiro', action: 'case.created' };
    const mock = installFetch([...sessionRoutes('admin'), ['GET', '/api/audit', () => json(200, { items: [named] })]]);
    renderApp('/audit');
    expect(await screen.findByText('Marina Ribeiro')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Detalhes/ }));
    await user.click(screen.getByRole('button', { name: 'Filtrar por este ator' }));
    await waitFor(() => expect(mock.to('GET', '/api/audit').at(-1)!.query.get('actor_id')).toBe(named.actor_id));
    expect(screen.getByLabelText('ID do ator')).toHaveValue(named.actor_id);
    // The row stays open across the reload, so the second filter is one more click.
    await user.click(await screen.findByRole('button', { name: 'Filtrar por esta ação' }));
    await waitFor(() => expect(mock.to('GET', '/api/audit').at(-1)!.query.get('action')).toBe('case.created'));
    expect(mock.to('GET', '/api/audit').at(-1)!.query.get('actor_id')).toBe(named.actor_id);
  });

  it('tenant admins see the verify button disabled (platform admins only)', async () => {
    installFetch([...sessionRoutes('admin'), ['GET', '/api/audit', () => json(200, { items: [event] })]]);
    renderApp('/audit');
    expect(await screen.findByRole('button', { name: 'Verificar cadeia' })).toBeDisabled();
  });
});

describe('Auditoria e histórico: abas por papel', () => {
  const event = { id: 1, at: '2026-10-21T20:00:00Z', actor_type: 'user', actor_id: 'u1', action: 'auth.login', target_type: null, target_id: null, outcome: 'success', ip: null, detail: {}, hash: 'h' };
  const session = {
    id: 's9',
    device_id: 'd1',
    device_hostname: 'web-01',
    operator_id: 'u1',
    operator_username: 'rita',
    purpose: 'coleta de evidências',
    state: 'closed',
    created_at: '2026-10-22T10:00:00Z',
    expires_at: '2026-10-22T10:05:00Z',
    agent_connected_at: '2026-10-22T10:00:05Z',
    operator_connected_at: '2026-10-22T10:00:06Z',
    closed_at: '2026-10-22T10:12:00Z',
    close_reason: 'ended_by_operator',
    bytes_from_agent: 10,
    bytes_to_agent: 5,
    action_id: 'act-s9',
    action_state: 'succeeded',
    max_session_s: 3600,
    idle_timeout_s: 900,
    can_download_transcript: true,
    can_end: false,
  };
  const logRoutes = (): Route[] => [
    ['GET', '/api/audit', () => json(200, { items: [event] })],
    ['GET', '/api/actions', () => json(200, { items: [], total: 0 })],
    ['GET', '/api/terminal-sessions', () => json(200, { items: [session], total: 1 })],
  ];

  it('an administrator can switch between the audit trail and the action history in the same workspace', async () => {
    const user = userEvent.setup();
    const mock = installFetch([...sessionRoutes('admin'), ...logRoutes()]);
    renderApp('/logs');
    expect(await screen.findByRole('heading', { name: 'Auditoria e histórico', level: 1 })).toBeInTheDocument();
    const audit = screen.getByRole('tab', { name: 'Trilha de auditoria' });
    expect(audit).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByText('1 evento carregado')).toBeInTheDocument();
    expect(mock.to('GET', '/api/actions')).toHaveLength(0);

    audit.focus();
    await user.keyboard('{ArrowRight}');
    const actions = await screen.findByRole('tab', { name: 'Ações remotas', selected: true });
    expect(actions).toHaveFocus();
    await waitFor(() => expect(mock.to('GET', '/api/actions')).toHaveLength(1));

    await user.click(screen.getByRole('tab', { name: 'Trilha de auditoria' }));
    expect(await screen.findByRole('tab', { name: 'Trilha de auditoria', selected: true })).toBeInTheDocument();
    expect(await screen.findByText('1 evento carregado')).toBeInTheDocument();
  });

  it('the audit trail is denied below administrator', async () => {
    const mock = installFetch([...sessionRoutes('responder'), ...logRoutes()]);
    renderApp('/audit');
    expect(await screen.findByRole('heading', { name: 'Acesso negado' })).toBeInTheDocument();
    expect(mock.to('GET', '/api/audit')).toHaveLength(0);
  });

  it('a responder gets actions and sessions; sessions filter by state and link the action and the device', async () => {
    const user = userEvent.setup();
    const mock = installFetch([...sessionRoutes('responder'), ...logRoutes()]);
    // The old address without a tab: anyone but an administrator meant the actions.
    renderApp('/logs');
    expect(await screen.findByRole('heading', { name: 'Auditoria e histórico', level: 1 })).toBeInTheDocument();
    expect(await screen.findByRole('tab', { name: 'Ações remotas' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.queryByRole('tab', { name: 'Trilha de auditoria' })).not.toBeInTheDocument();
    expect(mock.to('GET', '/api/audit')).toHaveLength(0);

    await user.click(screen.getByRole('tab', { name: 'Sessões de Live Response' }));
    const table = await screen.findByRole('table', { name: 'Sessões de Live Response' });
    const row = within(table).getAllByRole('row')[1];
    expect(within(row).getByText('rita')).toBeInTheDocument();
    expect(within(row).getByRole('link', { name: 'web-01' })).toHaveAttribute('href', '/devices/d1');
    expect(within(row).getByRole('link', { name: 'Ver ação' })).toHaveAttribute('href', '/response/actions/act-s9');
    expect(within(row).getByRole('button', { name: 'Baixar transcrição (.txt)' })).toBeInTheDocument();
    expect(within(row).getByText('11:54')).toBeInTheDocument(); // duration

    await user.selectOptions(screen.getByLabelText('Estado da sessão'), 'failed');
    await waitFor(() => expect(mock.to('GET', '/api/terminal-sessions').at(-1)!.query.get('state')).toBe('failed'));
  });

  it('a tab above the role is denied, like the page guard it replaces', async () => {
    const mock = installFetch([...sessionRoutes('analyst'), ...logRoutes()]);
    renderApp('/response?tab=sessions');
    expect(await screen.findByRole('heading', { name: 'Acesso negado' })).toBeInTheDocument();
    expect(mock.to('GET', '/api/terminal-sessions')).toHaveLength(0);
  });

  it('the device filter of the sessions comes from the device page', async () => {
    const mock = installFetch([...sessionRoutes('responder'), ...logRoutes()]);
    renderApp('/logs?aba=sessoes&device_id=d1');
    await screen.findByRole('table', { name: 'Sessões de Live Response' });
    expect(mock.to('GET', '/api/terminal-sessions').at(-1)!.query.get('device_id')).toBe('d1');
    expect(screen.getByRole('button', { name: 'Remover o filtro de dispositivo' })).toBeInTheDocument();
  });
});
