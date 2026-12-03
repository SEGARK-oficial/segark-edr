import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { installFetch, json, makeUser, sequence, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const tenant = {
  id: 't2',
  slug: 'cliente-a',
  name: 'Cliente A',
  created_at: '2026-10-21T20:00:00Z',
  disabled: false,
  disabled_at: null,
  disabled_reason: null,
  purged: false,
};

describe('Plataforma', () => {
  it('creates a tenant (temporary password once) and disables one with a reason', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin', { is_platform_admin: true }),
      ['GET', '/api/tenants', sequence(() => json(200, { items: [] }), () => json(200, { items: [tenant] }))],
      [
        'POST',
        '/api/tenants',
        () => json(201, { tenant, admin: makeUser({ id: 'u9', username: 'admin-a', role: 'admin' }), temporary_password: 'Tenant-Temp-Pw-1', note: 'shown once' }),
      ],
      ['POST', '/api/tenants/t2/disable', () => json(200, { ...tenant, disabled: true, disabled_reason: 'contrato encerrado' })],
      ['GET', '/api/updates/packages', () => json(200, { items: [] })],
      ['GET', '/api/updates/catalog', () => json(200, { catalog: null })],
    ]);
    renderApp('/platform?section=organizations');
    const form = await screen.findByRole('form', { name: 'Novo tenant' });
    await user.type(within(form).getByLabelText(/^Slug/), 'cliente-a');
    await user.type(within(form).getByLabelText('Nome'), 'Cliente A');
    await user.type(within(form).getByLabelText('Usuário administrador'), 'Admin-A');
    await user.click(within(form).getByRole('button', { name: 'Criar tenant' }));
    const secret = await screen.findByRole('region', { name: 'Senha temporária de admin-a' });
    expect(within(secret).getByRole('textbox')).toHaveValue('Tenant-Temp-Pw-1');
    expect(mock.to('POST', '/api/tenants')[0].body).toEqual({ slug: 'cliente-a', name: 'Cliente A', admin_username: 'admin-a' });

    await user.click(await screen.findByRole('button', { name: 'Desativar' }));
    const dialog = screen.getByRole('dialog');
    const confirm = within(dialog).getByRole('button', { name: 'Desativar' });
    await user.type(within(dialog).getByLabelText('Motivo (obrigatório)'), 'contrato encerrado');
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/Para confirmar, digite/), 'cliente-a');
    await user.click(confirm);
    expect(await screen.findByText('Tenant desativado.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/tenants/t2/disable')[0].body).toEqual({ reason: 'contrato encerrado' });
  });

  it('uploads a package as multipart and publishes the catalog', async () => {
    const user = userEvent.setup();
    const pkg = { id: 'k1', name: 'sensor-agentd', version: '1.5.0', sequence: 5, kind: 'product', path: 'x.dat', sha256: 'f'.repeat(64), size: 2048, uploaded_at: '2026-10-21T20:00:00Z' };
    const mock = installFetch([
      ...sessionRoutes('admin', { is_platform_admin: true }),
      ['GET', '/api/tenants', () => json(200, { items: [] })],
      ['GET', '/api/updates/packages', sequence(() => json(200, { items: [{ ...pkg, id: 'k0', version: '1.4.0', sequence: 4 }] }), () => json(200, { items: [pkg] }))],
      ['GET', '/api/updates/catalog', () => json(200, { catalog: { id: 'c1', status: 'signed', sha256: 'a'.repeat(64), iat: 1792620000, exp: 1793620000, kid: 'k-2026', error: null, signed_at: '2026-10-21T20:00:00Z' } })],
      ['POST', '/api/updates/packages', () => json(201, pkg)],
      ['POST', '/api/updates/catalog', () => json(201, { id: 'c2', status: 'pending', sha256: 'b'.repeat(64) })],
    ]);
    renderApp('/platform?section=packages');
    expect(await screen.findByText('k-2026')).toBeInTheDocument();
    const form = screen.getByRole('form', { name: 'Enviar pacote de atualização' });
    const file = new File([new Uint8Array([1, 2, 3])], 'agent.sdd3');
    await user.upload(within(form).getByLabelText('Arquivo do pacote'), file);
    await user.type(within(form).getByLabelText('Nome do componente'), 'sensor-agentd');
    await user.type(within(form).getByLabelText('Versão'), '1.5.0');
    await user.type(within(form).getByLabelText(/^Sequência/), '4');
    await user.click(within(form).getByRole('button', { name: 'Enviar pacote' }));
    expect(within(form).getByRole('alert')).toHaveTextContent('maior que 4');
    await user.clear(within(form).getByLabelText(/^Sequência/));
    await user.type(within(form).getByLabelText(/^Sequência/), '5');
    await user.click(within(form).getByRole('button', { name: 'Enviar pacote' }));
    expect(await screen.findByText(/Pacote sensor-agentd 1.5.0 enviado/)).toBeInTheDocument();
    const sent = mock.to('POST', '/api/updates/packages')[0].body as FormData;
    expect(sent).toBeInstanceOf(FormData);
    expect(sent.get('name')).toBe('sensor-agentd');
    expect(sent.get('sequence')).toBe('5');
    expect(sent.get('kind')).toBe('product');
    expect((sent.get('file') as File).name).toBe('agent.sdd3');

    await user.click(await screen.findByRole('checkbox', { name: 'Incluir sensor-agentd 1.5.0 no catálogo' }));
    await user.click(screen.getByRole('button', { name: 'Publicar catálogo com 1 pacote' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Publicar catálogo' }));
    expect(await screen.findByText('Catálogo publicado (status: pending).')).toBeInTheDocument();
    expect(mock.to('POST', '/api/updates/catalog')[0].body).toEqual({ package_ids: ['k1'] });
  });
});

describe('Plataforma: política de MFA', () => {
  it('shows and changes mfa_min_role; the platform tenant cannot go optional', async () => {
    const user = userEvent.setup();
    const own = { ...tenant, id: '99999999-9999-4999-8999-999999999999', slug: 'plataforma', name: 'Plataforma', mfa_min_role: 'admin' };
    const other = { ...tenant, mfa_min_role: 'admin' };
    const mock = installFetch([
      ...sessionRoutes('admin', { is_platform_admin: true, mfa_enabled: true }),
      ['GET', '/api/tenants', () => json(200, { items: [own, other] })],
      ['GET', '/api/updates/packages', () => json(200, { items: [] })],
      ['GET', '/api/updates/catalog', () => json(200, { catalog: null })],
      [
        'POST',
        '/api/tenants/t2/mfa-policy',
        (c) => json(200, { ...other, mfa_min_role: (c.body as { min_role: string | null }).min_role }),
      ],
      ['POST', `/api/tenants/${own.id}/mfa-policy`, () => json(409, { error: { code: 'conflict', message: "the platform administrators' tenant keeps MFA mandatory" } })],
    ]);
    renderApp('/platform?section=organizations');
    const ownSelect = await screen.findByLabelText('MFA obrigatório a partir de (tenant Plataforma)');
    expect(ownSelect).toHaveValue('admin');
    expect(within(ownSelect).getByRole('option', { name: /Opcional para todos/ })).toBeDisabled();

    const otherSelect = screen.getByLabelText('MFA obrigatório a partir de (tenant Cliente A)');
    const otherCell = otherSelect.closest('td') as HTMLElement;
    const apply = within(otherCell).getByRole('button', { name: 'Aplicar' });
    expect(apply).toBeDisabled();
    await user.selectOptions(otherSelect, 'analyst');
    await user.click(apply);
    expect(await screen.findByText(/Política de MFA de Cliente A: obrigatório a partir de Analista/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/tenants/t2/mfa-policy')[0].body).toEqual({ min_role: 'analyst' });

    const again = screen.getByLabelText('MFA obrigatório a partir de (tenant Cliente A)');
    expect(again).toHaveValue('analyst');
    await user.selectOptions(again, '');
    await user.click(within(again.closest('td') as HTMLElement).getByRole('button', { name: 'Aplicar' }));
    await screen.findByText(/opcional para todos/);
    expect(mock.to('POST', '/api/tenants/t2/mfa-policy')[1].body).toEqual({ min_role: null });

    // The server refuses to make the platform tenant optional: the 409 is shown in place.
    await user.selectOptions(ownSelect, 'analyst');
    await user.click(within(ownSelect.closest('td') as HTMLElement).getByRole('button', { name: 'Aplicar' }));
    expect(await within(ownSelect.closest('td') as HTMLElement).findByRole('alert')).toHaveTextContent(/Conflito de estado/);
  });
});
