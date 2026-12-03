import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { DeletedItem } from '../../api/deletion';
import { deletionEffects } from '../../components/DeleteItem';
import { alertFixture, deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const ADMIN_ID = '11111111-1111-4111-8111-111111111111';

function settings(days = 90): Route {
  return ['GET', '/api/deletion-settings', () => json(200, { retention_days: days })];
}

function alertDetail(overrides = {}) {
  return { ...alertFixture(7), notes: [], history: [], raw: {}, ...overrides };
}

const deletedAlert: DeletedItem = {
  kind: 'alert',
  id: 'a7',
  label: 'Alerta 7',
  deleted_at: '2026-11-20T10:00:00Z',
  deleted_by: ADMIN_ID,
  deleted_by_name: 'Ana Admin',
  reason: 'teste do laboratório',
  purge_at: '2027-02-18T10:00:00Z',
  severity: 'critical',
  status: 'new',
  hostname: 'web-01',
};

const deletedDevice: DeletedItem = {
  kind: 'device',
  id: 'd9',
  label: 'srv-velho',
  deleted_at: '2026-11-20T10:00:00Z',
  deleted_by: ADMIN_ID,
  deleted_by_name: 'Ana Admin',
  reason: 'servidor desligado',
  purge_at: '2027-02-18T10:00:00Z',
  state: 'revoked',
  os: 'linux',
  maintenance_token_available: true,
};

describe('Excluir (detail pages)', () => {
  it('asks an administrator the reason, says what happens and returns to the list with a notice', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      settings(30),
      ['GET', '/api/alerts/a7', () => json(200, alertDetail())],
      ['POST', '/api/alerts/a7/delete', () => json(200, { state: 'deleted', kind: 'alert', id: 'a7', revoked: false, purge_at: '2026-12-27T00:00:00Z', case_deleted: false })],
      ['GET', '/api/alerts', () => json(200, { items: [], next_cursor: null })],
    ]);
    renderApp('/alertas/a7');
    expect(await screen.findByRole('heading', { name: 'Alerta 7' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Excluir' }));
    const dialog = await screen.findByRole('dialog', { name: 'Excluir esta detecção?' });
    expect(within(dialog).getByText(/some das filas, contagens, painéis e da API de integração/)).toBeInTheDocument();
    expect(await within(dialog).findByText(/restaurar em Excluídos por 30 dias/)).toBeInTheDocument();
    const confirm = within(dialog).getByRole('button', { name: 'Excluir' });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByLabelText('Motivo da exclusão (fica na auditoria)'), 'abc');
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByLabelText('Motivo da exclusão (fica na auditoria)'), 'd: teste');
    await user.click(confirm);
    await waitFor(() => expect(mock.to('POST', '/api/alerts/a7/delete')).toHaveLength(1));
    expect(mock.to('POST', '/api/alerts/a7/delete')[0].body).toEqual({ reason: 'abcd: teste' });
    expect(await screen.findByText(/Detecção excluída\. Dá para restaurar em Excluídos por 30 dias/)).toBeInTheDocument();
    expect(await screen.findByRole('heading', { name: 'Detecções', level: 1 })).toBeInTheDocument();
  });

  it('is not offered below administrator', async () => {
    installFetch([...sessionRoutes('responder'), settings(), ['GET', '/api/alerts/a7', () => json(200, alertDetail())]]);
    renderApp('/alertas/a7');
    expect(await screen.findByRole('heading', { name: 'Alerta 7' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Excluir' })).not.toBeInTheDocument();
  });

  it('says an active device keeps its protection offline and the tamper token window, then deletes at once', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      settings(),
      ['GET', '/api/devices/d1', () => json(200, deviceFixture())],
      ['GET', '/api/devices', () => json(200, { items: [], total: 0, limit: 50, offset: 0 })],
      [
        'POST',
        '/api/devices/d1/delete',
        () => json(200, { state: 'deleted', kind: 'device', id: 'd1', revoked: true, purge_at: '2027-02-25T00:00:00Z', case_deleted: false }),
      ],
    ]);
    renderApp('/devices/d1');
    expect(await screen.findByRole('heading', { name: 'web-01', level: 1 })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Excluir' }));
    const dialog = await screen.findByRole('dialog', { name: 'Excluir este dispositivo?' });
    expect(within(dialog).getByText(/a proteção continua offline, sem enviar nada/)).toBeInTheDocument();
    expect(within(dialog).getByText(/gere o token contra adulteração em até 90 dias/)).toBeInTheDocument();
    expect(within(dialog).queryByText(/outro administrador/)).not.toBeInTheDocument();
    await user.type(within(dialog).getByLabelText('Motivo da exclusão (fica na auditoria)'), 'host desativado');
    await user.click(within(dialog).getByRole('button', { name: 'Excluir' }));
    await waitFor(() => expect(mock.to('POST', '/api/devices/d1/delete')).toHaveLength(1));
    expect(await screen.findByText(/A plataforma deixou de aceitar o agente/)).toBeInTheDocument();
  });

  it('describes each kind', () => {
    expect(deletionEffects('device', 90, false).join(' ')).not.toMatch(/deixa de aceitar/);
    expect(deletionEffects('alert', 90).join(' ')).toMatch(/última detecção do caso, o caso é excluído junto/);
    expect(deletionEffects('case', 90).join(' ')).toMatch(/detecções dele voltam à fila, sem caso/);
  });

  it('shows a deleted device as text, not as a dead link', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/alerts/a7', () => json(200, alertDetail({ device_deleted: true, hostname: 'srv-velho' }))],
    ]);
    renderApp('/alertas/a7');
    expect(await screen.findByRole('heading', { name: 'Alerta 7' })).toBeInTheDocument();
    expect(screen.getAllByText('(dispositivo excluído)').length).toBeGreaterThan(0);
    expect(screen.queryByRole('link', { name: 'srv-velho' })).not.toBeInTheDocument();
    expect(screen.queryByRole('region', { name: 'Resposta no dispositivo' })).not.toBeInTheDocument();
  });
});

describe('Excluídos (/trash)', () => {
  it('is in the Administração menu for administrators only', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', /^\/api\//, () => json(200, { items: [] })]]);
    renderApp('/trash');
    expect(await screen.findByRole('heading', { name: 'Acesso negado' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'Excluídos' })).not.toBeInTheDocument();
  });

  it('lists the deleted items per kind and restores one with a reason', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      [
        'GET',
        '/api/deleted',
        (c) =>
          json(200, {
            items: c.query.get('kind') === 'device' ? [deletedDevice] : [deletedAlert],
            total: 1,
            limit: 50,
            offset: 0,
            retention_days: 90,
          }),
      ],
      ['POST', '/api/alerts/a7/restore', () => json(200, { state: 'restored', kind: 'alert', id: 'a7' })],
    ]);
    renderApp('/trash');
    expect(await screen.findByRole('heading', { name: 'Excluídos', level: 1 })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Excluídos' })).toHaveAttribute('href', '/trash');
    expect(await screen.findByText('Alerta 7')).toBeInTheDocument();
    expect(screen.getByText('teste do laboratório')).toBeInTheDocument();
    expect(screen.getByText('Ana Admin')).toBeInTheDocument();
    // no pending requests and the mode off: no approvals section
    expect(screen.queryByText('Exclusões aguardando aprovação')).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Restaurar' }));
    const dialog = await screen.findByRole('dialog');
    const confirm = within(dialog).getByRole('button', { name: 'Restaurar' });
    expect(confirm).toBeDisabled();
    await user.type(within(dialog).getByLabelText('Motivo da restauração (fica na auditoria)'), 'excluída por engano');
    await user.click(confirm);
    await waitFor(() => expect(mock.to('POST', '/api/alerts/a7/restore')).toHaveLength(1));
    expect(mock.to('POST', '/api/alerts/a7/restore')[0].body).toEqual({ reason: 'excluída por engano' });
    expect(await screen.findByText('Detecção restaurada.')).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: 'Dispositivos' }));
    expect(await screen.findByText('srv-velho')).toBeInTheDocument();
    expect(mock.to('GET', '/api/deleted').at(-1)?.query.get('kind')).toBe('device');
    // a deleted device still gets its uninstall token inside the window
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/devices/d9/maintenance-tokens', () => json(200, { items: [] })],
    ]);
    await user.click(screen.getByRole('button', { name: 'Token de desinstalação' }));
    const tokenDialog = await screen.findByRole('dialog', { name: 'Token de manutenção: srv-velho' });
    expect(within(tokenDialog).getByRole('button', { name: 'Pedir token para desinstalar' })).toBeInTheDocument();
  });
});
