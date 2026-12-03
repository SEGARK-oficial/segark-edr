import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { DetectionException } from '../../api/detectionExceptions';
import { alertFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const RUNC = alertFixture(7, {
  title: 'Montagem suspeita de filesystem sensivel',
  policy_id: 'RULE-LINUX-CONTAINER-MOUNT',
  hostname: 'docker-01',
  summary: { pid: 812, exe: '/usr/bin/runc', target_path: '/proc/self/fd/16' },
});

const detail = (a: ReturnType<typeof alertFixture>) => ({ ...a, case_id: null, notes: [], history: [], raw: {}, context: null });

function exception(overrides: Partial<DetectionException> = {}): DetectionException {
  return {
    id: 'x1',
    name: 'runc do Docker',
    reason: 'Montagem por descritor do runc em host Docker',
    policy_id: 'RULE-LINUX-CONTAINER-MOUNT',
    process_path: '/usr/bin/runc',
    file_path: null,
    scope: 'device',
    device_id: 'd1',
    hostname: 'docker-01',
    group_name: null,
    created_by: 'u1',
    created_at: '2026-11-22T01:00:00Z',
    expires_at: '2026-12-22T01:00:00Z',
    removed_at: null,
    hits: 42,
    last_hit_at: '2026-11-22T01:30:00Z',
    source_alert_id: 'a7',
    state: 'active',
    ...overrides,
  };
}

describe('Exceções de detecção', () => {
  it('an administrator creates one from a benign detection, scoped to its device and process', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/alerts/a7', () => json(200, detail(RUNC))],
      ['GET', '/api/users', () => json(200, { items: [], total: 0 })],
      ['POST', '/api/detection-exceptions', () => json(201, exception())],
    ]);
    renderApp('/alerts/a7');
    expect(await screen.findByRole('heading', { name: 'Montagem suspeita de filesystem sensivel' })).toBeInTheDocument();
    await user.click(screen.getByText('Mais'));
    await user.click(screen.getByRole('button', { name: 'Criar exceção (falso positivo conhecido)…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Criar exceção de detecção' });
    // prefilled from the detection: the process, its device; the file left out (narrowest by default)
    expect(within(dialog).getByText('RULE-LINUX-CONTAINER-MOUNT')).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Caminho do processo')).toHaveValue('/usr/bin/runc');
    expect(within(dialog).getByLabelText('Onde vale')).toHaveDisplayValue('Este dispositivo (docker-01)');
    const create = within(dialog).getByRole('button', { name: 'Criar exceção' });
    expect(create).toBeDisabled(); // no reason yet
    await user.clear(within(dialog).getByLabelText('Caminho do processo'));
    await user.type(within(dialog).getByLabelText('Caminho do processo'), '/usr/bin/runc*');
    await user.type(within(dialog).getByLabelText(/Motivo/), 'Montagem por descritor do runc em host Docker');
    await user.click(create);
    await waitFor(() => expect(mock.to('POST', '/api/detection-exceptions')).toHaveLength(1));
    const body = mock.to('POST', '/api/detection-exceptions')[0]!.body as Record<string, unknown>;
    expect(body).toMatchObject({
      policy_id: 'RULE-LINUX-CONTAINER-MOUNT',
      process_path: '/usr/bin/runc*',
      file_path: null,
      device_id: 'd1',
      group_name: null,
      source_alert_id: 'a7',
    });
    expect(await screen.findByText(/Exceção “runc do Docker” criada/)).toBeInTheDocument();
  });

  it('never offered for the agent’s own alerts, nor to analysts; a closed detection names its exception', async () => {
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/alerts/a8', () => json(200, detail(alertFixture(8, { policy_id: 'SENSOR-STOPPING' })))],
      ['GET', '/api/users', () => json(200, { items: [], total: 0 })],
    ]);
    renderApp('/alerts/a8');
    expect(await screen.findByRole('heading', { name: 'Alerta 8' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Criar exceção/ })).not.toBeInTheDocument();
  });

  it('a detection closed on arrival says by which exception', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      [
        'GET',
        '/api/alerts/a7',
        () => json(200, detail({ ...RUNC, status: 'false_positive', summary: { ...RUNC.summary, suppressed_by: 'x1', suppressed_name: 'runc do Docker' } })),
      ],
    ]);
    renderApp('/alerts/a7');
    expect(await screen.findByText(/Encerrada ao chegar pela exceção/)).toHaveTextContent('runc do Docker');
    expect(screen.queryByRole('button', { name: /Criar exceção/ })).not.toBeInTheDocument(); // analyst
  });

  it('the page lists them with what each one closed; an administrator removes one after confirming', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/detection-exceptions', () => json(200, { items: [exception(), exception({ id: 'x2', name: 'logs de texto', scope: 'tenant', device_id: null, hostname: null, policy_id: 'SH/Base64Exec-A', process_path: null, file_path: '/var/log/*', hits: 3 })] })],
      ['DELETE', '/api/detection-exceptions/x1', () => json(200, exception({ state: 'removed' }))],
    ]);
    renderApp('/alerts/exceptions');
    const table = await screen.findByRole('table', { name: 'Exceções de detecção' });
    const rows = within(table).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('runc do Docker');
    expect(rows[1]).toHaveTextContent('processo /usr/bin/runc');
    expect(rows[1]).toHaveTextContent('42');
    expect(rows[2]).toHaveTextContent('arquivo /var/log/*');
    expect(rows[2]).toHaveTextContent('Toda a organização');
    await user.click(within(rows[1]!).getByRole('button', { name: 'Remover' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remover exceção' }));
    await waitFor(() => expect(mock.to('DELETE', '/api/detection-exceptions/x1')).toHaveLength(1));
  });
});
