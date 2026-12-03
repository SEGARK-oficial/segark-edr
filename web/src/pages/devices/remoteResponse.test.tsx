import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { buildPayload, deleteNeedsSha256, remotePathError } from './ActionLauncher';

const BASE = {
  isolationExpiry: '',
  sql: '',
  queryId: '',
  scanName: '',
  scanPaths: '',
  clearAll: false,
  correlationId: '',
  quarantineId: '',
  commands: '',
  reason: '',
};

const SHA = 'ab'.repeat(32);

function files(items: unknown[]) {
  return json(200, { items, total: items.length, limit: 20, offset: 0 });
}

const STORED = {
  id: 'f1',
  device_id: 'd1',
  action_id: 'a9',
  kind: 'UploadFile',
  label: '/tmp/evil.bin',
  state: 'stored',
  created_at: '2026-11-01T12:00:00Z',
  expires_at: '2026-11-01T12:15:00Z',
  stored_at: '2026-11-01T12:01:00Z',
  size_bytes: 2048,
  max_bytes: 67108864,
  sha256: SHA,
  agent_sha256: SHA,
  verified: true,
  failure: null,
  filename: 'UploadFile-f1.bin',
};

function routes(extra: Route[] = []): Route[] {
  const device = deviceFixture();
  return [
    ['GET', `/api/devices/${device.id}`, () => json(200, device)],
    ['GET', '/api/actions', () => json(200, { items: [], total: 0 })],
    ['GET', `/api/devices/${device.id}/maintenance-tokens`, () => json(200, { items: [] })],
    ...extra,
  ];
}

describe('Resposta remota: payloads (contrato resposta-remota.md)', () => {
  it('KillProcess sends pid + startTime, optional bootId and tree, and dryRun when simulating', () => {
    expect(buildPayload('kill', { ...BASE, pid: '4242', startTime: '987654', dryRun: true })).toEqual({
      payload: { pid: 4242, startTime: 987654, dryRun: true },
    });
    expect(
      buildPayload('kill', {
        ...BASE,
        pid: '4242',
        startTime: '987654',
        tree: true,
        dryRun: false,
        bootId: '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0',
      }),
    ).toEqual({ payload: { pid: 4242, startTime: 987654, tree: true, bootId: '0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0' } });
    for (const bad of [
      { pid: '1', startTime: '9' },
      { pid: 'x', startTime: '9' },
      { pid: '42', startTime: '0' },
      { pid: '42', startTime: '' },
      { pid: '42', startTime: '9', bootId: 'NAO-UUID' },
    ]) {
      expect(buildPayload('kill', { ...BASE, ...bad })).toHaveProperty('error');
    }
  });

  it('DeleteFile mirrors the agent: sha256 outside /tmp, /var/tmp and /home, always inside .ssh', () => {
    expect(deleteNeedsSha256('/tmp/evil')).toBe(false);
    expect(deleteNeedsSha256('/tmp//./evil')).toBe(false);
    expect(deleteNeedsSha256('/home/u/Downloads/x')).toBe(false);
    expect(deleteNeedsSha256('/home/u/.ssh/authorized_keys')).toBe(true);
    expect(deleteNeedsSha256('/root/.ssh/authorized_keys')).toBe(true);
    expect(deleteNeedsSha256('/var/lib/dpkg/status')).toBe(true);
    expect(buildPayload('delete', { ...BASE, path: '/tmp/evil', dryRun: true })).toEqual({
      payload: { path: '/tmp/evil', dryRun: true },
    });
    expect(buildPayload('delete', { ...BASE, path: '/var/log/syslog' })).toHaveProperty('error');
    expect(buildPayload('delete', { ...BASE, path: '/usr/bin/evil', sha256: SHA.toUpperCase() })).toEqual({
      payload: { path: '/usr/bin/evil', sha256: SHA },
    });
    expect(buildPayload('delete', { ...BASE, path: '/tmp/../etc/passwd', sha256: SHA })).toHaveProperty('error');
    expect(buildPayload('delete', { ...BASE, path: 'relativo', sha256: SHA })).toHaveProperty('error');
    expect(remotePathError('/a\nb')).not.toBeNull();
  });

  it('uploads never carry a URL: the platform mints the single-use one', () => {
    expect(buildPayload('upload', { ...BASE, path: '/tmp/x', maxSizeMb: '2' })).toEqual({
      payload: { sourcePath: '/tmp/x', maxSizeBytes: 2 * 1024 * 1024 },
    });
    expect(buildPayload('uploadfolder', { ...BASE, path: '/home/u/.config' })).toEqual({
      payload: { folderPath: '/home/u/.config' },
    });
    expect(buildPayload('upload', { ...BASE, path: '/tmp/x', maxSizeMb: '0' })).toHaveProperty('error');
    expect(buildPayload('safestore', { ...BASE, guid: 'q-1', justification: 'IR-77' })).toEqual({
      payload: { guid: 'q-1', authorizeExport: true, justification: 'IR-77' },
    });
    expect(buildPayload('safestore', { ...BASE, guid: 'q-1' })).toHaveProperty('error');
    expect(buildPayload('diagnostics', { ...BASE, diagReason: 'suporte' })).toEqual({ payload: { reason: 'suporte' } });
    expect(buildPayload('diagnostics', BASE)).toEqual({ payload: {} });
  });
});

describe('Resposta remota: console', () => {
  it('stages the selected file before requesting delivery and sends only its id and destination', async () => {
    const user = userEvent.setup();
    const file = new File(['attachment'], 'triage.txt', { type: 'text/plain' });
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ...routes([
        ['GET', '/api/collected-files', () => files([])],
        ['POST', '/api/devices/d1/staged-files', () => json(201, { id: 'staged-1' })],
        ['POST', '/api/devices/d1/actions', () => json(201, { id: 'delivery-1', state: 'queued', result: {} })],
      ]),
    ]);
    renderApp('/devices/d1');
    await user.click(await screen.findByText('Ações do dispositivo', { exact: true }));
    await user.click(screen.getByRole('button', { name: 'Outras ações' }));
    const form = await screen.findByRole('form', { name: 'Executar ação no dispositivo' });
    await user.selectOptions(within(form).getByLabelText('Ação'), 'download');
    await user.upload(within(form).getByLabelText('Arquivo para entregar'), file);
    await user.type(within(form).getByLabelText('Caminho de destino'), '/tmp/triage.txt');
    await user.type(within(form).getByLabelText('Motivo (fica na auditoria)'), 'IR-77 diagnóstico');
    expect((within(form).getByLabelText('Arquivo para entregar') as HTMLInputElement).files?.[0]).toBe(file);
    fireEvent.submit(form);
    await screen.findByRole('link', { name: 'Acompanhar a ação' });
    const upload = mock.to('POST', '/api/devices/d1/staged-files')[0];
    expect(upload.query.get('filename')).toBe('triage.txt');
    expect(upload.body).toBe(file);
    expect(upload.headers.get('content-type')).toBe('application/octet-stream');
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'CORE', kind: 'DownloadFile', payload: { stagedFileId: 'staged-1', destinationPath: '/tmp/triage.txt' }, reason: 'IR-77 diagnóstico',
    });
  }, 20_000);

  it('a responder simulates a kill first (dryRun on by default) and the request has no four eyes', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ...routes([
        ['GET', '/api/collected-files', () => files([])],
        ['POST', '/api/devices/d1/actions', () => json(201, { id: 'a1', state: 'queued', result: {} })],
      ]),
    ]);
    renderApp('/devices/d1');
    await user.click(await screen.findByText('Ações do dispositivo', { exact: true }));
    await user.click(screen.getByRole('button', { name: 'Outras ações' }));
    const form = await screen.findByRole('form', { name: 'Executar ação no dispositivo' });
    const select = within(form).getByLabelText('Ação');
    expect(within(select).getByRole('option', { name: /Entregar arquivo ao host/ })).toBeEnabled();
    expect(within(select).queryByRole('option', { name: /Encerrar processo.*quatro olhos/ })).not.toBeInTheDocument();
    await user.selectOptions(select, 'kill');
    expect(within(form).getByText(/Simulação \(dryRun\)/)).toBeInTheDocument();
    await user.type(within(form).getByLabelText('PID'), '4242');
    await user.type(within(form).getByLabelText('startTime'), '987654');
    await user.type(within(form).getByLabelText('Motivo (fica na auditoria)'), 'IR-77 contenção');
    await user.click(within(form).getByRole('button', { name: 'Simular' }));
    await screen.findByRole('link', { name: 'Acompanhar a ação' });
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'CORE',
      kind: 'KillProcess',
      payload: { pid: 4242, startTime: 987654, dryRun: true },
      reason: 'IR-77 contenção',
    });
  }, 20_000);

  it('a kill without the simulation is sent only after the operator ticks what will happen', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ...routes([
        ['GET', '/api/collected-files', () => files([])],
        ['POST', '/api/devices/d1/actions', () => json(201, { id: 'a1', state: 'queued', result: {} })],
      ]),
    ]);
    renderApp('/devices/d1');
    await user.click(await screen.findByText('Ações do dispositivo', { exact: true }));
    await user.click(screen.getByRole('button', { name: 'Outras ações' }));
    const form = await screen.findByRole('form', { name: 'Executar ação no dispositivo' });
    await user.selectOptions(within(form).getByLabelText('Ação'), 'kill');
    await user.type(within(form).getByLabelText('PID'), '4242');
    await user.type(within(form).getByLabelText('startTime'), '987654');
    await user.type(within(form).getByLabelText('Motivo (fica na auditoria)'), 'IR-77 contenção');
    await user.click(within(form).getByLabelText(/Simular primeiro/));
    // The button now says what it does; without the tick nothing is sent.
    await user.click(within(form).getByRole('button', { name: 'Encerrar processo' }));
    expect(await within(form).findByText(/Marque a confirmação/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(0);
    await user.click(within(form).getByLabelText(/Entendo que o processo será encerrado de verdade/));
    await user.click(within(form).getByRole('button', { name: 'Encerrar processo' }));
    await screen.findByRole('link', { name: 'Acompanhar a ação' });
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toMatchObject({ kind: 'KillProcess', payload: { pid: 4242, startTime: 987654 } });
    expect((mock.to('POST', '/api/devices/d1/actions')[0].body as { payload: Record<string, unknown> }).payload.dryRun).toBeUndefined();
  }, 20_000);

  it('analysts see the files list without download permission or remote controls', async () => {
    installFetch([...sessionRoutes('analyst'), ...routes([['GET', '/api/collected-files', () => files([STORED])]])]);
    renderApp('/devices/d1?tab=files');
    expect(await screen.findByText('/tmp/evil.bin')).toBeInTheDocument();
    expect(screen.queryByText('Ações do dispositivo')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Baixar UploadFile-f1.bin/ })).not.toBeInTheDocument();
  }, 20_000);

  it('lists the collected files with their integrity and downloads through the authenticated API', async () => {
    const user = userEvent.setup();
    const createObjectURL = vi.fn(() => 'blob:https://console.test/collected');
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ...routes([
        [
          'GET',
          '/api/collected-files',
          () =>
            files([
              STORED,
              { ...STORED, id: 'f2', state: 'stored', agent_sha256: 'cd'.repeat(32), verified: false, label: '/tmp/y', filename: 'UploadFile-f2.bin' },
              { ...STORED, id: 'f3', state: 'pending', size_bytes: null, sha256: null, agent_sha256: null, verified: false, label: '/tmp/z', filename: 'UploadFile-f3.bin' },
            ]),
        ],
        [
          'GET',
          '/api/collected-files/f1/content',
          () =>
            new Response(new Uint8Array([1, 2, 3]), {
              status: 200,
              headers: { 'content-disposition': 'attachment; filename="UploadFile-f1.bin"' },
            }),
        ],
      ]),
    ]);
    renderApp('/devices/d1?tab=files');
    const card = await screen.findByRole('region', { name: 'Arquivos coletados' });
    expect(await within(card).findByText('SHA-256 conferido')).toBeInTheDocument();
    expect(within(card).getByText('SHA-256 diferente do agente')).toBeInTheDocument();
    expect(within(card).getByText('Aguardando o agente')).toBeInTheDocument();
    expect(mock.to('GET', '/api/collected-files')[0].query.get('device_id')).toBe('d1');
    const buttons = within(card).getAllByRole('button', { name: /Baixar/ });
    expect(buttons).toHaveLength(2);
    await user.click(within(card).getByRole('button', { name: 'Baixar UploadFile-f1.bin' }));
    expect(mock.to('GET', '/api/collected-files/f1/content')).toHaveLength(1);
    await waitFor(() => expect(click).toHaveBeenCalledTimes(1));
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    click.mockRestore();
  }, 20_000);
});


describe('Windows response precision and payloads', () => {
  it('preserves FILETIME as text and makes destructive intent explicit', () => {
    expect(buildPayload('kill', { ...BASE, pid: '4242', startTime: '134373918314159265', dryRun: false }, 'windows')).toEqual({payload:{pid:4242,startTime:'134373918314159265',dryRun:false}});
    expect(buildPayload('delete', { ...BASE, path: 'C:\\Temp\\x.bin', sha256: 'a'.repeat(64), dryRun: true }, 'windows')).toEqual({payload:{path:'C:\\Temp\\x.bin',sha256:'a'.repeat(64),dryRun:true}});
    expect(buildPayload('kill', { ...BASE, pid: '4242', startTime: '123', tree: true }, 'windows')).toHaveProperty('error');
  });
});
