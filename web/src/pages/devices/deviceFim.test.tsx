import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { FimEvent, FimPage } from '../../api/fim';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { roleHint } from '../../components/RoleGate';
import { renderApp } from '../../test/render';

const WIN = deviceFixture({ os: 'windows', os_name: 'Windows Server 2022 Standard', hostname: 'srv-01' } as object);

function event(overrides: Partial<FimEvent>): FimEvent {
  return {
    event_id: 'e'.repeat(64),
    observed_at: '2026-10-31T10:00:00Z',
    received_at: '2026-10-31T10:00:05Z',
    record_id: 'r1',
    change: 'file_modify',
    target_kind: 'file',
    path: 'C:\\inetpub\\wwwroot\\web.config',
    old_path: '',
    value_name: '',
    size: 2048,
    sha256: 'ab'.repeat(32),
    hash_state: 'computed',
    hash_skip_reason: '',
    security_changed: false,
    attributes: '',
    usn_reasons: '',
    value_type: '',
    value_size: 0,
    value_existed: '',
    value_redacted: false,
    source: 'usn',
    attribution: 'none',
    attribution_note: 'usn_has_no_process',
    pid: 0,
    process: '',
    user: '',
    user_sid: '',
    rule: 'C:\\inetpub\\wwwroot',
    rule_origin: 'policy',
    alert: true,
    count: 0,
    volume: 'C:',
    file_id: '',
    usn: '',
    observed_ns: 0,
    ...overrides,
  };
}

function page(overrides: Partial<FimPage> = {}): FimPage {
  return {
    items: [
      event({}),
      event({
        event_id: 'f'.repeat(64),
        change: 'reg_value_set',
        target_kind: 'registry_value',
        path: 'HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run',
        value_name: 'Updater',
        value_type: 'REG_SZ',
        value_size: 40,
        value_existed: 'false',
        sha256: '',
        size: 0,
        hash_state: 'not_applicable',
        alert: false,
        source: 'registry_notify',
        attribution: 'kernel',
        attribution_note: '',
        pid: 4242,
        process: 'C:\\Temp\\evil.exe',
        user: 'CORP\\bob',
      }),
    ],
    next_cursor: 'c2',
    state: {
      state: 'degraded',
      applicable: 'true',
      enabled: 'true',
      sources: 'usn,registry',
      volumes: '2',
      fileRules: '40',
      registryRules: '60',
      recorded: '12',
      uploaded: '10',
      pending: '2',
      lastError: 'registry_watch_failed',
      deadWatches: '1',
      hashSkipped: '7',
      uploadPaused: '13',
    },
    is_server: true,
    changes: ['file_modify', 'reg_value_set'],
    ...overrides,
  };
}

describe('Dispositivo: integridade de arquivos (FIM)', () => {
  it('shows the agent FIM state, the records with honest attribution, filters and paging', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, WIN)],
      ['GET', '/api/devices/d1/fim', (call) => json(200, call.query.get('cursor') ? page({ items: [], next_cursor: null }) : page())],
    ]);
    renderApp('/devices/d1?tab=integrity');
    expect(await screen.findByText('C:\\inetpub\\wwwroot\\web.config')).toBeInTheDocument();
    expect(screen.getByText('Degradado')).toBeInTheDocument();
    expect(screen.getByText('registry_watch_failed')).toBeInTheDocument();
    expect(screen.getByText('Diário USN do NTFS, Notificações do registro')).toBeInTheDocument();
    expect(screen.getByText(/Sem atribuição \(o diário USN não informa o processo\)/)).toBeInTheDocument();
    expect(screen.getByText('C:\\Temp\\evil.exe')).toBeInTheDocument();
    expect(screen.getByText('CORP\\bob')).toBeInTheDocument();
    const row = screen.getByText('C:\\inetpub\\wwwroot\\web.config').closest('tr') as HTMLElement;
    expect(within(row).getByText('alerta')).toBeInTheDocument();
    expect(within(row).getByText('Arquivo modificado')).toBeInTheDocument();
    expect(screen.getByText('0 / 1 / 0')).toBeInTheDocument();
    expect(screen.getByText('Envios adiados (fila do agente protegida)')).toBeInTheDocument();
    expect(screen.getByText('13')).toBeInTheDocument();
    expect(screen.getByText('valor novo', { exact: false })).toBeInTheDocument();
    expect(screen.queryByText(/SHA-256 do valor/)).toBeNull();

    await user.type(screen.getByLabelText('Caminho contém'), 'wwwroot');
    await user.click(screen.getByRole('button', { name: 'Filtrar' }));
    await user.selectOptions(screen.getByLabelText('Tipo de mudança'), 'reg_value_set');
    await user.click(screen.getByLabelText('Só alertas'));
    const last = mock.to('GET', '/api/devices/d1/fim').at(-1);
    expect(last?.query.get('path')).toBe('wwwroot');
    expect(last?.query.get('change')).toBe('reg_value_set');
    expect(last?.query.get('alerts')).toBe('true');
    expect(last?.query.get('from')).toBeTruthy();

    await user.click(await screen.findByRole('button', { name: 'Próxima' }));
    expect(mock.to('GET', '/api/devices/d1/fim').at(-1)?.query.get('cursor')).toBe('c2');
  });

  it('explains a skipped hash and the new attribution notes', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, WIN)],
      [
        'GET',
        '/api/devices/d1/fim',
        () =>
          json(
            200,
            page({
              items: [
                event({ sha256: '', hash_state: 'skipped', hash_skip_reason: 'backlog', attribution_note: 'rate_limited_recheck' }),
              ],
            }),
          ),
      ],
    ]);
    renderApp('/devices/d1?tab=integrity');
    expect(await screen.findByText('hash pulado (agente atrasado)')).toBeInTheDocument();
    expect(screen.getByText(/Sem atribuição \(mudança reconferida depois do limite de taxa\)/)).toBeInTheDocument();
  });

  it('is offered on Windows devices only and asks for the analyst role', async () => {
    const mock = installFetch([...sessionRoutes('viewer'), ['GET', '/api/devices/d1', () => json(200, WIN)]]);
    renderApp('/devices/d1?tab=integrity');
    expect(await screen.findByRole('link', { name: 'Integridade (FIM)' })).toHaveAttribute('aria-current', 'page');
    expect(screen.getByRole('heading', { name: 'Integridade de arquivos (FIM)' })).toBeInTheDocument();
    expect(screen.getAllByText(roleHint('analyst')).length).toBeGreaterThan(0);
    expect(mock.to('GET', '/api/devices/d1/fim')).toHaveLength(0);
  });

  it('a Linux device has no FIM tab', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/devices/d1', () => json(200, deviceFixture({ os: 'linux' } as object))]]);
    // FIM lives under Proteção on Windows Server only: a Linux host has no such part
    renderApp('/devices/d1?tab=controls');
    const parts = await screen.findByRole('navigation', { name: 'Partes de Proteção' });
    expect(within(parts).getByRole('link', { name: 'Políticas em vigor' })).toBeInTheDocument();
    expect(within(parts).queryByRole('link', { name: 'Integridade (FIM)' })).toBeNull();
  });
});
