import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { RecoveryKey } from '../../api/hostControls';
import { deviceFixture } from '../../test/fixtures';
import { apiError, installFetch, json, sequence, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';

const STATUS = {
  agentVersion: '2.0.0',
  deviceControl: {
    rev: 'r9',
    mode: 'enforce',
    running: true,
    blocked: 2,
    readOnly: 1,
    errors: 0,
    layer: 'pnp',
    policyVersion: 2,
    stale: false,
    enforceable: 'removable_storage,optical',
    updatedAt: '2026-12-08T10:00:00Z',
  },
  firewallPolicy: {
    state: 'applied',
    mode: 'audit',
    rev: 'r7',
    applied: 12,
    unsupported: 1,
    unsupportedRules: 'app',
    conflicts: 0,
    wouldBlock: 43,
    hits: [
      { rule: 'smb', packets: 3 },
      { rule: 'default:out', packets: 40 },
    ],
  },
  diskEncryption: {
    rev: 'r3',
    mode: 'enforce',
    tpm: 'ready',
    managedBy: 'none',
    state: 'protected',
    volumes: [
      {
        id: '{os-guid}',
        mount: 'C:',
        kind: 'os',
        protection: 'on',
        conversion: 'fully_encrypted',
        percent: 100,
        recoveryKeyIds: '{p1},{p2}',
        escrowed: true,
      },
      {
        id: '{data-guid}',
        mount: 'D:',
        kind: 'fixed',
        protection: 'off',
        conversion: 'encryption_in_progress',
        percent: 37,
        recoveryKeyIds: '{p3}',
        escrowed: false,
      },
    ],
    volumesTruncated: true,
  },
};

const WIN = deviceFixture({ os: 'windows', os_name: 'Windows 11 Pro', hostname: 'pc-01', status: STATUS } as object);

const KEYS: RecoveryKey[] = [
  {
    id: 'k1',
    volume_id: '{os-guid}',
    mount: 'C:',
    protector_id: '{1A2B3C4D-0000-1111-2222-333344445555}',
    key_id: '1A2B3C4D',
    created_at: '2026-12-01T10:00:00Z',
    escrowed_at: '2026-12-01T10:00:00Z',
    state: 'active',
    superseded_at: null,
    revealed_at: null,
    revealed_by: null,
  },
  {
    id: 'k0',
    volume_id: '{os-guid}',
    mount: 'C:',
    protector_id: '{99999999-0000-1111-2222-333344445555}',
    key_id: '99999999',
    created_at: '2026-11-01T10:00:00Z',
    escrowed_at: '2026-11-01T10:00:00Z',
    state: 'superseded',
    superseded_at: '2026-11-21T10:00:00Z',
    revealed_at: '2026-11-20T10:00:00Z',
    revealed_by: { id: 'u2', username: 'bruno' },
  },
];

describe('Controles do host (aba do dispositivo)', () => {
  it('shows the three sections from the status snapshot, top hits and volumes, for a viewer without recovery keys', async () => {
    installFetch([...sessionRoutes('viewer'), ['GET', '/api/devices/d1', () => json(200, WIN)]]);
    renderApp('/devices/d1?tab=controls');
    expect(await screen.findByRole('tab', { name: 'Proteção', selected: true })).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Controles do host' })).toHaveAttribute('aria-current', 'page');
    const usb = screen.getByRole('heading', { name: 'USB e periféricos' }).closest('section')!;
    expect(within(usb).getByText('Imposição')).toBeInTheDocument();
    expect(within(usb).getByText('Plug and Play (desabilita o dispositivo)')).toBeInTheDocument();
    expect(within(usb).getByText(/Armazenamento removível .*; Mídia óptica e disquete/)).toBeInTheDocument();

    const fw = screen.getByRole('heading', { name: 'Firewall' }).closest('section')!;
    expect(within(fw).getByText('Aplicada')).toBeInTheDocument();
    expect(within(fw).getByText('Pacotes que seriam bloqueados').nextSibling).toHaveTextContent('43');
    const hits = within(fw).getByRole('table', { name: 'Regras com mais pacotes' });
    const rows = within(hits).getAllByRole('row');
    expect(rows[1]).toHaveTextContent('Padrão de saída40');
    expect(rows[2]).toHaveTextContent('smb3');

    const disk = screen.getByRole('heading', { name: 'Criptografia de disco' }).closest('section')!;
    const volumes = within(disk).getByRole('table', { name: 'Volumes lista truncada' });
    const [, c, d] = within(volumes).getAllByRole('row');
    expect(c).toHaveTextContent('C:');
    expect(c).toHaveTextContent('Cifrado (100%)');
    expect(c).toHaveTextContent('Sim');
    expect(c.lastElementChild).toHaveTextContent('2');
    expect(d).toHaveTextContent('Cifrando (37%)');
    expect(d).toHaveTextContent('Não');
    expect(within(disk).getByRole('alert')).toHaveTextContent(/Senha de recuperação sem guarda confirmada em D:/);

    // viewer: no recovery passwords at all
    expect(screen.queryByRole('heading', { name: 'Senhas de recuperação (BitLocker)' })).toBeNull();
  });

  it('says "não relatado" for a missing key and warns about a stale service, a refused policy and a firewall error', async () => {
    const status = {
      deviceControl: { rev: 'r9', mode: 'enforce', running: 'false', stale: 'true', tamper: 'service_not_running', policyError: 'unknown field' },
      firewallPolicy: { state: 'error', mode: 'enforce', lastError: 'nft -f failed', conflicts: 'gpo' },
    };
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, deviceFixture({ status } as object))],
    ]);
    renderApp('/devices/d1?tab=controls');
    const usb = (await screen.findByRole('heading', { name: 'USB e periféricos' })).closest('section')!;
    expect(within(usb).getByText('Adulteração ou serviço parado')).toBeInTheDocument();
    const alert = within(usb).getByRole('alert');
    expect(alert).toHaveTextContent('Estado desatualizado: o serviço do agente não está rodando');
    expect(alert).toHaveTextContent('Política recusada pelo agente (a anterior continua): unknown field');
    const fw = screen.getByRole('heading', { name: 'Firewall' }).closest('section')!;
    expect(within(fw).getByText('Com erro')).toBeInTheDocument();
    expect(within(fw).getByRole('alert')).toHaveTextContent('Erro no firewall: nft -f failed');
    expect(within(fw).getByRole('alert')).toHaveTextContent('Conflitos com outra configuração do firewall nativo: gpo.');
    const disk = screen.getByRole('heading', { name: 'Criptografia de disco' }).closest('section')!;
    expect(within(disk).getByText('Não relatado')).toBeInTheDocument();
  });

  it('lists the recovery passwords for a responder, without the reveal action', async () => {
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/devices/d1', () => json(200, WIN)],
      ['GET', '/api/devices/d1/recovery-keys', () => json(200, KEYS)],
    ]);
    renderApp('/devices/d1?tab=controls');
    const card = (await screen.findByRole('heading', { name: 'Senhas de recuperação (BitLocker)' })).closest('section')!;
    const rows = await within(card).findAllByRole('row');
    expect(rows[1]).toHaveTextContent('1A2B3C4D');
    expect(rows[1]).toHaveTextContent('Ativa');
    expect(rows[2]).toHaveTextContent('Substituída');
    expect(rows[2]).toHaveTextContent('por bruno');
    expect(within(card).queryByRole('button', { name: /Revelar/ })).toBeNull();
    expect(within(card).getByText(/Só administradores revelam a senha/)).toBeInTheDocument();
    expect(mock.to('POST', /reveal/)).toHaveLength(0);
  });

  it('admin reveals once with reason and MFA code; MFA and rate-limit errors are explained', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/devices/d1', () => json(200, WIN)],
      ['GET', '/api/devices/d1/recovery-keys', () => json(200, { items: KEYS })],
      [
        'POST',
        '/api/devices/d1/recovery-keys/k1/reveal',
        sequence(
          () => apiError(403, 'mfa_invalid'),
          () => json(429, { error: { code: 'too_many_attempts', message: 'wait' } }, { 'retry-after': '120' }),
          () =>
            json(
              200,
              { recovery_password: '111111-222222-333333-444444-555555-666666-777777-888888', rotation_action_id: 'act-9' },
              { 'cache-control': 'no-store' },
            ),
        ),
      ],
    ]);
    renderApp('/devices/d1?tab=controls');
    const card = (await screen.findByRole('heading', { name: 'Senhas de recuperação (BitLocker)' })).closest('section')!;
    await user.click(await within(card).findByRole('button', { name: 'Revelar a senha de C: (ID 1A2B3C4D)' }));
    const dialog = screen.getByRole('dialog', { name: 'Revelar senha de recuperação' });
    const submit = within(dialog).getByRole('button', { name: 'Revelar' });
    expect(submit).toBeDisabled();
    await user.type(within(dialog).getByLabelText(/Motivo/), 'chamado 4521');
    await user.type(within(dialog).getByLabelText(/Código do autenticador/), '123456');
    await user.click(submit);
    expect(await within(dialog).findByText(/Código do autenticador inválido ou já usado/)).toBeInTheDocument();
    // the code is cleared after a failure: a used code is never sent again
    expect(within(dialog).getByLabelText(/Código do autenticador/)).toHaveValue('');
    await user.type(within(dialog).getByLabelText(/Código do autenticador/), '234567');
    await user.click(submit);
    expect(await within(dialog).findByText(/a revelação está bloqueada por 2 minutos/)).toBeInTheDocument();
    await user.type(within(dialog).getByLabelText(/Código do autenticador/), '345678');
    await user.click(submit);

    const shown = await screen.findByRole('dialog', { name: 'Senha de recuperação revelada' });
    expect(within(shown).getByRole('textbox', { name: 'Senha de recuperação de C: em pc-01' })).toHaveValue(
      '111111-222222-333333-444444-555555-666666-777777-888888',
    );
    expect(within(shown).getByText(/Exibido uma única vez/)).toBeInTheDocument();
    expect(within(shown).getByRole('note')).toHaveTextContent(/exposta/);
    expect(within(shown).getByRole('note')).toHaveTextContent(/A troca foi pedida ao agente \(ação RotateRecoveryKey/);
    expect(within(shown).getByText('1A2B3C4D')).toBeInTheDocument();
    const calls = mock.to('POST', '/api/devices/d1/recovery-keys/k1/reveal');
    expect(calls.map((c) => c.body)).toEqual([
      { reason: 'chamado 4521', code: '123456' },
      { reason: 'chamado 4521', code: '234567' },
      { reason: 'chamado 4521', code: '345678' },
    ]);
    // the list is reloaded (the key is now "revealed"); dismissing drops the secret
    expect(mock.to('GET', '/api/devices/d1/recovery-keys').length).toBeGreaterThanOrEqual(2);
    await user.click(within(shown).getByRole('button', { name: 'Já guardei, ocultar' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(screen.queryByDisplayValue(/111111-222222/)).toBeNull();
  });

  it.each([
    [apiError(403, 'mfa_required'), /precisa do segundo fator \(MFA\) ativo/],
    [apiError(503, 'recovery_keys_unavailable'), /OPENEDR_RECOVERY_KEK/],
    [apiError(400, 'invalid_payload'), /Confira o motivo/],
  ])('explains a refused reveal (%#)', async (response, text) => {
    const user = userEvent.setup();
    installFetch([
      ...sessionRoutes('admin'),
      ['GET', '/api/devices/d1', () => json(200, WIN)],
      ['GET', '/api/devices/d1/recovery-keys', () => json(200, KEYS)],
      ['POST', '/api/devices/d1/recovery-keys/k1/reveal', () => response.clone()],
    ]);
    renderApp('/devices/d1?tab=controls');
    await user.click(await screen.findByRole('button', { name: 'Revelar a senha de C: (ID 1A2B3C4D)' }));
    const dialog = screen.getByRole('dialog', { name: 'Revelar senha de recuperação' });
    await user.type(within(dialog).getByLabelText(/Motivo/), 'chamado 4521');
    await user.type(within(dialog).getByLabelText(/Código do autenticador/), '123456');
    await user.click(within(dialog).getByRole('button', { name: 'Revelar' }));
    expect(await within(dialog).findByText(text)).toBeInTheDocument();
  });

  it('searches the whole tenant by the key ID of the recovery screen', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/devices/d1', () => json(200, WIN)],
      ['GET', '/api/devices/d1/recovery-keys', () => json(200, KEYS)],
      [
        'GET',
        '/api/recovery-keys',
        () => json(200, [{ ...KEYS[0], id: 'k7', device_id: 'd7', device_hostname: 'notebook-07', mount: 'C:' }]),
      ],
    ]);
    // The device card points to the tenant-wide search, which lives in "Criptografia".
    const { router } = renderApp('/devices/d1?tab=controls');
    await user.click(await screen.findByRole('link', { name: 'Buscar uma senha pela ID da chave em todos os dispositivos' }));
    expect(`${router.state.location.pathname}${router.state.location.search}`).toBe('/encryption?tab=keys');
    const form = await screen.findByRole('form', { name: 'Buscar senha pela ID da chave' });
    const search = within(form).getByRole('button', { name: 'Buscar' });
    await user.type(within(form).getByLabelText(/ID da chave/), '1a2b');
    expect(search).toBeDisabled();
    await user.type(within(form).getByLabelText(/ID da chave/), '3c4d');
    await user.click(search);
    const link = await screen.findByRole('link', { name: 'notebook-07' });
    expect(link).toHaveAttribute('href', '/devices/d7?tab=controls');
    expect(mock.to('GET', '/api/recovery-keys')[0].query.get('key_id')).toBe('1A2B3C4D');
  });
});

describe('Horários numéricos do status (segundos Unix)', () => {
  it('Windows Server sem o recurso BitLocker: explica a ausência em vez de mostrar o HRESULT do agente antigo como erro', async () => {
    const status = {
      diskEncryption: {
        mode: 'enforce',
        state: 'not_supported',
        capability: 'server_feature_missing',
        compliant: 'false',
        error: 'BitLocker indisponível: IWbemLocator::ConnectServer: 0x8004100e',
      },
    };
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, deviceFixture({ status } as object))],
    ]);
    renderApp('/devices/d1?tab=controls');
    const disk = (await screen.findByRole('heading', { name: 'Criptografia de disco' })).closest('section')!;
    expect(disk).toHaveTextContent('BitLocker não instalado neste Windows Server');
    expect(disk).not.toHaveTextContent('0x8004100e');
    expect(disk).not.toHaveTextContent('Erro:');
  });

  it('when() devolve segundos, como o <Time> espera (antes: ×1000, ano perto de 58000)', async () => {
    const { when } = await import('../../api/hostControls');
    expect(when(1765000000)).toBe(1765000000);
    expect(when('1765000000')).toBe(1765000000);
    expect(when(0)).toBeNull();
    expect(when('2026-12-10T12:00:00Z')).toBe('2026-12-10T12:00:00Z');
    expect(when(undefined)).toBeNull();
  });

  it('o card do firewall mostra a data certa de um updatedAt numérico', async () => {
    const { render } = await import('@testing-library/react');
    const { FirewallSection } = await import('./DeviceHostControlsTab');
    render(<FirewallSection status={{ state: 'applied', mode: 'enforce', rev: 'r7', updatedAt: 1765000000 }} />);
    const time = document.querySelector('time');
    expect(time).not.toBeNull();
    expect(time!.getAttribute('datetime')).toBe(new Date(1765000000 * 1000).toISOString());
    expect(document.body.textContent ?? '').not.toMatch(/5\d{4}/);
  });
});

describe('Criptografia de disco: configuração de boot (agente criptografia-disco.md §3.3.1)', () => {
  it('RF-DC01: o volume do sistema segurado pela BCD diz o porquê em palavras e o que o agente leu', async () => {
    const status = {
      diskEncryption: {
        mode: 'enforce',
        state: 'unprotected',
        capability: 'available',
        compliant: false,
        error: '',
        volumes: [
          {
            id: '{27ea7e35-cbcd-468d-825b-c95820b3621d}',
            mount: 'C:',
            kind: 'os',
            protection: 'off',
            conversion: 'fully_decrypted',
            percent: 0,
            reason: 'boot_config_unknown',
            blocked: 'boot_config_unknown',
            escrowed: false,
            recoveryKeyIds: '',
            bootDetail: 'leitura da BCD falhou: OpenStore: 0x80041006',
          },
        ],
      },
    };
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, deviceFixture({ status } as object))],
    ]);
    renderApp('/devices/d1?tab=controls');
    const disk = (await screen.findByRole('heading', { name: 'Criptografia de disco' })).closest('section')!;
    const why = 'Configuração de boot não confirmada: o agente não armou por segurança';
    expect(disk).toHaveTextContent(`Volume do sistema C: não cifrado: ${why}. Leitura do agente: leitura da BCD falhou: OpenStore: 0x80041006`);
    const row = within(disk).getByText('{27ea7e35-cbcd-468d-825b-c95820b3621d}').closest('tr') as HTMLElement;
    expect(within(row).getByText(why)).toBeInTheDocument();
    expect(disk).not.toHaveTextContent('boot_config_unknown');
  });
});
