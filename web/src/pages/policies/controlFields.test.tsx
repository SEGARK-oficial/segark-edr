import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { PolicyDetail } from '../../api/policies';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { detail, typesFixture, version } from '../../test/policyFixtures';
import { renderApp } from '../../test/render';
import { checkDeviceException, checkFirewallRule, checkPort, v2Features } from './controlContent';

function routes(policy: PolicyDetail, extra: Route[] = []): Route[] {
  return [
    ['GET', `/api/policies/${policy.id}`, () => json(200, policy)],
    ['GET', '/api/policy-types', () => json(200, typesFixture())],
    ...extra,
  ];
}

function savedContent(mock: ReturnType<typeof installFetch>, id: string): Record<string, Record<string, unknown>> {
  return (mock.to('POST', `/api/policies/${id}/versions`)[0].body as { content: Record<string, Record<string, unknown>> }).content;
}

describe('host-control checks (client pre-check; the server applies the agent parser)', () => {
  it('device exceptions follow the agent identity rules', () => {
    const ok = [
      { id: 'a', vid: '0781', access: 'allow' },
      { id: 'b', vid: '0781', pid: '5581', serial: '4C53', access: 'read_only' },
      { id: 'c', vid: '0781', pid: '5581', serial_pattern: '4C5*', access: 'allow' },
      { id: 'd', usb_class: { class: '08', subclass: '06', protocol: '50' }, access: 'block' },
      { id: 'e', bt_address: '001A7DDA7113', access: 'allow', expires_at: 1800000000 },
      { id: 'f', instance_id: 'USB\\VID_0781&PID_5581\\1', access: 'allow' },
    ];
    for (const e of ok) expect(checkDeviceException(e)).toEqual([]);
    expect(checkDeviceException({ id: 'x', vid: '781', access: 'allow' })).toContain('VID: 4 dígitos hexadecimais (ex.: 0781).');
    expect(checkDeviceException({ id: 'x', pid: '5581', access: 'allow' }).join()).toMatch(/O PID exige o VID/);
    expect(checkDeviceException({ id: 'x', vid: '0781', serial: '1', access: 'allow' }).join()).toMatch(/exige VID e PID/);
    expect(checkDeviceException({ id: 'x', vid: '0781', pid: '1111', serial_pattern: '**', access: 'allow' }).join()).toMatch(/além de \* e \?/);
    expect(checkDeviceException({ id: 'x', usb_class: { class: '03' }, access: 'allow' }).join()).toMatch(/HID/);
    expect(checkDeviceException({ id: 'x', usb_class: { class: '08', protocol: '50' }, access: 'allow' }).join()).toMatch(/exige a subclasse/);
    expect(checkDeviceException({ id: 'x', bt_address: '00:1A', access: 'allow' }).join()).toMatch(/12 dígitos/);
    expect(checkDeviceException({ id: 'x', bt_address: '001A7DDA7113', vid: '0781', access: 'allow' }).join()).toMatch(/sozinho/);
    expect(checkDeviceException({ id: 'x', access: 'allow' }).join()).toMatch(/Identifique o dispositivo/);
    expect(checkDeviceException({ id: 'a b', vid: '0781', access: 'allow' }).join()).toMatch(/^ID:/);
    expect(checkDeviceException({ id: 'a', vid: '0781', access: 'allow' }, [{ id: 'a' }]).join()).toMatch(/repetido/);
    expect(checkDeviceException({ id: 'a', vid: '0781', access: 'read_only', categories: ['bluetooth'] }).join()).toMatch(
      /Somente leitura exige uma categoria de armazenamento/,
    );
    expect(checkDeviceException({ id: 'a', vid: '0781', access: 'audit' }).join()).toMatch(/Escolha o acesso/);
    expect(checkDeviceException({ id: 'a', vid: '0781', access: 'allow', label: 'x'.repeat(129) }).join()).toMatch(/Rótulo: até 128/);
  });

  it('firewall rules: ports, ranges, protocol, addresses and program', () => {
    expect(checkPort('443')).toBeNull();
    expect(checkPort('8000-8080')).toBeNull();
    expect(checkPort('0')).toMatch(/1 a 65535/);
    expect(checkPort('90-80')).toMatch(/invertida/);
    expect(checkPort('http')).toMatch(/inválida/);
    expect(checkFirewallRule({ id: 'r', direction: 'in', action: 'allow', protocol: 'tcp', local_ports: ['22'], remote_addresses: ['10.0.0.0/8'] })).toEqual([]);
    expect(checkFirewallRule({ id: 'r', direction: 'in', action: 'allow', local_ports: ['22'] }).join()).toMatch(/só valem com TCP ou UDP/);
    expect(checkFirewallRule({ id: 'r', direction: 'out', action: 'block', remote_addresses: ['10.0.0.0/99'] }).join()).toMatch(/Prefixo inválido/);
    expect(checkFirewallRule({ id: 'r', direction: 'out', action: 'block', program: 'C:\\App\\*.exe' }).join()).toMatch(/sem curinga/);
    expect(checkFirewallRule({ id: 'r', direction: 'out', action: 'block', program: 'app.exe' }).join()).toMatch(/caminho absoluto/);
  });

  it('lists the v2-only settings that a v1 agent loses', () => {
    const meta = typesFixture().types.find((t) => t.type === 'device_control')!;
    expect(v2Features(meta, { device_control: { defaults: { removable_storage: 'block', printer: 'allow' }, exceptions: [{ id: 'a', vid: '0781', access: 'allow' }] } })).toEqual([]);
    expect(
      v2Features(meta, {
        device_control: {
          defaults: { printer: 'block' },
          exceptions: [{ id: 'a', bt_address: '001A7DDA7113', access: 'allow' }],
          messages: { en: 'Blocked' },
          portable_read_only_fallback: 'block',
        },
      }),
    ).toEqual([
      'padrão de "Impressoras USB"',
      'exceções com endereço Bluetooth',
      'Celulares em somente leitura sem imposição',
      'mensagens por idioma',
    ]);
  });
});

describe('Política de controle de dispositivos', () => {
  it('edits category defaults, exceptions (with hints) and messages, warns about the v1 downgrade and saves', async () => {
    const user = userEvent.setup();
    const policy = detail('device_control', { id: 'pd', type: 'device_control' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [['POST', '/api/policies/pd/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/pd');
    // category × access grid: read-only only where files are stored
    await user.click(await screen.findByRole('radio', { name: 'Armazenamento removível (pendrive, disco USB, cartão SD): Somente leitura' }));
    expect(screen.queryByRole('radio', { name: 'Rádio Bluetooth: Somente leitura' })).toBeNull();
    expect(screen.queryByRole('radio', { name: /Só auditar/ })).toBeNull();
    expect(screen.queryByText(/Itens que só o agente Windows/)).toBeNull();
    await user.click(screen.getByRole('radio', { name: 'Impressoras USB: Bloquear' }));
    expect(screen.getByText(/Itens que só o agente Windows/).closest('div')).toHaveTextContent('padrão de "Impressoras USB"');

    // An exception is added in a dialog: nothing reaches the policy until "Adicionar", and only when valid.
    await user.click(screen.getByRole('button', { name: 'Adicionar exceção' }));
    let dialog = await screen.findByRole('dialog', { name: 'Nova exceção' });
    expect(within(dialog).getAllByText(/Identifique o dispositivo/).length).toBeGreaterThan(0);
    await user.type(within(dialog).getByLabelText('VID'), '78');
    expect(within(dialog).getByText('VID: 4 dígitos hexadecimais (ex.: 0781).')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Adicionar' })).toBeDisabled();
    await user.clear(within(dialog).getByLabelText('VID'));
    await user.type(within(dialog).getByLabelText('VID'), '0781');
    await user.type(within(dialog).getByLabelText('PID (opcional)'), '5581');
    await user.type(within(dialog).getByLabelText('Número de série (opcional)'), '4C53*');
    await user.click(within(dialog).getByRole('radio', { name: 'Somente leitura' }));
    await user.type(within(dialog).getByLabelText('Nome'), 'pendrives do financeiro');
    await user.click(within(dialog).getByRole('button', { name: 'Adicionar' }));
    const list = screen.getByRole('list', { name: 'Exceções por dispositivo' });
    expect(within(list).getByText('pendrives do financeiro')).toBeInTheDocument();
    expect(within(list).getByText('VID 0781 · PID 5581 · série 4C53*')).toBeInTheDocument();

    // cancelling a dialog leaves the policy as it was
    await user.click(screen.getByRole('button', { name: 'Adicionar exceção' }));
    dialog = await screen.findByRole('dialog', { name: 'Nova exceção' });
    await user.click(within(dialog).getByRole('button', { name: 'Cancelar' }));
    expect(within(list).getAllByRole('listitem')).toHaveLength(1);

    await user.click(screen.getByRole('button', { name: 'Adicionar exceção' }));
    dialog = await screen.findByRole('dialog', { name: 'Nova exceção' });
    await user.click(within(dialog).getByRole('radio', { name: 'Bluetooth' }));
    await user.type(within(dialog).getByLabelText('Endereço Bluetooth'), '00:1a:7d:da:71:13');
    await user.click(within(dialog).getByRole('checkbox', { name: /Transferência de arquivos por Bluetooth/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Adicionar' }));
    expect(within(list).getByText('Bluetooth 001A7DDA7113')).toBeInTheDocument();

    await user.type(screen.getByLabelText('Mensagem ao usuário: Português (Brasil)'), 'Dispositivo bloqueado pela TI.');
    const notice = screen.getByText(/Itens que só o agente Windows/).closest('div')!;
    expect(notice).toHaveTextContent('exceções com padrão de série');
    expect(notice).toHaveTextContent('exceções com endereço Bluetooth');
    expect(notice).toHaveTextContent('mensagens por idioma');
    expect(notice).toHaveTextContent(/mais restritivo/);

    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'usb');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    const dc = savedContent(mock, 'pd').device_control;
    expect(dc.defaults).toEqual({
      removable_storage: 'read_only',
      optical: 'allow',
      portable_devices: 'allow',
      bluetooth: 'allow',
      wireless_network: 'allow',
      printer: 'block',
    });
    expect(dc.exceptions).toEqual([
      { id: 'excecao-1', vid: '0781', pid: '5581', serial_pattern: '4C53*', access: 'read_only', label: 'pendrives do financeiro' },
      { id: 'excecao-2', access: 'allow', bt_address: '001A7DDA7113', categories: ['bluetooth_file_transfer'] },
    ]);
    expect(dc.messages).toEqual({ 'pt-BR': 'Dispositivo bloqueado pela TI.' });
  });

  it('shows the count of devices that receive the reduced version in the impact review', async () => {
    const user = userEvent.setup();
    const policy = detail('device_control', { id: 'pd', type: 'device_control' });
    installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [
        [
          'POST',
          '/api/policies/pd/impact',
          () => json(200, { devices: { total: 5, linux: 2, windows: 3, offline: 0, no_policy_chunks: 0, ransomguard_audit: 0, device_control_v1: 3 } }),
        ],
      ]),
    ]);
    renderApp('/policies/pd');
    await user.click(await screen.findByRole('radio', { name: 'Impressoras USB: Bloquear' }));
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'impressoras');
    await user.click(screen.getByRole('button', { name: 'Salvar e publicar' }));
    const review = screen.getByRole('dialog', { name: 'Revisar impacto da publicação' });
    const row = await within(review).findByText('Recebem a política sem os itens novos (agente antigo)');
    expect(row.parentElement).toHaveTextContent('3');
  });
});

describe('Política de firewall', () => {
  it('edits rules with port, range and address hints, keeps unknown keys and saves', async () => {
    const user = userEvent.setup();
    const base = detail('firewall', { id: 'pw', type: 'firewall' });
    const existing = {
      id: 'smb',
      direction: 'in',
      action: 'block',
      protocol: 'tcp',
      local_ports: ['445'],
      profiles: ['public'],
      enabled: true,
      note: 'compartilhamento',
    };
    base.versions[0].content = { firewall_rules: { v: 1, mode: 'audit', rules: [existing] } };
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(base, [['POST', '/api/policies/pw/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/pw');
    expect(await screen.findByLabelText('ID da regra 1')).toHaveValue('smb');
    await user.click(screen.getByRole('button', { name: 'Adicionar regra' }));
    await user.selectOptions(screen.getByLabelText('Sentido da regra 2'), 'out');
    await user.type(screen.getByLabelText('Portas remotas da regra 2'), '443, 9000-8000');
    expect(screen.getAllByText('Faixa invertida: 9000-8000.').length).toBeGreaterThan(0);
    expect(screen.getByRole('button', { name: 'Salvar como nova versão' })).toBeDisabled();
    await user.clear(screen.getByLabelText('Portas remotas da regra 2'));
    await user.type(screen.getByLabelText('Portas remotas da regra 2'), '443, 8000-9000');
    await user.type(screen.getByLabelText('Endereços remotos da regra 2'), '10.0.0.0/33');
    expect(screen.getAllByText(/Prefixo inválido/).length).toBeGreaterThan(0);
    await user.clear(screen.getByLabelText('Endereços remotos da regra 2'));
    await user.type(screen.getByLabelText('Endereços remotos da regra 2'), '10.0.0.0/8 192.168.1.10');
    await user.type(screen.getByLabelText('Programa da regra 2'), 'C:\\Program Files\\App\\app.exe');
    await user.type(screen.getByLabelText('Nome da regra 2'), 'Saída web');
    // the agent's field is `name`: a `note` from an older draft is shown there and moved on the first edit
    expect(screen.getByLabelText('Nome da regra 1')).toHaveValue('compartilhamento');
    await user.type(screen.getByLabelText('Nome da regra 1'), ' SMB');
    // ICMP takes no ports: they are dropped and the fields are disabled
    await user.selectOptions(screen.getByLabelText('Protocolo da regra 1'), 'icmp');
    expect(screen.getByLabelText('Portas locais da regra 1')).toBeDisabled();
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'saída web');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    expect(savedContent(mock, 'pw').firewall_rules.rules).toEqual([
      { id: 'smb', direction: 'in', action: 'block', protocol: 'icmp', profiles: ['public'], enabled: true, name: 'compartilhamento SMB' },
      {
        id: 'regra-2',
        name: 'Saída web',
        direction: 'out',
        action: 'allow',
        protocol: 'tcp',
        remote_ports: ['443', '8000-9000'],
        remote_addresses: ['10.0.0.0/8', '192.168.1.10'],
        program: 'C:\\Program Files\\App\\app.exe',
      },
    ]);
  });

  it('read-only for a non-admin', async () => {
    const base = detail('firewall', { id: 'pw', type: 'firewall' });
    base.versions[0].content = { firewall_rules: { v: 1, mode: 'audit', rules: [{ id: 'smb', direction: 'in', action: 'block' }] } };
    installFetch([...sessionRoutes('analyst'), ...routes(base)]);
    renderApp('/policies/pw');
    expect(await screen.findByLabelText('ID da regra 1')).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Adicionar regra' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Remover a regra 1' })).toBeNull();
  });
});
