import { fireEvent, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { PolicyContent, PolicyDetail } from '../../api/policies';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import {
  ME,
  OTHER,
  RECOMMENDED,
  THIRD,
  catalogFixture,
  detail,
  typesFixture,
  version,
} from '../../test/policyFixtures';
import { renderApp } from '../../test/render';

function routes(policy: PolicyDetail, extra: Route[] = [], secondApproval = false): Route[] {
  return [
    ['GET', `/api/policies/${policy.id}`, () => json(200, policy)],
    ['GET', '/api/policy-types', () => json(200, typesFixture())],
    [
      'GET',
      '/api/policy-settings',
      () => json(200, { require_second_approval: secondApproval, updated_by: null, updated_at: null }),
    ],
    ...extra,
  ];
}

function rec(type: keyof typeof RECOMMENDED): PolicyContent {
  return JSON.parse(JSON.stringify(RECOMMENDED[type])) as PolicyContent;
}

describe('Política: formulário de configurações', () => {
  it('toggles, "Não recomendado", restore one setting, dependencies and saving a new version', async () => {
    const user = userEvent.setup();
    const policy = detail('threat_protection');
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [['POST', '/api/policies/p1/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/p1');
    expect(await screen.findByText('Tudo nos valores recomendados')).toBeInTheDocument();

    const block = screen.getByRole('switch', { name: 'Bloquear arquivos maliciosos no acesso' });
    expect(block).toBeChecked();
    const blockGroup = screen.getByRole('group', { name: 'Bloquear arquivos maliciosos no acesso' });
    // one administrator publishes (default): nothing on the label of a sensitive setting held at the recommended
    // value; what it needs and why it is sensitive are in its help, open on demand
    expect(within(blockGroup).queryByText(/Alteração sensível|Requer aprovação|Recomendado/)).toBeNull();
    const help = within(blockGroup).getByRole('button', { name: 'Ajuda: Bloquear arquivos maliciosos no acesso' });
    expect(help).toHaveAttribute('aria-expanded', 'false');
    expect(block).toHaveAccessibleDescription(/Precisa de: Serviço on-access, Motor antivírus/);
    await user.click(help);
    expect(help).toHaveAttribute('aria-expanded', 'true');
    expect(within(blockGroup).getByText('Precisa de: Serviço on-access, Motor antivírus.')).toBeVisible();
    expect(within(blockGroup).getByText('Muda o que o agente faz com arquivos.')).toBeVisible();
    await user.click(block);
    expect(within(blockGroup).getByText('Fora do recomendado')).toBeInTheDocument();
    expect(within(blockGroup).getByText(/Esta mudança enfraquece a proteção/)).toBeInTheDocument();
    expect(screen.getByText('Estas alterações enfraquecem a proteção dos dispositivos:').parentElement).toHaveTextContent(
      'Bloquear arquivos maliciosos no acesso',
    );
    expect(screen.getByText('1 configuração fora do recomendado')).toBeInTheDocument();
    expect(screen.getByText('Alterações não salvas')).toBeInTheDocument();
    await user.click(within(blockGroup).getByRole('button', { name: 'Restaurar recomendado: Bloquear arquivos maliciosos no acesso' }));
    expect(block).toBeChecked();
    expect(within(blockGroup).queryByText('Fora do recomendado')).toBeNull();

    // locked by the agent package; kill_enforce depends on kill_enabled
    expect(screen.getByRole('switch', { name: 'Varredura em tempo real' })).toBeDisabled();
    const enforce = screen.getByRole('switch', { name: 'Encerrar de verdade (desligado = auditoria)' });
    expect(enforce).toBeEnabled();
    await user.click(screen.getByRole('switch', { name: 'Executar as ações de encerramento das regras' }));
    expect(enforce).toBeDisabled();
    expect(screen.getByText(/Disponível quando “Executar as ações de encerramento das regras” estiver ligado/)).toBeInTheDocument();
    expect(screen.getByText('Sem efeito nesta versão do agente.')).toBeInTheDocument();

    const save = screen.getByRole('button', { name: 'Salvar como nova versão' });
    expect(save).toBeDisabled(); // note required
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'auditoria de kill');
    await user.click(save);
    expect(await screen.findByText(/Versão 2 salva como rascunho/)).toBeInTheDocument();
    const expected = rec('threat_protection');
    (expected.flags as Record<string, boolean>)['response.kill_enabled'] = false;
    expect(mock.to('POST', '/api/policies/p1/versions')[0].body).toEqual({ content: expected, note: 'auditoria de kill' });
    // after saving, the history tab is shown
    expect(screen.getByRole('tab', { name: 'Histórico de versões', selected: true })).toBeInTheDocument();
  });

  it('cloud reputation section (av_reputation): switch, limits that depend on it, and versions saved before it existed', async () => {
    const user = userEvent.setup();
    const old = rec('threat_protection');
    delete old.reputation; // a version published before W3.7
    const policy = detail('threat_protection', { versions: [version(1, { state: 'published', content: old })] });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [['POST', '/api/policies/p1/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/p1');
    const section = await screen.findByRole('region', { name: 'Reputação na nuvem' });
    expect(screen.getByText('Tudo nos valores recomendados')).toBeInTheDocument();
    expect(screen.queryByText('Alterações não salvas')).toBeNull();
    const lookup = within(section).getByRole('switch', { name: 'Consultar a reputação dos arquivos na nuvem' });
    expect(lookup).toBeChecked();
    const timeout = within(section).getByRole('spinbutton', { name: 'Prazo de cada consulta' });
    expect(timeout).toHaveValue(10000);
    expect(within(section).getByText('ms')).toBeInTheDocument();
    await user.clear(timeout);
    await user.type(timeout, '500');
    expect(screen.getByRole('alert')).toHaveTextContent('Prazo de cada consulta: valor entre 1000 e 10000.');
    await user.clear(timeout);
    await user.type(timeout, '5000');
    await user.click(lookup);
    expect(within(section).getByRole('spinbutton', { name: 'Hashes guardados no cache do agente' })).toBeDisabled();
    expect(within(section).getByText('Fora do recomendado')).toBeInTheDocument();
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'sem nuvem');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    const body = mock.to('POST', '/api/policies/p1/versions')[0].body as { content: PolicyContent };
    expect(body.content.reputation).toEqual({
      v: 1,
      lookup: { enabled: false, timeout_ms: 5000, max_lookups_per_sec: 50, cache_entries: 10000 },
      intel_prevention: true,
    });
  });

  it('SEGARK global feed in prevention (intel_prevention): off in a stored version, risky to change', async () => {
    const user = userEvent.setup();
    const stored = rec('threat_protection');
    (stored.reputation as Record<string, unknown>).intel_prevention = false; // migration 0064: opt-in
    const policy = detail('threat_protection', { versions: [version(1, { state: 'published', content: stored })] });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [['POST', '/api/policies/p1/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/p1');
    const section = await screen.findByRole('region', { name: 'Reputação na nuvem' });
    const feed = within(section).getByRole('switch', { name: 'Aplicar a inteligência da SEGARK na prevenção' });
    expect(feed).not.toBeChecked();
    expect(within(section).getByText('Fora do recomendado')).toBeInTheDocument();
    await user.click(feed);
    expect(feed).toBeChecked();
    // it depends on the lookup: turned off, the option cannot be changed
    const lookup = within(section).getByRole('switch', { name: 'Consultar a reputação dos arquivos na nuvem' });
    await user.click(lookup);
    expect(feed).toBeDisabled();
    await user.click(lookup);
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'prevenção global');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    const body = mock.to('POST', '/api/policies/p1/versions')[0].body as { content: PolicyContent };
    expect((body.content.reputation as Record<string, unknown>).intel_prevention).toBe(true);
  });

  it('agent update schedule (updating): mode, days and time only when scheduled, and versions saved before it', async () => {
    const user = userEvent.setup();
    const old = rec('threat_protection');
    delete old.updating; // a version published before Onda 4
    const policy = detail('threat_protection', { versions: [version(1, { state: 'published', content: old })] });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [['POST', '/api/policies/p1/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/p1');
    const section = await screen.findByRole('region', { name: 'Atualização do agente' });
    expect(screen.getByText('Tudo nos valores recomendados')).toBeInTheDocument();
    const mode = within(section).getByRole('combobox', { name: 'Atualização da versão do agente' });
    expect(mode).toHaveValue('auto');
    const time = within(section).getByLabelText('A partir de', { selector: 'input' });
    expect(time).toBeDisabled();
    expect(within(section).getByRole('checkbox', { name: 'Sáb' })).toBeDisabled();
    expect(within(section).getAllByText('Disponível quando “Atualização da versão do agente” estiver Agendada.')).toHaveLength(2);
    await user.selectOptions(mode, 'scheduled');
    expect(within(section).getByText('Fora do recomendado')).toBeInTheDocument();
    expect(time).toBeEnabled();
    for (const day of ['Dom', 'Seg', 'Ter', 'Qua', 'Qui', 'Sex']) await user.click(within(section).getByRole('checkbox', { name: day }));
    fireEvent.change(time, { target: { value: '04:30' } });
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'janela de manutenção');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    const body = mock.to('POST', '/api/policies/p1/versions')[0].body as { content: PolicyContent };
    expect(body.content.updating).toEqual({ schema: 1, product: { mode: 'scheduled', days: ['sat'], time: '04:30' } });
  });

  it('restores every recommended value at once', async () => {
    const user = userEvent.setup();
    const content = rec('threat_protection');
    (content.flags as Record<string, boolean>)['onaccess.process_termination'] = false;
    ((content.antimalware as Record<string, Record<string, unknown>>).pua).enabled = false;
    const policy = detail('threat_protection', { versions: [version(1, { state: 'published', content })] });
    installFetch([...sessionRoutes('admin'), ...routes(policy)]);
    renderApp('/policies/p1');
    expect(await screen.findByText('2 configurações fora do recomendado')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Restaurar todos os valores recomendados' }));
    expect(screen.getByText('Tudo nos valores recomendados')).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: 'Detectar PUA' })).toBeChecked();
  });

  it('lists, sha256 and isolation rules with client checks', async () => {
    const user = userEvent.setup();
    const ex = detail('exclusions', { id: 'px', type: 'exclusions' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(ex, [['POST', '/api/policies/px/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/px');
    const dirs = await screen.findByRole('group', { name: 'Diretórios não examinados' });
    const input = within(dirs).getByLabelText('Novo item: Diretórios não examinados');
    await user.type(input, 'relativo/x{Enter}');
    expect(within(dirs).getByRole('alert')).toHaveTextContent(/absoluto/);
    await user.clear(input);
    await user.type(input, '/opt/app');
    await user.click(within(dirs).getByRole('button', { name: 'Adicionar a Diretórios não examinados' }));
    expect(within(dirs).getByText('/opt/app')).toBeInTheDocument();

    const hashes = screen.getByRole('group', { name: 'Hashes permitidos (SHA-256)' });
    await user.type(within(hashes).getByLabelText('Novo item: Hashes permitidos (SHA-256)'), 'abc{Enter}');
    expect(within(hashes).getByRole('alert')).toHaveTextContent(/64 caracteres/);
    const hash = 'AB'.repeat(32);
    await user.clear(within(hashes).getByLabelText('Novo item: Hashes permitidos (SHA-256)'));
    await user.type(within(hashes).getByLabelText('Novo item: Hashes permitidos (SHA-256)'), `${hash}{Enter}`);
    expect(within(hashes).getByText(hash.toLowerCase())).toBeInTheDocument();

    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'app');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    const body = mock.to('POST', '/api/policies/px/versions')[0].body as { content: { allowlists: Record<string, unknown> } };
    expect(body.content.allowlists.onaccess_path_exclusions).toEqual(['/opt/app']);
    expect(body.content.allowlists.sha256_allow).toEqual([hash.toLowerCase()]);
  });

  it('isolation exceptions: CIDR, direction and ports', async () => {
    const user = userEvent.setup();
    const iso = detail('isolation', { id: 'pi', type: 'isolation' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(iso, [['POST', '/api/policies/pi/versions', () => json(201, version(2))]]),
    ]);
    renderApp('/policies/pi');
    await user.click(await screen.findByRole('button', { name: 'Adicionar exceção' }));
    await user.type(screen.getByLabelText('Rede da exceção 1'), '10.20.0.0');
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'ssh do bastion');
    expect(screen.getByRole('button', { name: 'Salvar como nova versão' })).toBeDisabled();
    expect(screen.getAllByText(/endereço\/prefixo/).length).toBeGreaterThan(0);
    await user.type(screen.getByLabelText('Rede da exceção 1'), '/16');
    await user.selectOptions(screen.getByLabelText('Direção da exceção 1'), 'inbound');
    await user.type(screen.getByLabelText('Portas TCP da exceção 1'), '22, 443');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    expect(mock.to('POST', '/api/policies/pi/versions')[0].body).toEqual({
      content: {
        isolation_exceptions: {
          v: 1,
          exclusions: [{ cidr: '10.20.0.0/16', direction: 'inbound', tcp_ports: [22, 443], udp_ports: [] }],
        },
      },
      note: 'ssh do bastion',
    });
  });

  it('telemetry tables and nullable limits', async () => {
    const user = userEvent.setup();
    const dc = detail('data_collection', { id: 'pd', type: 'data_collection' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(dc, [
        ['GET', '/api/policy-types/scheduled-queries', () => json(200, catalogFixture())],
        ['POST', '/api/policies/pd/versions', () => json(201, version(2))],
      ]),
    ]);
    renderApp('/policies/pd');
    const dns = await screen.findByLabelText('Coletar Consultas DNS');
    await user.click(dns);
    const tables = screen.getByRole('group', { name: 'Tabelas de telemetria' });
    expect(within(tables).getAllByText('Fora do recomendado').length).toBeGreaterThan(0);
    fireEvent.change(screen.getByLabelText('Janela de agregação de Conexões de rede'), { target: { value: '60' } });
    await user.click(screen.getByRole('switch', { name: 'Liberar consultas DNS' }));
    expect(within(tables).getByText('Bloqueada pela flag')).toBeInTheDocument();
    const limit = screen.getByRole('spinbutton', { name: 'Limite diário de envio' });
    expect(limit).toBeDisabled();
    const limitGroup = screen.getByRole('group', { name: 'Limite diário de envio' });
    await user.click(within(limitGroup).getByLabelText('Padrão do agente'));
    expect(limit).toBeEnabled();
    fireEvent.change(limit, { target: { value: '500' } });
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'dns local');
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    const body = mock.to('POST', '/api/policies/pd/versions')[0].body as { content: Record<string, Record<string, unknown>> };
    const collection = body.content.collection as { tables: Record<string, Record<string, unknown>>; daily_upload_limit_mb: number };
    expect(collection.tables.dns_events.enabled).toBe(false);
    expect(collection.tables.network_connections.window_secs).toBe(60);
    expect(collection.tables.file_events.paths).toEqual(RECOMMENDED.data_collection.collection && (RECOMMENDED.data_collection.collection as { tables: { file_events: { paths: string[] } } }).tables.file_events.paths);
    expect(collection.daily_upload_limit_mb).toBe(500);
    expect((body.content.flags as Record<string, boolean>)['telemetry.tables.dns_events']).toBe(false);
  });
});

describe('Política: consultas agendadas', () => {
  it('custom mode: enable/interval overrides, own queries and the agent limit', async () => {
    const user = userEvent.setup();
    const dc = detail('data_collection', { id: 'pd', type: 'data_collection' });
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(dc, [
        ['GET', '/api/policy-types/scheduled-queries', () => json(200, catalogFixture(4))],
        ['POST', '/api/policies/pd/versions', () => json(201, version(2))],
      ]),
    ]);
    renderApp('/policies/pd');
    await user.click(await screen.findByRole('radio', { name: /Personalizado/ }));
    expect(await screen.findByText('3 de 4 consultas agendadas')).toBeInTheDocument();
    await user.click(screen.getByLabelText('Habilitar arp_cache'));
    expect(screen.getByText('2 de 4 consultas agendadas')).toBeInTheDocument();
    const interval = screen.getByLabelText('Intervalo de persist_cron_jobs_inventory (s)');
    await user.clear(interval);
    await user.type(interval, '600');
    expect(screen.getByText('padrão 3600')).toBeInTheDocument();

    // search and category filter
    await user.type(screen.getByLabelText('Buscar consulta'), 'kernel');
    expect(screen.queryByLabelText('Habilitar arp_cache')).toBeNull();
    expect(screen.getByLabelText('Habilitar inv_os_kernel_identity')).toBeInTheDocument();
    await user.clear(screen.getByLabelText('Buscar consulta'));
    await user.selectOptions(screen.getByLabelText('Categoria'), 'network');
    expect(screen.queryByLabelText('Habilitar inv_os_kernel_identity')).toBeNull();
    await user.selectOptions(screen.getByLabelText('Categoria'), '');

    const addQuery = async (name: string) => {
      await user.click(screen.getByRole('button', { name: 'Adicionar consulta própria' }));
      const box = screen.getByRole('group', { name: 'Consulta própria' });
      await user.type(within(box).getByLabelText('Nome da consulta'), name);
      await user.type(within(box).getByLabelText('SQL (somente leitura)'), 'SELECT version FROM os_version');
      const iv = within(box).getByLabelText('Intervalo (segundos)');
      await user.clear(iv);
      await user.type(iv, '60');
      await user.click(within(box).getByRole('button', { name: 'Incluir consulta' }));
    };
    // a name already used by the pack is refused
    await user.click(screen.getByRole('button', { name: 'Adicionar consulta própria' }));
    const box = screen.getByRole('group', { name: 'Consulta própria' });
    await user.type(within(box).getByLabelText('Nome da consulta'), 'arp_cache');
    await user.type(within(box).getByLabelText('SQL (somente leitura)'), 'SELECT 1');
    await user.click(within(box).getByRole('button', { name: 'Incluir consulta' }));
    expect(within(box).getByRole('alert')).toHaveTextContent(/Já existe/);
    await user.click(within(box).getByRole('button', { name: 'Cancelar' }));

    await addQuery('e2e_os');
    await addQuery('e2e_os2');
    expect(screen.getByText('4 de 4 consultas agendadas')).toBeInTheDocument();
    await addQuery('e2e_os3');
    expect(screen.getByText(/5 de 4 consultas agendadas — acima do limite/)).toBeInTheDocument();
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'pacote próprio');
    expect(screen.getByRole('button', { name: 'Salvar como nova versão' })).toBeDisabled();
    await user.click(screen.getByRole('button', { name: 'Remover e2e_os3' }));
    await user.click(screen.getByRole('button', { name: 'Salvar como nova versão' }));
    await screen.findByText(/Versão 2 salva/);
    const body = mock.to('POST', '/api/policies/pd/versions')[0].body as { content: { scheduled_queries: unknown } };
    expect(body.content.scheduled_queries).toEqual({
      mode: 'custom',
      overrides: { arp_cache: { enabled: false }, persist_cron_jobs_inventory: { interval: 600 } },
      custom: [
        { name: 'e2e_os', sql: 'SELECT version FROM os_version', interval: 60, snapshot: true, description: '', category: 'custom' },
        { name: 'e2e_os2', sql: 'SELECT version FROM os_version', interval: 60, snapshot: true, description: '', category: 'custom' },
      ],
    });
  });
});

describe('Política: alvos', () => {
  it('picks groups, hosts assigned directly, every server and tags, and saves them', async () => {
    const user = userEvent.setup();
    const policy = detail('threat_protection');
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [
        [
          'GET',
          '/api/policy-targets',
          () =>
            json(200, {
              groups: [
                { id: 'g1', name: 'web', kind: 'static', devices: 3, servers: 3, workstations: 0 },
                { id: 'g2', name: 'db', kind: 'static', devices: 2, servers: 2, workstations: 0 },
                { id: 'g3', name: 'linux', kind: 'dynamic', devices: 5, servers: 4, workstations: 1 },
              ],
              tags: [{ key: 'env', value: 'prod', devices: 4 }],
            }),
        ],
        [
          'GET',
          '/api/devices',
          () =>
            json(200, {
              items: [
                deviceFixture({ id: 'd9', hostname: 'db-09', group: 'db' }),
                deviceFixture({ id: 'd8', hostname: 'pc-08', group: 'default', os: 'windows' }),
              ],
              total: 2,
            }),
        ],
        ['PUT', '/api/policies/p1/targets', () => json(200, { ...policy, devices_changed: 5 })],
      ]),
    ]);
    renderApp('/policies/p1');
    expect(await screen.findByRole('region', { name: 'Resumo da política' })).toHaveTextContent(
      /Esta política se aplica a\s*1 grupo/,
    );
    await user.click(screen.getByRole('tab', { name: 'Aplica-se a' }));
    expect(screen.getByText('Grupo "web"')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Remover alvo Grupo "web"' }));
    expect(screen.getByText(/Sem alvos/)).toBeInTheDocument();

    const groups = await screen.findByRole('list', { name: 'Grupos disponíveis' });
    expect(within(groups).getByText('4 servidores de 5 hosts')).toBeInTheDocument();
    await user.click(within(groups).getByRole('checkbox', { name: /^db/ }));
    await user.click(within(groups).getByRole('checkbox', { name: /^linux/ }));
    expect(screen.getByText('Grupo "linux"')).toBeInTheDocument();

    await user.type(screen.getByLabelText('Buscar dispositivo'), 'db');
    await user.click(screen.getByRole('button', { name: 'Buscar' }));
    await user.click(await screen.findByRole('button', { name: 'Adicionar db-09' }));
    expect(mock.to('GET', '/api/devices')[0].query.get('q')).toBe('db');
    // a Windows host that never reported isServer is a workstation: it would never get a server policy
    expect(screen.getByText('estação de trabalho: não recebe')).toBeInTheDocument();

    await user.click(screen.getByRole('checkbox', { name: /Todos os servidores/ }));
    await user.click(screen.getByText('Avançado: tags (0)'));
    await user.click(await screen.findByRole('button', { name: 'env:prod (4)' }));

    await user.click(screen.getByRole('button', { name: 'Salvar alvos' }));
    expect(await screen.findByText(/Alvos salvos; 5 dispositivos/)).toBeInTheDocument();
    expect(mock.to('PUT', '/api/policies/p1/targets')[0].body).toEqual({
      targets: [
        { type: 'group', value: 'db' },
        { type: 'group', value: 'linux' },
        { type: 'device', value: 'd9' },
        { type: 'all', value: '' },
        { type: 'tag', value: 'env:prod' },
      ],
    });
  });

  it('the base policy applies to every device and has no target editor nor archive/disable', async () => {
    const user = userEvent.setup();
    const base = detail('threat_protection', { id: 'base', name: 'Política base', is_base: true, priority: null, targets: [] });
    installFetch([...sessionRoutes('admin'), ...routes(base)]);
    renderApp('/policies/base');
    await user.click(await screen.findByRole('tab', { name: 'Aplica-se a' }));
    expect(screen.getByText('Aplica-se a todos os servidores (fixo).')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Salvar alvos' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Arquivar' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Desativar' })).toBeNull();
    expect(screen.getByRole('button', { name: 'Renomear' })).toBeInTheDocument();
  });
});

describe('Política: histórico, aprovação e avançado', () => {
  function history(): PolicyDetail {
    const v1 = rec('threat_protection');
    const v6 = rec('threat_protection');
    (v6.flags as Record<string, boolean>)['onaccess.block'] = false;
    return detail('threat_protection', {
      latest_version: 6,
      pending_approval: 4,
      versions: [
        version(1, { state: 'superseded', content: v1, published_at: '2026-10-01T00:00:00Z' }),
        version(2, { state: 'pending_approval', content: v1, created_by: { id: ME, username: 'ana' }, publish_requested_by: { id: OTHER, username: 'bruno' } }),
        version(3, { state: 'pending_approval', content: v1, created_by: { id: OTHER, username: 'bruno' }, publish_requested_by: { id: ME, username: 'ana' } }),
        version(4, {
          state: 'pending_approval',
          content: v6,
          created_by: { id: OTHER, username: 'bruno' },
          publish_requested_by: { id: THIRD, username: 'carla' },
          risky_changes: [{ path: ['flags', 'onaccess.block'], label: 'Bloquear arquivos maliciosos no acesso', before: true, after: false }],
        }),
        version(5, { state: 'rejected', content: v6, rejected_by: { id: THIRD, username: 'carla' }, reject_reason: 'sem justificativa' }),
        version(6, { state: 'draft', content: v6 }),
      ],
      published_version: null,
    });
  }

  it('approval rules (R4-02, tenant setting on), rejected without "Publicar", publish needing approval, diff', async () => {
    const user = userEvent.setup();
    const policy = history();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(
        policy,
        [
        [
          'POST',
          '/api/policies/p1/versions/6/publish',
          () => json(200, { ...version(6, { state: 'pending_approval' }), approval_required: true, devices_changed: 0 }),
        ],
        ['POST', '/api/policies/p1/versions/4/reject', () => json(200, version(4, { state: 'rejected' }))],
        ],
        true,
      ),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: /Histórico de versões/ }));
    const item = (n: number) => screen.getByRole('listitem', { name: `Versão ${n}` });
    await within(item(2)).findByRole('button', { name: 'Aprovar' });
    expect(within(item(2)).getByRole('button', { name: 'Aprovar' })).toBeDisabled();
    expect(within(item(2)).getByRole('button', { name: 'Aprovar' })).toHaveAttribute('title', expect.stringMatching(/autor/));
    expect(within(item(3)).getByRole('button', { name: 'Aprovar' })).toBeDisabled();
    expect(within(item(3)).getByRole('button', { name: 'Aprovar' })).toHaveAttribute('title', expect.stringMatching(/pediu a publicação/));
    expect(within(item(4)).getByRole('button', { name: 'Aprovar' })).toBeEnabled();
    expect(within(item(4)).getByText(/Bloquear arquivos maliciosos no acesso: Ligado → Desligado/)).toBeInTheDocument();
    expect(within(item(4)).getByText(/carla/)).toBeInTheDocument();
    expect(within(item(5)).queryByRole('button', { name: 'Publicar' })).toBeNull();
    expect(within(item(5)).getByText('Crie uma nova versão para publicar de novo.')).toBeInTheDocument();
    expect(within(item(5)).getByText(/sem justificativa/)).toBeInTheDocument();

    await user.click(within(item(6)).getByRole('button', { name: 'Publicar' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Publicar' }));
    expect(await screen.findByText(/aguardando a aprovação de outro administrador/)).toBeInTheDocument();

    await user.click(within(item(4)).getByRole('button', { name: 'Rejeitar' }));
    const dialog = screen.getByRole('dialog');
    await user.type(within(dialog).getByLabelText('Motivo (opcional)'), 'muito arriscado');
    await user.click(within(dialog).getByRole('button', { name: 'Rejeitar' }));
    expect(await screen.findByText('Versão 4 rejeitada.')).toBeInTheDocument();
    expect(mock.to('POST', '/api/policies/p1/versions/4/reject')[0].body).toEqual({ reason: 'muito arriscado' });

    // diff between v5 and v6 is empty; v1 -> v6 shows the changed setting with its label
    const diff = screen.getByRole('region', { name: 'Comparar versões' });
    await user.selectOptions(within(diff).getByLabelText('De'), '1');
    await user.selectOptions(within(diff).getByLabelText('Para'), '6');
    const row = within(diff).getByRole('row', { name: /Bloquear arquivos maliciosos no acesso/ });
    expect(row).toHaveTextContent('Ligado');
    expect(row).toHaveTextContent('Desligado');
    await user.selectOptions(within(diff).getByLabelText('De'), '5');
    expect(within(diff).getByText('Sem diferenças entre v5 e v6.')).toBeInTheDocument();
  });

  it('approve by an independent admin publishes', async () => {
    const user = userEvent.setup();
    const policy = history();
    installFetch([
      ...sessionRoutes('admin'),
      ...routes(
        policy,
        [
          ['POST', '/api/policies/p1/versions/4/approve', () => json(200, { ...version(4, { state: 'published' }), approval_required: false, devices_changed: 3 })],
        ],
        true,
      ),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: /Histórico de versões/ }));
    await user.click(await within(screen.getByRole('listitem', { name: 'Versão 4' })).findByRole('button', { name: 'Aprovar' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Aprovar e publicar' }));
    expect(await screen.findByText(/Versão 4 aprovada e publicada; 3 dispositivos/)).toBeInTheDocument();
  });

  it('one administrator (default): saves and publishes in one step, a waiting version is published, rollback', async () => {
    const user = userEvent.setup();
    const policy = history();
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [
        ['POST', '/api/policies/p1/impact', () => json(200, { devices: { total: 4, linux: 3, windows: 1, offline: 1, no_policy_chunks: 0, ransomguard_audit: 0 } })],
        ['POST', '/api/policies/p1/versions', () => json(201, version(7))],
        [
          'POST',
          '/api/policies/p1/versions/7/publish',
          () => json(200, { ...version(7, { state: 'published' }), approval_required: false, devices_changed: 4 }),
        ],
        [
          'POST',
          '/api/policies/p1/versions/1/publish',
          () => json(200, { ...version(1, { state: 'published' }), approval_required: false, devices_changed: 2 }),
        ],
      ]),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('switch', { name: 'Detectar PUA' }));
    await user.type(screen.getByLabelText('Nota da versão (obrigatória)'), 'sem PUA');
    await user.click(screen.getByRole('button', { name: 'Salvar e publicar' }));
    const review = screen.getByRole('dialog', { name: 'Revisar impacto da publicação' });
    expect(await within(review).findByText('Dispositivos no escopo efetivo')).toBeInTheDocument();
    expect(mock.to('POST', '/api/policies/p1/versions')).toHaveLength(0);
    await user.click(within(review).getByRole('button', { name: 'Confirmar publicação' }));
    expect(await screen.findByText(/Versão 7 publicada; 4 dispositivos atualizados/)).toBeInTheDocument();
    expect(mock.to('POST', '/api/policies/p1/versions/7/publish')).toHaveLength(1);

    await user.click(screen.getByRole('tab', { name: /Histórico de versões/ }));
    const item = (n: number) => screen.getByRole('listitem', { name: `Versão ${n}` });
    expect(screen.getByText(/Um administrador publica as versões/)).toBeInTheDocument();
    expect(within(item(4)).queryByRole('button', { name: 'Aprovar' })).toBeNull();
    expect(within(item(4)).getByRole('button', { name: 'Publicar' })).toBeEnabled();
    expect(within(item(4)).getByText(/Alterações sensíveis/)).toBeInTheDocument();
    await user.click(within(item(1)).getByRole('button', { name: 'Reverter para esta versão' }));
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Reverter' }));
    expect(await screen.findByText(/Versão 1 publicada; 2 dispositivos/)).toBeInTheDocument();
  });

  it('one tab per system, opening on the system with more hosts; only the exclusive settings are marked', async () => {
    const user = userEvent.setup();
    // detail(): 2 Linux hosts and 1 Windows under the policy
    installFetch([...sessionRoutes('admin'), ...routes(detail('threat_protection'))]);
    const { router } = renderApp('/policies/p1');
    const linux = await screen.findByRole('tab', { name: /Linux/ });
    expect(linux).toHaveAttribute('aria-selected', 'true');
    expect(linux).toHaveTextContent('2');
    const block = screen.getByRole('group', { name: 'Bloquear arquivos maliciosos no acesso' });
    expect(within(block).queryByText(/^só /)).toBeNull();
    expect(screen.queryByRole('group', { name: 'Windows: quarentena automática' })).toBeNull();
    await user.click(screen.getByRole('tab', { name: /Windows/ }));
    const amsi = screen.getByRole('group', { name: 'Windows: quarentena automática' });
    expect(within(amsi).getByText('só Windows')).toBeInTheDocument();
    // a setting of both systems shows in both tabs (one value: changing it here changes it there)
    expect(screen.getByRole('group', { name: 'Bloquear arquivos maliciosos no acesso' })).toBeInTheDocument();
    expect(router.state.location.search).toContain('os=windows');
    // arrows move between the tabs
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('tab', { name: /Linux/ })).toHaveAttribute('aria-selected', 'true');
  });

  it('viewers get a read-only form and history', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('viewer'), ...routes(history())]);
    renderApp('/policies/p1');
    expect(await screen.findByText(/Somente leitura: apenas administradores/)).toBeInTheDocument();
    expect(screen.getByRole('switch', { name: 'Bloquear arquivos maliciosos no acesso' })).toBeDisabled();
    expect(screen.queryByRole('button', { name: 'Salvar como nova versão' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Restaurar todos os valores recomendados' })).toBeNull();
    await user.click(screen.getByRole('tab', { name: /Histórico de versões/ }));
    expect(screen.queryByRole('button', { name: 'Publicar' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Aprovar' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Arquivar' })).toBeNull();
  });

  it('"Avançado" shows the JSON and the agent chunks read-only', async () => {
    const user = userEvent.setup();
    const policy = detail('threat_protection');
    const mock = installFetch([
      ...sessionRoutes('admin'),
      ...routes(policy, [
        [
          'GET',
          '/api/policies/p1/versions/1/chunks',
          () => json(200, { chunks: { feature_flags: { 'onaccess.block': true }, antimalware: { v: 1 } } }),
        ],
      ]),
    ]);
    renderApp('/policies/p1');
    await user.click(await screen.findByRole('tab', { name: 'Avançado' }));
    const content = screen.getByLabelText('Conteúdo da versão 1 (somente leitura)');
    expect(content.tagName).toBe('PRE');
    expect(content).toHaveTextContent('"onaccess.block": true');
    expect(await screen.findByLabelText('Chunk feature_flags')).toBeInTheDocument();
    expect(screen.getByLabelText('Chunk antimalware')).toBeInTheDocument();
    expect(screen.queryByRole('textbox')).toBeNull();
    expect(mock.to('GET', '/api/policies/p1/versions/1/chunks')).toHaveLength(1);
  });

  it('keyboard: arrow keys move between tabs', async () => {
    const user = userEvent.setup();
    installFetch([...sessionRoutes('admin'), ...routes(detail('threat_protection'))]);
    renderApp('/policies/p1');
    const first = await screen.findByRole('tab', { name: 'Configurações' });
    first.focus();
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('tab', { name: 'Aplica-se a', selected: true })).toHaveFocus();
    await user.keyboard('{ArrowLeft}{ArrowLeft}');
    expect(screen.getByRole('tab', { name: 'Avançado', selected: true })).toBeInTheDocument();
  });
});
