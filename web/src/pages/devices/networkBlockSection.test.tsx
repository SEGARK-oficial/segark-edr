import { cleanup, render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { NetworkBlockStatus } from '../../api/hostControls';
import type { AlertDetail } from '../../api/types';
import { alertFixture, deviceFixture } from '../../test/fixtures';
import { installFetch, json } from '../../test/mockFetch';
import { isNetworkBlockData, NetworkBlockResult } from '../actions/ActionResultView';
import { ResponseActionCard, responseActionLabel, responseOutcome } from '../alerts/ResponseActionCard';
import { NetworkBlockSection } from './DeviceHostControlsTab';

const auth = vi.hoisted(() => ({ role: 'responder' as 'viewer' | 'responder' }));
vi.mock('../../auth/AuthContext', () => ({
  useAuth: () => ({ can: (min: string) => auth.role === 'responder' || min === 'viewer' }),
}));

const DEVICE = { id: 'd1', hostname: 'web-01', state: 'active' as const };

const ENFORCE: NetworkBlockStatus = {
  state: 'applied',
  mode: 'enforce',
  dynamicMode: 'enforce',
  rev: 'r5',
  addresses: 12,
  domains: 3,
  expired: 1,
  overridden: 2,
  dynamic: 4,
  resolved: 9,
  reimposed: 6,
  overriddenEntries: ['gerencia-1', 'dns-1'],
  blockedPolicy: 100,
  blockedDynamic: 20,
  blockedDomain: 3,
  refused: { protected: 2, rate_limited: 1, weird_reason: 4, full: 0 },
  countersSince: 1790000000,
  updatedAt: 1790001000,
  consoleActions: ['block', 'unblock'],
  recent: [
    { ip: '203.0.113.7', origin: 'dynamic', source: 'RESPONSE:rev-shell', expiresAt: 1790090000, detection: 'LNX-REVSHELL-01' },
    { ip: '198.51.100.9', origin: 'domain', source: 'exemplo.com', expiresAt: 1790090000 },
    { ip: '192.0.2.44', origin: 'console', source: 'ana', expiresAt: 1790090000 },
    { ip: '192.0.2.45', origin: 'novo-tipo', source: 'x', expiresAt: 1790090000 },
  ],
  recentTruncated: true,
};

beforeEach(() => {
  auth.role = 'responder';
});

function section(status: NetworkBlockStatus | null, device: typeof DEVICE | undefined = DEVICE) {
  return render(<NetworkBlockSection status={status} device={device} />);
}

describe('Bloqueio de rede no host: estados e contadores', () => {
  it('diz "não relatado" quando o agente não trouxe a chave', () => {
    section(null);
    expect(screen.getByText('Não relatado')).toBeInTheDocument();
  });

  it.each([
    ['applied', 'Aplicado'],
    ['off', 'Desligado'],
    ['error', 'Erro'],
    ['pending', 'Pendente'],
    ['stale', 'Sem atualização (estado velho)'],
    ['unavailable', 'Indisponível'],
    ['unknown', 'Desconhecido'],
    ['algo-novo', 'algo-novo'],
  ])('mostra o estado %s como "%s"', (state, text) => {
    section({ state, mode: 'audit' });
    expect(screen.getAllByText(text).length).toBeGreaterThan(0);
  });

  it('em imposição conta pacotes bloqueados, lista recusas, vencidas e entradas ignoradas', () => {
    section(ENFORCE);
    expect(screen.getAllByText('Imposição').length).toBeGreaterThan(0);
    expect(screen.getByText(/123 pacotes bloqueados/)).toBeInTheDocument();
    expect(screen.queryByText(/seriam bloqueados/)).toBeNull();
    const facts = screen.getByRole('heading', { name: 'Bloqueio de rede' }).closest('section')!;
    expect(within(facts).getByText('Endereços e redes da política').nextSibling).toHaveTextContent('12');
    expect(within(facts).getByText('Domínios da política').nextSibling).toHaveTextContent('3');
    expect(within(facts).getByText('Entradas vencidas').nextSibling).toHaveTextContent('1');
    expect(within(facts).getByText('Entradas ignoradas (redes protegidas)').nextSibling).toHaveTextContent('2');
    expect(within(facts).getByText('Entradas dinâmicas (detecção e console)').nextSibling).toHaveTextContent('4');
    expect(within(facts).getByText('Endereços resolvidos de domínios').nextSibling).toHaveTextContent('9');
    expect(within(facts).getByText('Reimposições').nextSibling).toHaveTextContent('6');
    expect(within(facts).getByText('Pacotes bloqueados pela política').nextSibling).toHaveTextContent('100');
    const alert = screen.getByRole('alert');
    expect(alert).toHaveTextContent('Entradas da política ignoradas pelo agente');
    expect(alert).toHaveTextContent('gerencia-1');
    expect(alert).toHaveTextContent('dns-1');
    const refused = within(facts).getByText('Pedidos recusados').nextSibling as HTMLElement;
    expect(refused).toHaveTextContent('Protegido (gerência, never_block, DNS/DHCP ou endereço do próprio host): 2');
    expect(refused).toHaveTextContent('Limite de pedidos por minuto atingido: 1');
    expect(refused).toHaveTextContent('weird_reason: 4');
    expect(refused).not.toHaveTextContent('Lista cheia');
  });

  it('em auditoria os pacotes "seriam bloqueados" e nada é dito como bloqueado', () => {
    section({ state: 'applied', mode: 'audit', wouldBlockPolicy: 5, wouldBlockDynamic: 2, wouldBlockDomain: 1, blockedPolicy: 99 });
    expect(screen.getAllByText('Auditoria').length).toBeGreaterThan(0);
    expect(screen.getByText(/8 pacotes seriam bloqueados/)).toBeInTheDocument();
    expect(screen.queryByText(/\d pacotes bloqueados/)).toBeNull();
  });

  it('o Windows traz filtros e faixas só reportadas, sem contadores de pacotes', () => {
    section({ state: 'applied', mode: 'audit', filters: 7, audited: 2 });
    const facts = screen.getByRole('heading', { name: 'Bloqueio de rede' }).closest('section')!;
    expect(within(facts).getByText('Filtros WFP (Windows)').nextSibling).toHaveTextContent('7');
    expect(within(facts).getByText('Faixas só reportadas, em auditoria (Windows)').nextSibling).toHaveTextContent('2');
    expect(screen.queryByText(/pacotes/)).toBeNull();
  });

  it('avisa do último erro e do estado velho', () => {
    section({ state: 'error', mode: 'enforce', lastError: 'nft -f failed' });
    expect(screen.getByRole('alert')).toHaveTextContent('Erro no bloqueio de rede: nft -f failed');
  });

  it('lista os bloqueios recentes com origem, fonte, vencimento e detecção', () => {
    section(ENFORCE);
    const table = screen.getByRole('table', { name: /Bloqueios recentes/ });
    expect(table).toHaveTextContent('lista truncada');
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(5);
    expect(rows[1]).toHaveTextContent('203.0.113.7');
    expect(rows[1]).toHaveTextContent('Detecção');
    expect(rows[1]).toHaveTextContent('RESPONSE:rev-shell');
    expect(rows[1]).toHaveTextContent('LNX-REVSHELL-01');
    expect(rows[2]).toHaveTextContent('Domínio');
    expect(rows[3]).toHaveTextContent('Console');
    expect(rows[4]).toHaveTextContent('novo-tipo');
  });

  it('em auditoria a lista recente diz que só conta', () => {
    section({ ...ENFORCE, mode: 'audit' });
    expect(screen.getByRole('table', { name: /em auditoria, só contadas/ })).toBeInTheDocument();
  });

  it('valores malformados ou ausentes não derrubam a seção', () => {
    const bad = {
      state: 5,
      mode: {},
      rev: 7,
      addresses: 'abc',
      domains: null,
      overriddenEntries: 7,
      consoleActions: 3,
      recent: [null, 3, { ip: 4 }, { ip: '203.0.113.1', origin: 9, source: {}, expiresAt: 'ontem' }],
      refused: [1, 2],
      lastError: 12,
      wouldBlockPolicy: 'x',
    } as unknown as NetworkBlockStatus;
    expect(() => section(bad)).not.toThrow();
    expect(screen.getByRole('heading', { name: 'Bloqueio de rede' })).toBeInTheDocument();
    expect(screen.getByText('203.0.113.1')).toBeInTheDocument();
    cleanupAll();
    expect(() => section({})).not.toThrow();
    cleanupAll();
    expect(() => section({ recent: 'x', refused: 'y', consoleActions: { a: 1 } } as unknown as NetworkBlockStatus)).not.toThrow();
  });
});

function cleanupAll() {
  cleanup();
}

describe('Bloqueio de rede no host: quando os botões existem', () => {
  it('com consoleActions e imposição oferece "Bloquear IP" e "Desbloquear" por linha', () => {
    section(ENFORCE);
    expect(screen.getByRole('button', { name: 'Bloquear IP' })).toBeInTheDocument();
    expect(screen.getAllByRole('button', { name: 'Desbloquear' })).toHaveLength(4);
  });

  it('o texto separado por vírgula (como o gateway entrega) também vale', () => {
    section({ ...ENFORCE, consoleActions: 'block,unblock' });
    expect(screen.getByRole('button', { name: 'Bloquear IP' })).toBeInTheDocument();
  });

  it('sem consoleActions diz que o agente ainda não executa pela console', () => {
    section({ ...ENFORCE, consoleActions: undefined });
    expect(screen.queryByRole('button', { name: 'Bloquear IP' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Desbloquear' })).toBeNull();
    expect(screen.getByText('O agente deste host ainda não executa o bloqueio pela console.')).toBeInTheDocument();
  });

  it('só "block" anunciado: sem Desbloquear', () => {
    section({ ...ENFORCE, consoleActions: ['block'] });
    expect(screen.getByRole('button', { name: 'Bloquear IP' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Desbloquear' })).toBeNull();
  });

  it.each([
    [{ mode: 'off', state: 'applied' }, 'A política de bloqueio de rede está desligada neste host.'],
    [{ mode: 'enforce', state: 'off' }, 'A política de bloqueio de rede está desligada neste host.'],
    [{ mode: 'enforce', state: 'unavailable' }, 'O bloqueio de rede está indisponível neste host agora.'],
  ])('%o: sem botões e com o motivo', (patch, why) => {
    section({ ...ENFORCE, ...patch });
    expect(screen.queryByRole('button', { name: 'Bloquear IP' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Desbloquear' })).toBeNull();
    expect(screen.getByText(why)).toBeInTheDocument();
  });

  it('um perfil sem o papel responder vê o aviso e nenhum botão', () => {
    auth.role = 'viewer';
    section(ENFORCE);
    expect(screen.queryByRole('button', { name: 'Bloquear IP' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Desbloquear' })).toBeNull();
    expect(screen.getByText(/Requer o papel .* ou superior para bloquear ou desbloquear IPs\./)).toBeInTheDocument();
  });
});

describe('Bloqueio de rede: pedido pela console', () => {
  it('monta o corpo exato do bloqueio (IPs, validade e motivo) e confirma', async () => {
    const user = userEvent.setup();
    const mock = installFetch([['POST', '/api/devices/d1/actions', () => json(201, { id: 'act-1', state: 'queued' })]]);
    section(ENFORCE);
    await user.click(screen.getByRole('button', { name: 'Bloquear IP' }));
    const dialog = await screen.findByRole('dialog', { name: 'Bloquear IP em web-01?' });
    expect(dialog).toHaveTextContent('Modo efetivo: Imposição');
    await user.type(within(dialog).getByLabelText('Endereços IP'), '203.0.113.7, 2001:db8::5');
    expect(within(dialog).getByLabelText('Validade do bloqueio')).toHaveValue('86400');
    await user.selectOptions(within(dialog).getByLabelText('Validade do bloqueio'), '3600');
    await user.type(within(dialog).getByLabelText(/Motivo/), 'C2 confirmado pelo SOC');
    await user.click(within(dialog).getByRole('button', { name: 'Bloquear' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(1));
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'ISOLATION',
      kind: 'NetworkBlock',
      payload: { op: 'block', ips: ['203.0.113.7', '2001:db8::5'], ttlSecs: 3600 },
      reason: 'C2 confirmado pelo SOC',
    });
    await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('o padrão de validade é 24 horas e o motivo tem no mínimo 4 caracteres', async () => {
    const user = userEvent.setup();
    const mock = installFetch([['POST', '/api/devices/d1/actions', () => json(201, { id: 'act-1', state: 'queued' })]]);
    section(ENFORCE);
    await user.click(screen.getByRole('button', { name: 'Bloquear IP' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText('Endereços IP'), '203.0.113.7');
    await user.type(within(dialog).getByLabelText(/Motivo/), 'abc');
    await user.click(within(dialog).getByRole('button', { name: 'Bloquear' }));
    expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(0);
    await user.type(within(dialog).getByLabelText(/Motivo/), 'd');
    await user.click(within(dialog).getByRole('button', { name: 'Bloquear' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(1));
    expect((mock.to('POST', '/api/devices/d1/actions')[0].body as { payload: unknown }).payload).toEqual({
      op: 'block',
      ips: ['203.0.113.7'],
      ttlSecs: 86400,
    });
  });

  it.each([
    ['10.0.0.0/8', /não uma rede/],
    ['999.1.1.1', /não é um endereço IPv4 nem IPv6/],
    ['127.0.0.1', /loopback/],
    ['224.0.0.5', /multicast/],
    ['169.254.1.1', /link-local/],
    ['0.0.0.0', /não especificado/],
    ['255.255.255.255', /broadcast/],
    ['::1', /loopback/],
    ['fe80::1', /link-local/],
    ['ff02::1', /multicast/],
    ['::', /não especificado/],
    ['203.0.113.7 203.0.113.7', /mais de uma vez/],
    ['203.0.113.7 ::ffff:203.0.113.7', /mais de uma vez/],
  ])('recusa %s antes de enviar', async (ips, problem) => {
    const user = userEvent.setup();
    const mock = installFetch([['POST', '/api/devices/d1/actions', () => json(201, { id: 'act-1' })]]);
    section(ENFORCE);
    await user.click(screen.getByRole('button', { name: 'Bloquear IP' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText('Endereços IP'), ips);
    await user.type(within(dialog).getByLabelText(/Motivo/), 'motivo de teste');
    await user.click(within(dialog).getByRole('button', { name: 'Bloquear' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent(problem);
    expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(0);
  });

  it('recusa mais de 32 endereços', async () => {
    const user = userEvent.setup();
    const mock = installFetch([['POST', '/api/devices/d1/actions', () => json(201, { id: 'act-1' })]]);
    section(ENFORCE);
    await user.click(screen.getByRole('button', { name: 'Bloquear IP' }));
    const dialog = await screen.findByRole('dialog');
    const many = Array.from({ length: 33 }, (_, i) => `203.0.113.${i + 1}`).join(' ');
    await user.click(within(dialog).getByLabelText('Endereços IP'));
    await user.paste(many);
    await user.type(within(dialog).getByLabelText(/Motivo/), 'motivo de teste');
    await user.click(within(dialog).getByRole('button', { name: 'Bloquear' }));
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('No máximo 32 endereços por pedido.');
    expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(0);
  });

  it('em auditoria avisa que o IP só é contado', async () => {
    const user = userEvent.setup();
    section({ ...ENFORCE, mode: 'audit' });
    await user.click(screen.getByRole('button', { name: 'Bloquear IP' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('Modo efetivo: Auditoria');
    expect(dialog).toHaveTextContent('A política está em auditoria: o IP entra na lista e só é contado, nada é bloqueado');
  });

  it('desbloquear uma linha da lista envia só op e ips, sem ttlSecs', async () => {
    const user = userEvent.setup();
    const mock = installFetch([['POST', '/api/devices/d1/actions', () => json(201, { id: 'act-2', state: 'queued' })]]);
    section(ENFORCE);
    const [first] = screen.getAllByRole('button', { name: 'Desbloquear' });
    await user.click(first);
    const dialog = await screen.findByRole('dialog', { name: 'Desbloquear IP em web-01?' });
    expect(dialog).toHaveTextContent('203.0.113.7');
    expect(within(dialog).queryByLabelText('Validade do bloqueio')).toBeNull();
    expect(dialog).toHaveTextContent('Tira o IP de todos os bloqueios temporários do host');
    await user.type(within(dialog).getByLabelText(/Motivo/), 'falso positivo confirmado');
    await user.click(within(dialog).getByRole('button', { name: 'Desbloquear' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(1));
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'ISOLATION',
      kind: 'NetworkBlock',
      payload: { op: 'unblock', ips: ['203.0.113.7'] },
      reason: 'falso positivo confirmado',
    });
  });

  it('um dispositivo inativo desabilita o botão', () => {
    section(ENFORCE, { ...DEVICE, state: 'retired' as never });
    expect(screen.getByRole('button', { name: 'Bloquear IP' })).toBeDisabled();
  });
});

describe('Resultado da ação NetworkBlock', () => {
  const data = { op: 'block', mode: 'enforce', blocked: ['203.0.113.7'], renewed: ['198.51.100.9'], refused: [{ ip: '10.0.0.1', reason: 'protected' }, { ip: '10.0.0.2', reason: 'novo' }] };

  it('reconhece só o formato esperado', () => {
    expect(isNetworkBlockData(data)).toBe(true);
    expect(isNetworkBlockData({ op: 'block', mode: 'x', blocked: [] })).toBe(false);
    expect(isNetworkBlockData({ op: 'block', mode: 'audit' })).toBe(false);
    expect(isNetworkBlockData(null)).toBe(false);
    expect(isNetworkBlockData([])).toBe(false);
    expect(isNetworkBlockData({ containerId: 'a', state: 'isolated' })).toBe(false);
  });

  it('imposição: Bloqueados, Renovados e Recusados com o motivo', () => {
    render(<NetworkBlockResult data={data as never} />);
    expect(screen.getByText('Bloqueados').nextSibling).toHaveTextContent('203.0.113.7');
    expect(screen.getByText('Renovados').nextSibling).toHaveTextContent('198.51.100.9');
    const refused = screen.getByText('Recusados').nextSibling as HTMLElement;
    expect(refused).toHaveTextContent('10.0.0.1: Protegido (gerência, never_block, DNS/DHCP ou endereço do próprio host)');
    expect(refused).toHaveTextContent('10.0.0.2: novo');
  });

  it('auditoria: "Em auditoria (só contados)" e nunca "bloqueado"', () => {
    render(<NetworkBlockResult data={{ ...data, mode: 'audit', refused: [] } as never} />);
    expect(screen.getByText('Em auditoria (só contados)').nextSibling).toHaveTextContent('203.0.113.7');
    expect(screen.getByText('Renovados em auditoria (só contados)')).toBeInTheDocument();
    expect(document.body.textContent ?? '').not.toMatch(/bloquead/i);
    expect(document.body.textContent ?? '').not.toMatch(/Bloquear/);
  });

  it('desbloqueio: "Desbloqueados"', () => {
    render(<NetworkBlockResult data={{ op: 'unblock', mode: 'enforce', blocked: [], unblocked: ['203.0.113.7'], renewed: [], refused: [] } as never} />);
    expect(screen.getByText('Desbloqueados').nextSibling).toHaveTextContent('203.0.113.7');
    expect(screen.queryByText('Bloqueados')).toBeNull();
    cleanup();
    // `blocked` nunca vale como desbloqueado (o agente o manda vazio no unblock)
    render(<NetworkBlockResult data={{ op: 'unblock', mode: 'enforce', blocked: ['198.51.100.9'], unblocked: [] } as never} />);
    expect(document.body.textContent ?? '').not.toContain('198.51.100.9');
  });

  it('desbloqueio sem nenhum IP bloqueado: aviso, não erro; o modo da política aparece', () => {
    render(<NetworkBlockResult data={{ op: 'unblock', mode: 'audit', blocked: [], unblocked: [], renewed: [], refused: [] } as never} />);
    expect(screen.getByRole('note')).toHaveTextContent('Nenhum dos IPs estava bloqueado temporariamente neste host');
    expect(screen.getByText('Modo da política').nextSibling).toHaveTextContent(/auditoria/i);
    expect(screen.queryByText('O agente não informou nenhum IP.')).toBeNull();
    expect(document.body.textContent ?? '').not.toContain('os IPs entram na lista');
  });

  it('tolera listas malformadas', () => {
    render(<NetworkBlockResult data={{ op: 'block', mode: 'enforce', blocked: [1, null, '203.0.113.7'], refused: [null, { ip: 3 }, { ip: '10.0.0.1' }] } as never} />);
    expect(screen.getByText('Bloqueados').nextSibling).toHaveTextContent('203.0.113.7');
    expect(screen.getByText('Recusados').nextSibling).toHaveTextContent('10.0.0.1: Outro motivo');
  });
});

describe('Alertas de resposta com ação de rede', () => {
  function alertWith(summary: Record<string, unknown>): AlertDetail {
    return { ...alertFixture(1, { title: 'Reverse shell', summary: summary as never }), notes: [], history: [], raw: {} } as AlertDetail;
  }

  it.each([
    ['block-remote-ip', 'Bloqueio do IP remoto'],
    ['isolate-host', 'Isolamento do host'],
    ['isolate-process-network', 'Isolamento de rede do processo'],
    ['acao-nova', 'acao-nova'],
  ])('a ação %s aparece como "%s"', (action, text) => {
    expect(responseActionLabel(action)).toBe(text);
  });

  it('resultados applied e refused, e o token desconhecido como veio', () => {
    expect(responseOutcome('applied')?.[0]).toBe('Aplicada');
    expect(responseOutcome('refused')?.[0]).toBe('Recusada');
    expect(responseOutcome('killed')?.[0]).toBe('Encerrado');
    expect(responseOutcome('qualquer')?.[0]).toBe('qualquer');
    expect(responseOutcome('')).toBeNull();
    expect(responseActionLabel(undefined)).toBeNull();
  });

  it('mostra ação, resultado, IP e cgroup; o responder bloqueia o IP no host', async () => {
    const user = userEvent.setup();
    const status = { networkBlock: { state: 'applied', mode: 'enforce', consoleActions: ['block', 'unblock'] } };
    const mock = installFetch([
      ['GET', '/api/devices/d1', () => json(200, deviceFixture({ status } as object))],
      ['POST', '/api/devices/d1/actions', () => json(201, { id: 'act-3', state: 'queued' })],
    ]);
    render(
      <ResponseActionCard
        alert={alertWith({ response_outcome: 'applied', response: { action: 'block-remote-ip', remote_ip: '203.0.113.7', cgroup: '/system.slice/app.service' } })}
      />,
    );
    const card = screen.getByRole('heading', { name: 'Resposta ativa' }).closest('section')!;
    expect(card).toHaveTextContent('Bloqueio do IP remoto');
    expect(card).toHaveTextContent('Aplicada');
    expect(card).toHaveTextContent('203.0.113.7');
    expect(card).toHaveTextContent('/system.slice/app.service');
    await user.click(await within(card).findByRole('button', { name: 'Bloquear este IP no host' }));
    const dialog = await screen.findByRole('dialog');
    expect(dialog).toHaveTextContent('203.0.113.7');
    expect((within(dialog).getByLabelText(/Motivo/) as HTMLTextAreaElement).value).toBe('Detecção: Reverse shell');
    await user.click(within(dialog).getByRole('button', { name: 'Bloquear' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(1));
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'ISOLATION',
      kind: 'NetworkBlock',
      payload: { op: 'block', ips: ['203.0.113.7'], ttlSecs: 86400 },
      reason: 'Detecção: Reverse shell',
    });
  });

  it('isolamento do host recusado mostra o cgroup sem oferecer o bloqueio do IP', () => {
    installFetch([]);
    render(<ResponseActionCard alert={alertWith({ response_outcome: 'refused', response: { action: 'isolate-host', cgroup: '/a/b' } })} />);
    const card = screen.getByRole('heading', { name: 'Resposta ativa' }).closest('section')!;
    expect(card).toHaveTextContent('Isolamento do host');
    expect(card).toHaveTextContent('Recusada');
    expect(card).toHaveTextContent('/a/b');
    expect(screen.queryByRole('button', { name: 'Bloquear este IP no host' })).toBeNull();
  });

  it('an order to end the AI agent is in progress, not a failure, and the receipt says what was closed', () => {
    const base = { stage: 'ordered', instance: '4242:99', detection_id: 'det-1', total: 0, confirmed: 0, spared: 0, alive: 0, complete: false };
    const card = (outcome: string, containment: object) => (
      <ResponseActionCard alert={alertWith({ response_outcome: outcome, response: { action: 'contain-ai-instance', containment } })} />
    );
    const { container, rerender } = render(card('ordered', base));
    expect(container).toHaveTextContent('Encerramento do agente de IA');
    expect(container).toHaveTextContent('Em andamento');
    expect(container).toHaveTextContent(/nada foi encerrado ainda/);
    expect(container).not.toHaveTextContent('0 de 0');
    rerender(card('partial', { ...base, stage: 'done', total: 4, confirmed: 2, spared: 1, alive: 1 }));
    expect(container).toHaveTextContent('2 de 4 encerrados · 1 poupado · 1 ainda vivo');
    expect(container).not.toHaveTextContent(/nada foi encerrado ainda/);
    expect(() => rerender(card('contained', { stage: 'done', instance: {}, detection_id: [] }))).not.toThrow();
  });

  it('sem resposta ativa nada aparece, e valores estranhos não derrubam', () => {
    const { container } = render(<ResponseActionCard alert={alertWith({})} />);
    expect(container).toBeEmptyDOMElement();
    cleanupAll();
    expect(() =>
      render(<ResponseActionCard alert={alertWith({ response_outcome: 5, response: { action: 7, remote_ip: {}, cgroup: [] } })} />),
    ).not.toThrow();
    cleanupAll();
    expect(() => render(<ResponseActionCard alert={alertWith({ response: 'x' })} />)).not.toThrow();
  });
});
