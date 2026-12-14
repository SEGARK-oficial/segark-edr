import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { actionSupported } from '../../lib/deviceOs';
import { reasonRequired } from '../../lib/actionReason';
import { actionLabel } from '../../lib/labels';
import { buildNetworkBlockPayload, checkNetworkBlockIps, networkBlockUnavailable } from '../../lib/networkBlock';
import { deviceFixture } from '../../test/fixtures';
import { installFetch, json, sessionRoutes } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import { ACTION_SPECS, buildPayload } from './ActionLauncher';

const STATUS = {
  agentVersion: '2.0.0',
  networkBlock: {
    state: 'applied',
    mode: 'enforce',
    addresses: 4,
    domains: 1,
    consoleActions: 'block,unblock',
    blockedPolicy: 10,
    recent: [{ ip: '203.0.113.7', origin: 'console', source: 'ana', expiresAt: 1790090000 }],
  },
};

describe('Bloqueio de rede: aba de controles e resumo do dispositivo', () => {
  it('mostra a seção na aba Proteção e o responder bloqueia um IP pelo console', async () => {
    const user = userEvent.setup();
    const mock = installFetch([
      ...sessionRoutes('responder'),
      ['GET', '/api/devices/d1', () => json(200, deviceFixture({ status: STATUS } as object))],
      ['POST', '/api/devices/d1/actions', () => json(201, { id: 'act-9', state: 'queued' })],
    ]);
    renderApp('/devices/d1?tab=controls');
    const card = (await screen.findByRole('heading', { name: 'Bloqueio de rede' })).closest('section')!;
    expect(within(card).getByText('Aplicado')).toBeInTheDocument();
    expect(within(card).getByRole('table', { name: 'Bloqueios recentes' })).toHaveTextContent('203.0.113.7');
    await user.click(within(card).getByRole('button', { name: 'Bloquear IP' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText('Endereços IP'), '198.51.100.20');
    await user.type(within(dialog).getByLabelText(/Motivo/), 'tráfego de C2');
    await user.click(within(dialog).getByRole('button', { name: 'Bloquear' }));
    await vi.waitFor(() => expect(mock.to('POST', '/api/devices/d1/actions')).toHaveLength(1));
    expect(mock.to('POST', '/api/devices/d1/actions')[0].body).toEqual({
      app_id: 'ISOLATION',
      kind: 'NetworkBlock',
      payload: { op: 'block', ips: ['198.51.100.20'], ttlSecs: 86400 },
      reason: 'tráfego de C2',
    });
  });

  it('o analista vê a seção sem os botões', async () => {
    installFetch([
      ...sessionRoutes('analyst'),
      ['GET', '/api/devices/d1', () => json(200, deviceFixture({ status: STATUS } as object))],
    ]);
    renderApp('/devices/d1?tab=controls');
    const card = (await screen.findByRole('heading', { name: 'Bloqueio de rede' })).closest('section')!;
    expect(within(card).queryByRole('button', { name: 'Bloquear IP' })).toBeNull();
    expect(within(card).queryByRole('button', { name: 'Desbloquear' })).toBeNull();
    expect(within(card).getByText(/Requer o papel/)).toBeInTheDocument();
  });

  it('sem a chave no status, a seção diz "não relatado"', async () => {
    installFetch([...sessionRoutes('analyst'), ['GET', '/api/devices/d1', () => json(200, deviceFixture())]]);
    renderApp('/devices/d1?tab=controls');
    const card = (await screen.findByRole('heading', { name: 'Bloqueio de rede' })).closest('section')!;
    expect(within(card).getByText('Não relatado')).toBeInTheDocument();
  });
});

describe('Bloqueio de rede: regras compartilhadas', () => {
  it('o motivo é obrigatório e o tipo tem nome', () => {
    expect(reasonRequired('NetworkBlock')).toBe(true);
    expect(actionLabel('ISOLATION', 'NetworkBlock', { op: 'block', ips: ['203.0.113.7'] })).toBe('Bloquear IP');
    expect(actionLabel('ISOLATION', 'NetworkBlock', { op: 'unblock', ips: ['203.0.113.7'] })).toBe('Desbloquear IP');
    expect(actionLabel('ISOLATION', 'NetworkBlock')).toBe('Bloqueio de IP');
  });

  it('o corpo do bloqueio leva ttlSecs e o do desbloqueio não', () => {
    expect(buildNetworkBlockPayload('block', ['203.0.113.7'], '604800')).toEqual({ op: 'block', ips: ['203.0.113.7'], ttlSecs: 604800 });
    expect(buildNetworkBlockPayload('unblock', ['203.0.113.7'], '604800')).toEqual({ op: 'unblock', ips: ['203.0.113.7'] });
  });

  it('desbloquear aceita o que bloquear recusa (só a forma do endereço é conferida)', () => {
    expect(checkNetworkBlockIps('127.0.0.1', 'unblock')).toEqual({ ips: ['127.0.0.1'] });
    expect(checkNetworkBlockIps('127.0.0.1', 'block')).toHaveProperty('error');
    // 0.0.0.0/8 e 240.0.0.0/4: o agente nunca bloqueia (never_blockable)
    expect(checkNetworkBlockIps('0.1.2.3', 'block')).toHaveProperty('error');
    expect(checkNetworkBlockIps('240.0.0.1', 'block')).toEqual({ error: '240.0.0.1 é um endereço reservado (240.0.0.0/4): não pode ser bloqueado.' });
    expect(checkNetworkBlockIps('::ffff:250.1.2.3', 'block')).toHaveProperty('error');
    expect(checkNetworkBlockIps('223.255.255.255', 'block')).toEqual({ ips: ['223.255.255.255'] });
    expect(checkNetworkBlockIps('240.0.0.1', 'unblock')).toEqual({ ips: ['240.0.0.1'] });
    expect(checkNetworkBlockIps('', 'block')).toEqual({ error: 'Informe ao menos um endereço IP.' });
  });

  it('a disponibilidade segue o que o agente anuncia', () => {
    const ok = { state: 'applied', mode: 'audit', consoleActions: ['block', 'unblock'] };
    expect(networkBlockUnavailable(ok, 'block')).toBeNull();
    expect(networkBlockUnavailable({ ...ok, consoleActions: ['unblock'] }, 'block')).toMatch(/ainda não executa/);
    expect(networkBlockUnavailable({ ...ok, mode: 'off' }, 'block')).toMatch(/desligada/);
    expect(networkBlockUnavailable(null, 'block')).toMatch(/não relatou/);
  });
});

describe('Bloqueio de rede no menu "Executar ação"', () => {
  const on = deviceFixture({ status: STATUS } as object);

  it('só oferece as ações onde o agente as anuncia e a política não está desligada', () => {
    expect(actionSupported(on, 'network-block')).toBe(true);
    expect(actionSupported(on, 'network-unblock')).toBe(true);
    expect(actionSupported(deviceFixture(), 'network-block')).toBe(false);
    expect(actionSupported(deviceFixture({ status: { networkBlock: { ...STATUS.networkBlock, mode: 'off' } } } as object), 'network-block')).toBe(false);
    expect(actionSupported(deviceFixture({ status: { networkBlock: { ...STATUS.networkBlock, consoleActions: 'block' } } } as object), 'network-unblock')).toBe(false);
  });

  it('monta o payload e as ações são do responder, no catálogo ISOLATION', () => {
    for (const key of ['network-block', 'network-unblock']) {
      const spec = ACTION_SPECS.find((s) => s.key === key)!;
      expect(spec).toMatchObject({ appId: 'ISOLATION', kind: 'NetworkBlock', minRole: 'responder', fourEyes: false });
    }
    const draft = { networkIps: '203.0.113.7\n198.51.100.1', networkTtl: '14400' } as Parameters<typeof buildPayload>[1];
    expect(buildPayload('network-block', draft)).toEqual({ payload: { op: 'block', ips: ['203.0.113.7', '198.51.100.1'], ttlSecs: 14400 } });
    expect(buildPayload('network-unblock', draft)).toEqual({ payload: { op: 'unblock', ips: ['203.0.113.7', '198.51.100.1'] } });
    expect(buildPayload('network-block', { ...draft, networkIps: '10.0.0.0/8' } as never)).toHaveProperty('error');
  });
});
