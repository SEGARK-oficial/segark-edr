import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { apiError, installFetch, json, sessionRoutes, type Route } from '../../test/mockFetch';
import { renderApp } from '../../test/render';
import {
  FX_AUTOMATION,
  FX_DIGEST,
  FX_HOST,
  FX_METRICS,
  FX_ORDER,
  FX_PRINCIPAL,
  FX_RELEASE,
  FX_TARGETS,
  fxConfirmed,
  fxOrder,
  fxPartial,
  fxSummary,
} from './responseFixtures';
import { receiptText } from './aiLabels';

// Dados fictícios (responseFixtures.ts).

vi.setConfig({ testTimeout: 30_000 });

function routes(role: 'analyst' | 'responder' | 'admin', extra: Route[] = []): Route[] {
  return [
    ...sessionRoutes(role),
    ...extra,
    ['GET', `/api/ai/response-orders/${FX_ORDER}`, () => json(200, fxOrder())],
    ['GET', '/api/ai/response-orders/metrics', () => json(200, FX_METRICS)],
    ['GET', '/api/ai/response-orders/targets', () => json(200, FX_TARGETS)],
    ['GET', '/api/ai/response-orders', () => json(200, { items: [fxSummary()], total: 1, limit: 50, offset: 0, automation: FX_AUTOMATION })],
  ];
}

describe('Resposta coordenada: a ordem', () => {
  it('shows five steps, one next step, and approves only after acknowledging the shared identity', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('responder', [['POST', `/api/ai/response-orders/${FX_ORDER}/approve`, () => json(200, fxOrder({ state: 'approved' }))]]),
    );
    renderApp(`/ai/resposta/${FX_ORDER}`);
    expect(await screen.findByRole('heading', { level: 1, name: /Resposta coordenada/ })).toBeInTheDocument();
    const steps = screen.getByRole('navigation', { name: 'Etapas da resposta coordenada' });
    expect(within(steps).getAllByRole('listitem')).toHaveLength(5);
    expect(within(steps).getByText(/Autorizar/).closest('li')).toHaveAttribute('aria-current', 'step');
    // the three layers and what is not touched
    expect(screen.getByRole('heading', { name: 'Camadas' })).toBeInTheDocument();
    expect(screen.getByText(/busca-local/)).toBeInTheDocument();
    expect(screen.getByText('Dependências compartilhadas')).toBeInTheDocument();
    // one next step: approve, disabled until the shared impact is acknowledged
    const next = screen.getByRole('region', { name: 'Próximo passo' });
    const approve = within(next).getByRole('button', { name: 'Autorizar esta ordem…' });
    expect(approve).toBeDisabled();
    await user.click(within(next).getByRole('checkbox'));
    expect(approve).toBeEnabled();
    await user.click(approve);
    const dialog = await screen.findByRole('dialog', { name: 'Autorizar a resposta coordenada' });
    expect(within(dialog).getByText(/Gateway MCP/)).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Autorizar' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/response-orders/${FX_ORDER}/approve`)).toHaveLength(1));
    expect(mock.to('POST', `/api/ai/response-orders/${FX_ORDER}/approve`)[0].body).toEqual({ revision: 1, digest: FX_DIGEST, ack_shared_impact: true });
  });

  it('the requester sees why they cannot approve', async () => {
    installFetch(
      routes('responder', [
        ['GET', `/api/ai/response-orders/${FX_ORDER}`, () => json(200, fxOrder({ permissions: { ...fxOrder().permissions, approve: false, approve_blocker: 'requester' } }))],
      ]),
    );
    renderApp(`/ai/resposta/${FX_ORDER}`);
    expect(await screen.findByText(/Você pediu esta ordem/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Autorizar/ })).not.toBeInTheDocument();
  });

  it('partial: identity accepted is not proof; the next step rereads the provider', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('responder', [
        ['GET', `/api/ai/response-orders/${FX_ORDER}`, () => json(200, fxPartial())],
        ['POST', `/api/ai/response-orders/${FX_ORDER}/reconcile`, () => json(200, fxConfirmed())],
      ]),
    );
    renderApp(`/ai/resposta/${FX_ORDER}`);
    expect(await screen.findByText(/2 de 3 camadas com prova/)).toBeInTheDocument();
    // a região viva existe desde o início e fica vazia: o estado ao abrir não é anunciado
    const live = screen.getByRole('status', { name: 'Mudanças da ordem' });
    expect(live).toHaveAttribute('aria-live', 'polite');
    expect(live).toBeEmptyDOMElement();
    expect(screen.getByText(/Pedido aceito pelo provedor, sem efeito visível/)).toBeInTheDocument();
    expect(screen.getByText(/sem prova em Identidade e SaaS/)).toBeInTheDocument();
    const next = screen.getByRole('region', { name: 'Próximo passo' });
    // one next step at a time: reread, not release
    expect(within(next).queryByRole('button', { name: /liberação/ })).not.toBeInTheDocument();
    await user.click(within(next).getByRole('button', { name: 'Reler o provedor' }));
    await user.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Reler agora' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/response-orders/${FX_ORDER}/reconcile`)).toHaveLength(1));
    expect(await screen.findByText(/Contida e confirmada em todas as camadas/)).toBeInTheDocument();
    // a mudança de estado e o recibo da camada são anunciados, e o foco não se perde com o botão que sumiu
    expect(live).toHaveTextContent(/Resposta coordenada: .*Identidade e SaaS: Confirmada, recibo recebido\./);
    const region = screen.getByRole('region', { name: 'Próximo passo' });
    // o foco fica no próximo passo (no botão da etapa seguinte, ou na própria região quando o botão some)
    await vi.waitFor(() => expect(region.contains(document.activeElement)).toBe(true));
  });

  it('a receipt without the process list never reads as "2 de 0"', async () => {
    installFetch(routes('responder', [['GET', `/api/ai/response-orders/${FX_ORDER}`, () => json(200, fxConfirmed())]]));
    renderApp(`/ai/resposta/${FX_ORDER}`);
    expect(await screen.findByText('2 processos confirmados (o recibo não trouxe a lista).')).toBeInTheDocument();
    expect(document.body).not.toHaveTextContent(/de 0 processo/);
    expect(receiptText({ confirmed: 2, processes: [1, 2, 3] })).toBe('2 de 3 processos confirmados');
    // a lista do recibo é cortada (256): o total é o do agente
    expect(receiptText({ confirmed: 298, processes: [1, 2, 3], processes_total: 300 })).toBe('298 de 300 processos confirmados');
    expect(receiptText({ confirmed: 0, processes: [] })).toMatch(/nada foi confirmado como encerrado/);
  });

  it('confirmed: release is a new order with a reason, and the page moves to it', async () => {
    const user = userEvent.setup();
    const mock = installFetch(
      routes('responder', [
        ['GET', `/api/ai/response-orders/${FX_ORDER}`, () => json(200, fxConfirmed())],
        ['GET', `/api/ai/response-orders/${FX_RELEASE}`, () => json(200, fxOrder({ id: FX_RELEASE, kind: 'release', sequence: 8, releases: { id: FX_ORDER, order_id: 'rco-0123456789abcdef' } }))],
        ['POST', `/api/ai/response-orders/${FX_ORDER}/release`, () => json(201, fxOrder({ id: FX_RELEASE, kind: 'release', sequence: 8 }))],
      ]),
    );
    renderApp(`/ai/resposta/${FX_ORDER}`);
    expect(await screen.findByText(/Do clique ao último efeito: 2,3 s/)).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Preparar a liberação…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Preparar a ordem de liberação' });
    expect(within(dialog).getByText(/Processos encerrados não voltam/)).toBeInTheDocument();
    await user.type(within(dialog).getByRole('textbox'), 'falso positivo confirmado');
    await user.click(within(dialog).getByRole('button', { name: 'Preparar a liberação' }));
    await vi.waitFor(() => expect(mock.to('POST', `/api/ai/response-orders/${FX_ORDER}/release`)).toHaveLength(1));
    const body = mock.to('POST', `/api/ai/response-orders/${FX_ORDER}/release`)[0].body as { order_id: string; reason: string };
    expect(body.reason).toBe('falso positivo confirmado');
    expect(body.order_id).toMatch(/^rco-[0-9a-f]{16}$/);
    expect(await screen.findByRole('heading', { level: 1, name: /Liberação/ })).toBeInTheDocument();
  });
});

describe('Resposta coordenada: preparar e listar', () => {
  it('prepares from a detection with the three layers and a grant', async () => {
    const user = userEvent.setup();
    const mock = installFetch(routes('responder', [['POST', '/api/ai/response-orders', () => json(201, fxOrder())]]));
    renderApp(`/ai/resposta/nova?device=${FX_HOST}&detection=bhv-a1b2c3d4e5f60718&instance=1a2b3c4d:4242:90012&host=dev-ficticio-01`);
    expect(await screen.findByRole('heading', { level: 1, name: 'Preparar a resposta coordenada' })).toBeInTheDocument();
    await user.type(screen.getByRole('textbox', { name: /Motivo/ }), 'IR-2026-077 (fictício)');
    await user.click(screen.getByRole('checkbox', { name: /Identidade e SaaS/ }));
    await user.selectOptions(await screen.findByRole('combobox', { name: /Ação/ }), 'revoke_delegated_grant');
    const submit = screen.getByRole('button', { name: 'Preparar e simular' });
    expect(submit).toBeDisabled(); // the grant is required to revoke
    await user.selectOptions(screen.getByRole('combobox', { name: /Concessão/ }), 'g0000000-0000-4000-8000-000000000001');
    await user.click(submit);
    await vi.waitFor(() => expect(mock.to('POST', '/api/ai/response-orders')).toHaveLength(1));
    const body = mock.to('POST', '/api/ai/response-orders')[0].body as Record<string, unknown>;
    expect(body).toMatchObject({
      source: { device_id: FX_HOST, detection_id: 'bhv-a1b2c3d4e5f60718' },
      layers: {
        gateway: { scope: 'ai_instance' },
        endpoint: true,
        identity: { principal_id: FX_PRINCIPAL, action: 'revoke_delegated_grant', grant_id: 'g0000000-0000-4000-8000-000000000001' },
      },
    });
    expect(await screen.findByRole('heading', { level: 1, name: /Resposta coordenada/ })).toBeInTheDocument();
  });

  it('escalating to the whole host asks for the recovery plan', async () => {
    const user = userEvent.setup();
    installFetch(routes('responder', [['POST', '/api/ai/response-orders', () => apiError(409, 'target_in_use', 'já há ordem aberta')]]));
    renderApp(`/ai/resposta/nova?device=${FX_HOST}&detection=bhv-a1b2c3d4e5f60718`);
    await user.type(await screen.findByRole('textbox', { name: /Motivo/ }), 'IR-2026-078 (fictício)');
    await user.click(screen.getByRole('radio', { name: /O host inteiro/ }));
    const submit = screen.getByRole('button', { name: 'Preparar e simular' });
    expect(submit).toBeDisabled();
    await user.type(screen.getByRole('textbox', { name: /Plano de recuperação/ }), 'Liberar após a coleta de evidências.');
    await user.click(submit);
    expect(await screen.findByRole('alert')).toHaveTextContent(/já há ordem aberta/);
  });

  it('lists orders with the state per layer, the latency against the target and the automation off', async () => {
    installFetch(routes('analyst'));
    renderApp('/ai/resposta?tab=coordenada');
    expect(await screen.findByRole('link', { name: 'Contenção #7' })).toBeInTheDocument();
    expect(screen.getByRole('list', { name: 'Camadas da ordem #7' })).toHaveTextContent(/Identidade e SaaS: Pendente/);
    expect(await screen.findByText('dentro da meta')).toBeInTheDocument();
    expect(screen.getByText('Resposta automática: desligada')).toBeInTheDocument();
  });

  it('an analyst cannot prepare', async () => {
    installFetch(routes('analyst'));
    renderApp(`/ai/resposta/nova?principal=${FX_PRINCIPAL}`);
    expect(await screen.findByText(/para preparar uma ordem/)).toBeInTheDocument();
  });
});
