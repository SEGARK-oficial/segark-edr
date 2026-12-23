import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import {
  FX_AUTOMATION,
  FX_HOST,
  FX_METRICS,
  FX_ORDER,
  FX_TARGETS,
  fxConfirmed,
  fxOrder,
  fxPartial,
  fxSummary,
} from '../../src/pages/ai/responseFixtures';

/*
 * Resposta coordenada de IA (fase 3C) na console contra uma API SIMULADA (page.route) e DADOS FICTÍCIOS
 * (src/pages/ai/responseFixtures.ts): axe (WCAG 2.0/2.1/2.2 A e AA automatizáveis) na lista, na preparação e na ordem
 * (aguardando autorização, parcial e confirmada), teclado, tema escuro e 320 px. Não substitui a verificação manual
 * com leitor de tela.
 */

type Role = 'analyst' | 'responder' | 'admin';

function user(role: Role) {
  return {
    id: '33333333-3333-4333-8333-333333333333',
    tenant_id: '99999999-9999-4999-8999-999999999999',
    username: 'carla',
    full_name: 'Carla Exemplo (fictícia)',
    email: null,
    role,
    is_platform_admin: false,
    disabled: false,
    must_change_password: false,
    last_login_at: '2026-12-20T08:00:00Z',
    created_at: '2026-10-01T12:00:00Z',
  };
}

type Handler = (url: URL, method: string) => unknown;

async function mockApi(page: Page, role: Role, extra: Record<string, Handler> = {}) {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const u = user(role);
  const routes: Record<string, Handler> = {
    'POST /api/auth/refresh': () => ({ access_token: 'fict', token_type: 'bearer', expires_in: 900, must_change_password: false, user: u }),
    'GET /api/auth/me': () => ({ ...u, tenant: { id: u.tenant_id, slug: 'ficticio', name: 'Cliente fictício' } }),
    'GET /api/ai/response-orders': () => ({ items: [fxSummary(), fxSummary({ id: 'x2', order_id: 'rco-feedfacecafebeef', sequence: 6, state: 'confirmed', layers: [{ layer: 'gateway', state: 'confirmed' }, { layer: 'endpoint', state: 'confirmed' }, { layer: 'identity', state: 'confirmed' }] })], total: 2, limit: 50, offset: 0, automation: FX_AUTOMATION }),
    'GET /api/ai/response-orders/metrics': () => FX_METRICS,
    'GET /api/ai/response-orders/targets': () => FX_TARGETS,
    [`GET /api/ai/response-orders/${FX_ORDER}`]: () => fxOrder(),
    ...extra,
  };
  await page.route(
    (url) => url.pathname.startsWith('/api/'),
    async (route: Route) => {
      const url = new URL(route.request().url());
      const key = `${route.request().method()} ${url.pathname}`;
      const handler = routes[key];
      if (!handler) {
        await route.fulfill({ status: 404, contentType: 'application/json', body: JSON.stringify({ error: { code: 'not_found', message: `no mock for ${key}` } }) });
        return;
      }
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(handler(url, route.request().method())) });
    },
  );
  return errors;
}

async function settle(page: Page) {
  await page.evaluate(async () => {
    await Promise.all(document.getAnimations().map((a) => a.finished.catch(() => undefined)));
  });
}

async function axe(page: Page, label: string) {
  await settle(page);
  const result = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa']).analyze();
  expect(result.passes.length, `axe avaliou regras em ${label}`).toBeGreaterThan(10);
  const summary = result.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(' ')).slice(0, 3).join(' | ')}`);
  expect(summary, `axe em ${label}`).toEqual([]);
}

async function narrow(page: Page, label: string) {
  await page.setViewportSize({ width: 320, height: 800 });
  await settle(page);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow, `rolagem horizontal da página em 320 px (${label})`).toBeLessThanOrEqual(0);
  await axe(page, `${label} a 320 px`);
  await page.setViewportSize({ width: 1280, height: 900 });
}

async function dark(page: Page) {
  await page.evaluate(() => {
    window.localStorage.setItem('openedr.theme', 'dark');
    document.documentElement.dataset.theme = 'dark';
  });
}

test.use({ reducedMotion: 'reduce', viewport: { width: 1280, height: 900 } });

test('ordem aguardando autorização: etapas, camadas, não tocado e reconhecimento por teclado (axe, escuro, 320 px)', async ({ page }) => {
  let approved: unknown = null;
  const errors = await mockApi(page, 'responder', {
    [`POST /api/ai/response-orders/${FX_ORDER}/approve`]: () => {
      approved = true;
      return fxOrder({ state: 'approved', permissions: { ...fxOrder().permissions, approve: false, execute: true } });
    },
  });
  await page.goto(`/ai/resposta/${FX_ORDER}`);
  await expect(page.getByRole('heading', { level: 1, name: /Resposta coordenada/ })).toBeVisible();
  await expect(page.getByRole('navigation', { name: 'Etapas da resposta coordenada' }).getByRole('listitem')).toHaveCount(5);
  await expect(page.getByText(/busca-local/)).toBeVisible();
  await axe(page, 'ordem aguardando autorização');

  // keyboard: tick the acknowledgement, then authorize
  const ack = page.getByRole('checkbox', { name: /outro agente usa esta identidade/ });
  await ack.focus();
  await page.keyboard.press('Space');
  await expect(ack).toBeChecked();
  await page.keyboard.press('Tab');
  await expect(page.getByRole('button', { name: 'Autorizar esta ordem…' })).toBeFocused();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Autorizar a resposta coordenada' });
  await expect(dialog).toBeVisible();
  await axe(page, 'confirmação da autorização');
  await dialog.getByRole('button', { name: 'Autorizar' }).click();
  await expect.poll(() => approved).toBe(true);
  await expect(page.getByRole('button', { name: 'Executar em todas as camadas…' })).toBeVisible();

  await narrow(page, 'ordem autorizada');
  await dark(page);
  await axe(page, 'ordem autorizada (escuro)');
  expect(errors).toEqual([]);
});

test('ordem parcial e confirmada: prova por camada e global só com todas (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'responder', { [`GET /api/ai/response-orders/${FX_ORDER}`]: () => fxPartial() });
  await page.goto(`/ai/resposta/${FX_ORDER}`);
  await expect(page.getByText('2 de 3 camadas com prova.')).toBeVisible();
  await expect(page.getByText(/sem efeito visível na releitura/)).toBeVisible();
  await axe(page, 'ordem parcial');
  await narrow(page, 'ordem parcial');

  await page.unroute((url) => url.pathname.startsWith('/api/'));
  await mockApi(page, 'responder', { [`GET /api/ai/response-orders/${FX_ORDER}`]: () => fxConfirmed() });
  await page.goto(`/ai/resposta/${FX_ORDER}`);
  await expect(page.getByText('3 de 3 camadas com prova.')).toBeVisible();
  await dark(page);
  await axe(page, 'ordem confirmada (escuro)');
  await narrow(page, 'ordem confirmada (escuro)');
  expect(errors).toEqual([]);
});

test('lista e preparação a partir da detecção (axe, teclado, escuro, 320 px)', async ({ page }) => {
  let prepared: Record<string, unknown> | null = null;
  const errors = await mockApi(page, 'responder', {
    'POST /api/ai/response-orders': () => {
      prepared = {};
      return fxOrder();
    },
  });
  await page.goto('/ai/resposta?tab=coordenada');
  await expect(page.getByRole('link', { name: 'Contenção #7' })).toBeVisible();
  await expect(page.getByText('dentro da meta')).toBeVisible();
  await axe(page, 'resposta coordenada');
  await narrow(page, 'resposta coordenada');

  await page.goto(`/ai/resposta/nova?device=${FX_HOST}&detection=bhv-a1b2c3d4e5f60718&instance=1a2b3c4d:4242:90012&host=dev-ficticio-01`);
  await expect(page.getByRole('heading', { level: 1, name: 'Preparar a resposta coordenada' })).toBeVisible();
  await page.getByRole('textbox', { name: /Motivo/ }).fill('IR-2026-077 (fictício)');
  const identity = page.getByRole('checkbox', { name: /Identidade e SaaS/ });
  await identity.focus();
  await page.keyboard.press('Space');
  await expect(page.getByRole('combobox', { name: /Identidade/ })).toBeVisible();
  await axe(page, 'preparação com as três camadas');
  await dark(page);
  await axe(page, 'preparação (escuro)');
  await narrow(page, 'preparação (escuro)');
  await page.getByRole('button', { name: 'Preparar e simular' }).click();
  await expect.poll(() => prepared).not.toBeNull();
  await expect(page).toHaveURL(new RegExp(`/ai/resposta/${FX_ORDER}$`));
  expect(errors).toEqual([]);
});
