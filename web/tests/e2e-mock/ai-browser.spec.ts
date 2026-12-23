import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import { FX_BR_COVERAGE, FX_BR_SIMULATION, FX_TOKENS, FX_TOKEN_TEXT, fxBrowserPolicy, fxDecisions, fxNetwork } from '../../src/pages/ai/browserFixtures';

/*
 * Navegador e dados (fase 4A) na console contra uma API SIMULADA (page.route) e DADOS FICTÍCIOS
 * (src/pages/ai/browserFixtures.ts): axe (WCAG 2.0/2.1/2.2 A e AA automatizáveis) nas cinco abas, teclado, tema
 * escuro e 320 px. Não substitui a verificação manual com leitor de tela.
 */

type Role = 'analyst' | 'admin';
type Handler = (url: URL, method: string) => unknown;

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

async function mockApi(page: Page, role: Role, extra: Record<string, Handler> = {}) {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const u = user(role);
  const routes: Record<string, Handler> = {
    'POST /api/auth/refresh': () => ({ access_token: 'fict', token_type: 'bearer', expires_in: 900, must_change_password: false, user: u }),
    'GET /api/auth/me': () => ({ ...u, tenant: { id: u.tenant_id, slug: 'ficticio', name: 'Cliente fictício' } }),
    'GET /api/ai/browser/coverage': () => FX_BR_COVERAGE,
    'GET /api/ai/browser/decisions': () => fxDecisions(),
    'GET /api/ai/browser/network': () => fxNetwork(),
    'GET /api/ai/browser/policy': () => fxBrowserPolicy(),
    'GET /api/ai/browser/tokens': () => ({ items: FX_TOKENS }),
    'POST /api/ai/browser/simulate': () => FX_BR_SIMULATION,
    'POST /api/ai/browser/tokens': () => ({ ...FX_TOKENS[0], id: 't2', token: FX_TOKEN_TEXT }),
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

test('cobertura: sem cobertura nunca é bloqueio; contagens batem com as listas (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst');
  await page.goto('/ai/navegador');
  await expect(page).toHaveURL(/\/ai\/politicas\?tab=cobertura&secao=navegador/);
  await expect(page.getByRole('heading', { level: 1, name: 'Políticas e cobertura' })).toBeVisible();
  await expect(page.getByText('2 instalações cobertas', { exact: false })).toBeVisible();
  await expect(page.getByRole('table', { name: /Instalações da extensão/ }).getByRole('row')).toHaveCount(1 + FX_BR_COVERAGE.items.length);
  await expect(page.getByRole('table', { name: 'Navegadores sem a extensão' }).getByRole('row')).toHaveCount(1 + FX_BR_COVERAGE.gaps.length);
  await axe(page, 'cobertura');
  await narrow(page, 'cobertura');
  await dark(page);
  await axe(page, 'cobertura (escuro)');
  expect(errors).toEqual([]);
});

test('decisões e destinos de rede: só metadados, filtros pelo teclado (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst');
  await page.goto('/ai/navegador?tab=decisoes');
  await expect(page.getByRole('table', { name: /Decisões da extensão/ }).getByRole('row')).toHaveCount(5);
  const account = page.getByRole('combobox', { name: 'Conta' });
  await account.focus();
  await account.selectOption('personal');
  await expect(page).toHaveURL(/account=personal/);
  await axe(page, 'decisões');
  await narrow(page, 'decisões');

  await page.goto('/ai/navegador?tab=rede');
  await expect(page.getByText('api.modelo-ficticio.example')).toBeVisible();
  await expect(page.getByText(/um de: a\.exemplo-ficticio\.example/)).toBeVisible();
  await axe(page, 'destinos de rede');
  await dark(page);
  await axe(page, 'destinos de rede (escuro)');
  await narrow(page, 'destinos de rede (escuro)');
  expect(errors).toEqual([]);
});

test('política e distribuição: simulação e token de uma vez só (axe, teclado, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'admin');
  await page.goto('/ai/navegador?tab=politica');
  await expect(page.getByText('Revisão vigente')).toBeVisible();
  await page.getByRole('button', { name: 'Simular' }).click();
  await expect(page.getByRole('region', { name: 'Resultado da simulação' })).toContainText('Recusada');
  await axe(page, 'política');
  await narrow(page, 'política');

  await page.goto('/ai/navegador?tab=distribuicao');
  const issue = page.getByRole('button', { name: 'Emitir token…' });
  await issue.focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Emitir um token de ingestão' });
  await expect(dialog).toBeVisible();
  await axe(page, 'confirmação do token');
  await dialog.getByRole('button', { name: 'Emitir' }).click();
  await expect(page.getByText(FX_TOKEN_TEXT)).toBeVisible();
  await axe(page, 'distribuição');
  await dark(page);
  await narrow(page, 'distribuição (escuro)');
  expect(errors).toEqual([]);
});
