import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import {
  FX_ENFORCEMENT,
  FX_EXCEPTION,
  FX_EXCEPTIONS,
  FX_LEARNED,
  FX_OVERVIEW,
  FX_PROPOSAL,
  fxException,
  fxProposal,
} from '../../src/pages/ai/execTrustFixtures';

/*
 * Confiança no exec (fase 4B) na console contra uma API SIMULADA (page.route) e DADOS FICTÍCIOS
 * (src/pages/ai/execTrustFixtures.ts): axe (WCAG 2.0/2.1/2.2 A e AA automatizáveis) no perfil proposto com o diff, nas
 * exceções com o pedido e a aprovação por teclado, no painel de contenção × prevenção e na cobertura; tema escuro e
 * 320 px. Não substitui a verificação manual com leitor de tela.
 */

type Role = 'analyst' | 'responder' | 'admin';

function user(role: Role) {
  return {
    id: '11111111-1111-4111-8111-111111111111',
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

type Handler = (url: URL, method: string, body: unknown) => unknown;

async function mockApi(page: Page, role: Role, extra: Record<string, Handler> = {}) {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const u = user(role);
  const routes: Record<string, Handler> = {
    'POST /api/auth/refresh': () => ({ access_token: 'fict', token_type: 'bearer', expires_in: 900, must_change_password: false, user: u }),
    'GET /api/auth/me': () => ({ ...u, tenant: { id: u.tenant_id, slug: 'ficticio', name: 'Cliente fictício' } }),
    'GET /api/ai/exec-trust/overview': () => FX_OVERVIEW,
    'GET /api/ai/exec-trust/proposals': () => ({ items: [fxProposal()], current_rev: '2026-12-20.1' }),
    [`GET /api/ai/exec-trust/proposals/${FX_PROPOSAL}`]: () => fxProposal(),
    'GET /api/ai/exec-trust/learned': () => FX_LEARNED,
    'GET /api/ai/exec-trust/exceptions': () => FX_EXCEPTIONS,
    'GET /api/ai/exec-trust/enforcement': () => FX_ENFORCEMENT,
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
      const raw = route.request().postData();
      const body = raw ? JSON.parse(raw) : null;
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(handler(url, route.request().method(), body)) });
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

test('perfil proposto: diff, aprovação por teclado presa ao resumo (axe, escuro, 320 px)', async ({ page }) => {
  let approved: unknown = null;
  const errors = await mockApi(page, 'admin', {
    [`POST /api/ai/exec-trust/proposals/${FX_PROPOSAL}/approve`]: (_u, _m, body) => {
      approved = body;
      return fxProposal({ status: 'published', published_rev: '2026-12-20.estrito-3' });
    },
  });
  await page.goto(`/ai/confianca?proposta=${FX_PROPOSAL}`);
  await expect(page.getByRole('heading', { level: 1, name: 'Políticas e cobertura' })).toBeVisible();
  await expect(page.getByRole('table', { name: 'Regras que a proposta acrescenta' }).getByRole('row')).toHaveCount(4);
  await expect(page.getByRole('table', { name: /Sujeitos aprendidos/ })).toBeVisible();
  await axe(page, 'perfil proposto');

  const approve = page.getByRole('button', { name: 'Aprovar e publicar…' });
  await approve.focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Aprovar o perfil estrito e publicar a nova revisão' });
  await expect(dialog).toBeVisible();
  await axe(page, 'confirmação da aprovação');
  await dialog.getByRole('button', { name: 'Aprovar e publicar' }).click();
  await expect.poll(() => approved).toEqual({ digest: 'd1'.repeat(32), note: null });

  await narrow(page, 'perfil proposto');
  await dark(page);
  await axe(page, 'perfil proposto (escuro)');
  expect(errors).toEqual([]);
});

test('exceções: pedido pelo teclado e aprovação por outra pessoa (axe, escuro, 320 px)', async ({ page }) => {
  let requested: unknown = null;
  let approved = false;
  const errors = await mockApi(page, 'admin', {
    'POST /api/ai/exec-trust/exceptions': (_u, _m, body) => {
      requested = body;
      return fxException({ exception_id: 'exc-3' });
    },
    [`POST /api/ai/exec-trust/exceptions/${FX_EXCEPTION}/approve`]: () => {
      approved = true;
      return fxException({ state: 'active' });
    },
  });
  await page.goto('/ai/confianca?tab=excecoes');
  const table = page.getByRole('table', { name: /Exceções temporárias/ });
  await expect(table.getByRole('row')).toHaveCount(4);
  await axe(page, 'exceções');

  await page.getByRole('textbox', { name: 'Caminho' }).fill('/home/ficticio/bin/exportar');
  await page.getByRole('textbox', { name: 'Justificativa' }).fill('migração de dados (fictícia)');
  const days = page.getByRole('spinbutton', { name: 'Validade em dias' });
  await days.fill('120');
  await expect(page.getByText('De 1 a 90 dias.')).toBeVisible();
  await axe(page, 'pedido com validade inválida');
  await days.fill('14');
  await page.getByRole('button', { name: 'Pedir exceção' }).focus();
  await page.keyboard.press('Enter');
  await expect.poll(() => requested).toEqual({
    match: { path: '/home/ficticio/bin/exportar' },
    uids: null,
    reason: 'migração de dados (fictícia)',
    ticket: null,
    valid_days: 14,
  });
  await expect(page.getByRole('status').filter({ hasText: 'Exceção exc-3 pedida' })).toBeVisible();

  await table.getByRole('row').nth(1).getByRole('button', { name: 'Aprovar…' }).click();
  const dialog = page.getByRole('dialog', { name: 'Aprovar a exceção exc-2' });
  await expect(dialog).toBeVisible();
  await axe(page, 'confirmação da exceção');
  await dialog.getByRole('button', { name: 'Aprovar e publicar' }).click();
  await expect.poll(() => approved).toBe(true);

  await narrow(page, 'exceções');
  await dark(page);
  await axe(page, 'exceções (escuro)');
  expect(errors).toEqual([]);
});

test('contenção × prevenção e cobertura (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst');
  await page.goto('/ai/confianca?tab=contencao');
  await expect(page.getByRole('table', { name: 'Contenção e prevenção por host no período' })).toBeVisible();
  await expect(page.getByText(/A contenção nunca conta como prevenção/)).toBeVisible();
  await axe(page, 'contenção e prevenção');
  await narrow(page, 'contenção e prevenção');

  await page.goto('/ai/confianca?tab=cobertura');
  await expect(page).toHaveURL(/\/ai\/politicas\?tab=cobertura&secao=execucao/);
  await expect(page.getByRole('table', { name: 'Entrega da política por host' })).toBeVisible();
  await expect(page.getByText('O agente não aplica', { exact: true })).toBeVisible();
  await dark(page);
  await axe(page, 'cobertura (escuro)');
  await narrow(page, 'cobertura (escuro)');
  expect(errors).toEqual([]);
});
