import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import {
  FX_ACCESS,
  FX_ACCESSES,
  FX_CAPTURE,
  FX_ERASURES,
  FX_GRANTS,
  FX_KEY_CODE,
  FX_KEY_WEB,
  FX_SEARCH,
  FX_TREE,
  FX_TREE_MISSING,
  fxSessionDetail,
  fxSessions,
  fxSettings,
  fxWebDetail,
} from '../../src/pages/ai/conversationFixtures';

/*
 * Sessões de IA (investigação de conversas com IA) contra uma API SIMULADA (page.route) e DADOS FICTÍCIOS
 * (src/pages/ai/conversationFixtures.ts): axe (WCAG 2.0/2.1/2.2 A e AA automatizáveis) na lista, na busca, na
 * privacidade e nas quatro abas da sessão, teclado no diálogo de justificativa, tema escuro e 320 px. Não substitui a
 * verificação manual com leitor de tela.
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

async function mockApi(page: Page, role: Role, granted: boolean, tree = FX_TREE) {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const u = user(role);
  const S = `/api/ai/conversations/sessions/${FX_KEY_CODE}`;
  const routes: Record<string, Handler> = {
    'POST /api/auth/refresh': () => ({ access_token: 'fict', token_type: 'bearer', expires_in: 900, must_change_password: false, user: u }),
    'GET /api/auth/me': () => ({ ...u, tenant: { id: u.tenant_id, slug: 'ficticio', name: 'Cliente fictício' } }),
    'GET /api/ai/conversations/sessions': (url) => fxSessions(url),
    [`GET ${S}`]: (url) => fxSessionDetail(granted, url.searchParams.get('access') === FX_ACCESS.id),
    [`GET ${S}/tree`]: () => tree,
    [`GET /api/ai/conversations/sessions/${FX_KEY_WEB}`]: (url) => fxWebDetail(granted && url.searchParams.get('access') === FX_ACCESS.id),
    'GET /api/ai/conversations/settings': () => fxSettings(granted),
    'GET /api/ai/conversations/capture': () => FX_CAPTURE,
    'GET /api/ai/conversations/grants': () => ({ items: FX_GRANTS }),
    'GET /api/ai/conversations/accesses': () => ({ items: FX_ACCESSES }),
    'GET /api/ai/conversations/erasures': () => ({ items: FX_ERASURES }),
    'GET /api/users': () => ({ items: [{ ...user('analyst'), id: '44444444-4444-4444-8444-444444444444', username: 'diego', full_name: 'Diego Exemplo (fictício)' }], total: 1, limit: 200, offset: 0 }),
    'POST /api/ai/conversations/access': () => FX_ACCESS,
    'POST /api/ai/conversations/search': () => FX_SEARCH,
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

test('lista: colunas de volume, painel de risco que filtra pelo teclado (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst', false);
  await page.goto('/ai/conversas');
  await expect(page.getByRole('heading', { level: 1, name: 'Sessões de IA' })).toBeVisible();
  await expect(page.getByRole('table', { name: /Sessões de IA/ }).getByRole('row')).toHaveCount(5);
  await expect(page.getByText(/parte da sessão/)).toBeVisible();
  await axe(page, 'lista');
  const tile = page.getByRole('button', { name: /Ferramenta destrutiva/ });
  await tile.focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(/risk=destructive/);
  await expect(page.getByRole('table', { name: /Sessões de IA/ }).getByRole('row')).toHaveCount(2);
  await narrow(page, 'lista filtrada');
  await dark(page);
  await axe(page, 'lista (escuro)');
  await page.goto('/ai/conversas?tab=busca');
  await expect(page.getByText(/precisa da permissão/)).toBeVisible();
  await axe(page, 'busca sem permissão');
  expect(errors).toEqual([]);
});

test('sessão sem permissão: só metadados nas quatro abas (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst', false);
  await page.goto(`/ai/conversas/${FX_KEY_CODE}`);
  await expect(page.locator('p.conv-banner')).toContainText('Conteúdo restrito');
  await expect(page.getByText(/faturas ORDER BY/)).toHaveCount(0);
  await axe(page, 'conversa restrita');
  await narrow(page, 'conversa restrita');
  for (const [tab, label] of [
    ['Árvore de chamadas', 'árvore'],
    ['Linha do tempo', 'linha do tempo'],
    ['Risco', 'risco'],
  ] as const) {
    await page.getByRole('tab', { name: tab }).click();
    await axe(page, label);
  }
  await narrow(page, 'risco');
  await dark(page);
  await page.getByRole('tab', { name: 'Árvore de chamadas' }).click();
  await expect(page.getByText('db.interno.example:5432')).toBeVisible();
  await axe(page, 'árvore (escuro)');
  await narrow(page, 'árvore (escuro)');
  expect(errors).toEqual([]);
});

test('ver conteúdo: justificativa pelo teclado, foco preso, conteúdo com a marca da máscara (axe, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst', true);
  await page.goto(`/ai/conversas/${FX_KEY_CODE}`);
  const open = page.getByRole('button', { name: 'Ver conteúdo…' });
  await open.focus();
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog', { name: 'Ver o conteúdo desta sessão' });
  await expect(dialog).toBeVisible();
  await axe(page, 'diálogo da justificativa');
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(open).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(dialog.getByRole('textbox', { name: /Justificativa/ })).toBeFocused();
  await page.keyboard.type(FX_ACCESS.justification);
  await page.keyboard.press('Tab');
  await page.keyboard.press('Tab');
  await page.keyboard.press('Enter');
  await expect(page.locator('p.conv-banner')).toContainText('acesso registrado');
  await expect(page.locator('mark.conv-mask').first()).toHaveText(/\[[A-Z_]+\]/);
  // a chamada negada já vem aberta (argumentos e decisão); o teclado fecha e reabre
  const card = page.locator('details.conv-tool-denied');
  await expect(card).toHaveAttribute('open', '');
  await expect(card).toContainText('git push --force');
  await expect(card).toContainText('no cliente de IA');
  await card.locator('summary.conv-tool-summary').focus();
  await page.keyboard.press('Enter');
  await expect(card).not.toHaveAttribute('open', '');
  await page.keyboard.press('Enter');
  await expect(card).toHaveAttribute('open', '');
  await axe(page, 'conversa com conteúdo');
  await narrow(page, 'conversa com conteúdo');
  await dark(page);
  await axe(page, 'conversa com conteúdo (escuro)');
  expect(errors).toEqual([]);
});

test('privacidade: concessões, trilha de acesso e exclusão por titular (axe, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'admin', false);
  await page.goto('/ai/conversas?tab=privacidade');
  await expect(page.getByRole('table', { name: /Concessões/ })).toContainText('Diego Exemplo');
  await expect(page.getByRole('table', { name: /Acessos ao conteúdo/ })).toContainText('git push --force');
  await axe(page, 'privacidade');
  await narrow(page, 'privacidade');
  await dark(page);
  await axe(page, 'privacidade (escuro)');
  expect(errors).toEqual([]);
});

test('unificação por turno: um item por fato, selo de fontes e eventos de origem pelo teclado (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst', false);
  await page.goto(`/ai/conversas/${FX_KEY_CODE}`);
  await expect(page.getByRole('article', { name: /^Pergunta/ })).toHaveCount(1);
  await expect(page.getByRole('heading', { name: 'Turno 2' })).toHaveCount(0);
  await expect(page.getByRole('list', { name: 'Marcos da sessão' })).toContainText('Sessão encerrada');
  const prompt = page.getByRole('article', { name: /^Pergunta/ });
  await expect(prompt.locator('.conv-sources')).toHaveText(/histórico \+ ao vivo/);
  const origin = prompt.locator('details.conv-origin > summary');
  await origin.focus();
  await page.keyboard.press('Enter');
  const list = prompt.getByRole('list', { name: /Eventos de origem/ });
  await expect(list).toContainText('Ao vivo, pelo cliente');
  await expect(list).toContainText('event_id do agente');
  await axe(page, 'eventos de origem');
  await narrow(page, 'eventos de origem');
  await page.getByRole('tab', { name: 'Linha do tempo' }).click();
  await expect(page.getByRole('list', { name: 'Linha do tempo da sessão' })).toContainText('Sessão iniciada');
  await axe(page, 'linha do tempo com marcos');
  await dark(page);
  await axe(page, 'linha do tempo com marcos (escuro)');
  expect(errors).toEqual([]);
});

test('árvore sem processos no data lake: explica e oferece os pivôs (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst', false, FX_TREE_MISSING);
  await page.goto(`/ai/conversas/${FX_KEY_CODE}?tab=arvore`);
  const box = page.locator('section.conv-missing');
  await expect(box.getByRole('heading', { name: 'Processos fora do data lake' })).toBeVisible();
  const find = box.getByRole('link', { name: 'Procurar o processo na busca de eventos' });
  await expect(find).toHaveAttribute('href', /process_guid/);
  await find.focus();
  await expect(find).toBeFocused();
  await axe(page, 'árvore sem processos');
  await narrow(page, 'árvore sem processos');
  await dark(page);
  await axe(page, 'árvore sem processos (escuro)');
  expect(errors).toEqual([]);
});
