import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import {
  FX_AGENT,
  FX_CONN_COPILOT,
  FX_CONN_ENTRA,
  FX_CONNECTORS,
  FX_EXCESSIVE,
  FX_SPECS,
  forAnalyst,
  fxAgentDetail,
  fxCopilotConnector,
  fxEntraConnector,
  fxExcessiveDetail,
  fxIdentityList,
} from '../../src/pages/ai/aiIdentityFixtures';

/*
 * Identidade e SaaS dos agentes de IA (fase 3B) na console contra uma API SIMULADA (page.route) e DADOS FICTÍCIOS
 * (src/pages/ai/aiIdentityFixtures.ts): axe (WCAG 2.0/2.1/2.2 A e AA automatizáveis) nas abas "Identidades e agentes"
 * e "Conectores" (administrador) e no detalhe, teclado, tema escuro e 320 px. Não substitui a verificação manual com
 * leitor de tela.
 */

type Role = 'analyst' | 'responder' | 'admin';

function user(role: Role) {
  return {
    id: '11111111-1111-4111-8111-111111111111',
    tenant_id: '99999999-9999-4999-8999-999999999999',
    username: 'ana',
    full_name: 'Ana Exemplo (fictícia)',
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
  const admin = role === 'admin';
  const permissions = { approve: admin, link: role !== 'analyst' };
  const routes: Record<string, Handler> = {
    'POST /api/auth/refresh': () => ({ access_token: 'fict', token_type: 'bearer', expires_in: 900, must_change_password: false, user: u }),
    'GET /api/auth/me': () => ({ ...u, tenant: { id: u.tenant_id, slug: 'ficticio', name: 'Cliente fictício' } }),
    'GET /api/ai/identities': (url) =>
      fxIdentityList({ kind: url.searchParams.get('kind'), state: url.searchParams.get('state'), q: url.searchParams.get('q') }),
    [`GET /api/ai/identities/agent/${FX_AGENT}`]: () => fxAgentDetail({ permissions }),
    [`GET /api/ai/identities/principal/${FX_EXCESSIVE}`]: () => fxExcessiveDetail({ permissions }),
    'GET /api/ai/connectors': () => ({ items: admin ? FX_CONNECTORS : FX_CONNECTORS.map(forAnalyst), can_manage: admin }),
    'GET /api/ai/connectors/kinds': () => ({ items: FX_SPECS }),
    ...extra,
  };
  // A predicate, not a glob: the API paths carry ids and query strings (lesson: playwright route glob).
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
  // reflow (1.4.10): no horizontal scroll of the page; wide tables scroll inside their own region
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

test('identidades e agentes: estados, risco e último uso (axe, teclado, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst');
  await page.goto('/ai?tab=identidades');
  const table = page.getByRole('table', { name: 'Agentes e identidades nos provedores' });
  await expect(table).toBeVisible();
  await expect(page.getByRole('note')).toContainText('Um conector não está em dia.');
  await axe(page, '/ai?tab=identidades');

  // keyboard: the state tile is a toggle button and lives in the URL
  const orphan = page.getByRole('button', { name: /Órfãos/ });
  await orphan.focus();
  await page.keyboard.press('Enter');
  await expect(orphan).toHaveAttribute('aria-pressed', 'true');
  await expect(page).toHaveURL(/state=orphan/);
  await expect(table.getByRole('row')).toHaveCount(2);
  await page.keyboard.press('Space');
  await expect(orphan).toHaveAttribute('aria-pressed', 'false');
  await expect(table.getByRole('row')).toHaveCount(5);

  await narrow(page, '/ai?tab=identidades');
  await dark(page);
  await axe(page, '/ai?tab=identidades (escuro)');

  // keyboard: open the detail from the list
  const link = page.getByRole('link', { name: 'Assistente de compras (fictício)' });
  await link.focus();
  await page.keyboard.press('Enter');
  await expect(page).toHaveURL(new RegExp(`/ai/identities/agent/${FX_AGENT}$`));
  await expect(page.getByRole('heading', { level: 1, name: 'Assistente de compras (fictício)' })).toBeVisible();
  expect(errors).toEqual([]);
});

test('detalhe: autoridade por relação, caminho de concessão e vínculos (axe, teclado, escuro, 320 px)', async ({ page }) => {
  let linked = false;
  const errors = await mockApi(page, 'responder', {
    [`GET /api/ai/identities/agent/${FX_AGENT}`]: () => fxAgentDetail({ permissions: { approve: false, link: true } }),
    [`POST /api/ai/identities/agent/${FX_AGENT}/links`]: () => {
      linked = true;
      return fxAgentDetail({ permissions: { approve: false, link: true } });
    },
  });
  await page.goto(`/ai/identities/agent/${FX_AGENT}`);
  await expect(page.getByRole('heading', { level: 1, name: 'Assistente de compras (fictício)' })).toBeVisible();
  await expect(page.getByRole('region', { name: /Autoridade desconhecida/ })).toBeVisible();
  await expect(page.getByRole('list', { name: 'Caminho de concessão de Mail.Send' }).first()).toBeVisible();
  await expect(page.getByText('A ausência de uso não prova ausência de permissão.')).toBeVisible();
  await axe(page, 'detalhe do agente');

  // keyboard only: reach "Vincular a um ativo" with Tab, fill and send
  const open = page.getByRole('button', { name: 'Vincular a um ativo' });
  let reached = false;
  for (let i = 0; i < 120 && !reached; i++) {
    await page.keyboard.press('Tab');
    reached = await open.evaluate((el) => el === document.activeElement);
  }
  expect(reached, 'o botão de vincular é alcançável por Tab').toBe(true);
  await page.keyboard.press('Enter');
  const links = page.getByRole('region', { name: 'Vínculos com o endpoint' });
  await links.getByRole('textbox', { name: /ID do dispositivo/ }).fill('d0000000-0000-4000-8000-00000000a001');
  await links.getByRole('textbox', { name: /ID do ativo de IA/ }).fill('mcp:ficticio');
  await links.getByRole('textbox', { name: /Evidência/ }).fill('client_id igual ao App ID (fictício)');
  await axe(page, 'formulário de vínculo');
  await links.getByRole('button', { name: 'Vincular ao ativo' }).focus();
  await page.keyboard.press('Enter');
  await expect.poll(() => linked).toBe(true);

  await narrow(page, 'detalhe do agente');
  await dark(page);
  await axe(page, 'detalhe do agente (escuro)');

  await page.goto(`/ai/identities/principal/${FX_EXCESSIVE}`);
  await expect(page.getByRole('region', { name: 'Estados de governança' })).toContainText('Permissão excessiva');
  await axe(page, 'detalhe com permissão excessiva (escuro)');
  await narrow(page, 'detalhe com permissão excessiva (escuro)');
  expect(errors).toEqual([]);
});

test('conectores (administrador): saúde, novo conector, credencial e sincronização (axe, teclado, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'admin', {
    [`PUT /api/ai/connectors/${FX_CONN_COPILOT}/credential`]: () =>
      fxCopilotConnector({ credential: { read: { set_at: '2026-12-20T09:10:00Z', hint: 'Q7zP', expires_at: null }, response: null } }),
    [`POST /api/ai/connectors/${FX_CONN_ENTRA}/sync`]: () => ({
      connector: fxEntraConnector(),
      result: { status: 'ok', resources: { principals: { status: 'complete', count: 14, message: null } }, changes: { principals: { added: 0, updated: 1, removed: 0 } } },
    }),
  });
  await page.goto('/ai?tab=conectores');
  const entra = page.getByRole('region', { name: fxEntraConnector().name });
  await expect(entra).toContainText('Em dia');
  await expect(page.getByRole('region', { name: /Copilot Studio/ })).toContainText('Degradado');
  await axe(page, '/ai?tab=conectores (admin)');

  // keyboard: sync now and read the result
  await entra.getByRole('button', { name: 'Sincronizar agora' }).focus();
  await page.keyboard.press('Enter');
  await expect(entra.getByText(/Sincronização concluída: em dia/)).toBeVisible();

  // the read credential: write-only, only when and its last characters come back
  const copilot = page.getByRole('region', { name: /Copilot Studio/ });
  await expect(copilot).toContainText('Nenhuma credencial de leitura guardada.');
  await copilot.getByLabel('Segredo do aplicativo de leitura').fill('segredo-ficticio-123456Q7zP');
  await copilot.getByRole('button', { name: 'Gravar a credencial de leitura' }).click();
  await expect(copilot).toContainText('termina em …Q7zP');
  await expect(copilot.getByLabel('Novo segredo (substitui o guardado)')).toHaveValue('');
  await axe(page, 'credencial gravada');

  // the declaration of the connector, opened by keyboard
  const summary = entra.getByText('O que este conector lê e com que permissão');
  await summary.focus();
  await page.keyboard.press('Enter');
  await expect(entra.getByText('Separadas e não solicitadas agora: o conector não pede nem usa estas permissões.')).toBeVisible();
  await axe(page, 'declaração do conector aberta');

  // the form of a new connector: focus goes to its heading
  await page.getByRole('button', { name: 'Adicionar conector' }).click();
  const form = page.getByRole('region', { name: 'Novo conector' });
  await expect(form).toBeVisible();
  await expect(form.getByRole('heading', { name: 'Novo conector' })).toBeFocused();
  await expect(page).toHaveURL(/novo=1/);
  await form.getByRole('button', { name: 'Criar o conector' }).click();
  await expect(form.getByText('Dê um nome ao conector.')).toBeVisible();
  await axe(page, 'novo conector com erros');

  await narrow(page, '/ai?tab=conectores (admin)');
  await dark(page);
  await axe(page, '/ai?tab=conectores (admin, escuro)');
  await form.getByRole('button', { name: 'Cancelar' }).click();
  await expect(form).toBeHidden();
  await narrow(page, '/ai?tab=conectores (admin, escuro)');
  expect(errors).toEqual([]);
});
