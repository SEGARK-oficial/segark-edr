import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import {
  FX_AIBOM,
  FX_AIBOM_SUMMARY,
  FX_ASSESS_TOOL,
  FX_CONTROLS,
  FX_SC_CHANGES,
  fxAssessmentDetail,
  fxAssessmentList,
  fxDecided,
  fxScAssets,
} from '../../src/pages/ai/supplyChainFixtures';

/*
 * Cadeia de suprimentos de IA (fase 5) na console contra uma API SIMULADA (page.route) e DADOS FICTÍCIOS
 * (src/pages/ai/supplyChainFixtures.ts): axe (WCAG 2.0/2.1/2.2 A e AA automatizáveis) no inventário com procedência,
 * nas reavaliações (com a decisão), na AI-BOM e nos controles; teclado, tema escuro e 320 px. Não substitui a
 * verificação manual com leitor de tela.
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
  const routes: Record<string, Handler> = {
    'POST /api/auth/refresh': () => ({ access_token: 'fict', token_type: 'bearer', expires_in: 900, must_change_password: false, user: u }),
    'GET /api/auth/me': () => ({ ...u, tenant: { id: u.tenant_id, slug: 'ficticio', name: 'Cliente fictício' } }),
    'GET /api/ai/assets': () => fxScAssets(),
    'GET /api/ai/changes': () => ({ available: true, days: 30, total: FX_SC_CHANGES.length, limit: 50, offset: 0, items: FX_SC_CHANGES }),
    'GET /api/ai/supply-chain/assessments': (url) => fxAssessmentList(url.searchParams.get('status')),
    'GET /api/ai/supply-chain/aibom': (url) => (url.searchParams.get('summary') === '1' ? FX_AIBOM_SUMMARY : FX_AIBOM),
    'GET /api/ai/supply-chain/controls': () => FX_CONTROLS,
    ...extra,
  };
  // A predicate, not a glob: the API paths carry ids and query strings (lesson: playwright route glob).
  await page.route(
    (url) => url.pathname.startsWith('/api/'),
    async (route: Route) => {
      const url = new URL(route.request().url());
      const key = `${route.request().method()} ${url.pathname}`;
      const detail = /^GET \/api\/ai\/supply-chain\/assessments\/([^/]+)$/.exec(key);
      const handler = routes[key] ?? (detail ? () => fxAssessmentDetail(detail[1]) : undefined);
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

test('inventário com procedência e análise truncada, e mudanças com o motivo (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'analyst');
  await page.goto('/ai/inventario');
  const table = page.getByRole('table', { name: 'Ativos de IA nos hosts' });
  await expect(table).toBeVisible();
  await expect(table.getByText('Análise: truncada')).toBeVisible();
  await axe(page, '/ai (ativos com a fase 5)');

  const open = page.getByRole('button', { name: 'modelo-ficticio:8b' });
  await open.focus();
  await page.keyboard.press('Enter');
  const panel = page.getByRole('complementary', { name: 'modelo-ficticio:8b' });
  await expect(panel.getByRole('region', { name: 'Procedência' })).toContainText('não verificada');
  await expect(panel.getByRole('region', { name: 'Avaliações' })).toContainText('O ativo mudou');
  await axe(page, 'painel do modelo');
  await narrow(page, 'painel do modelo');
  await page.keyboard.press('Escape');
  await expect(panel).toBeHidden();
  await expect(open).toBeFocused();

  await page.getByRole('tab', { name: 'Mudanças' }).click();
  await expect(page.getByText('O que mudou: Dependência, Permissões')).toBeVisible();
  await expect(page.getByText('motivo não informado pelo agente')).toBeVisible();
  await dark(page);
  await axe(page, '/ai?tab=mudancas (escuro)');
  expect(errors).toEqual([]);
});

test('reavaliações: abrir e decidir só pelo teclado (axe, escuro, 320 px)', async ({ page }) => {
  let decided = false;
  const errors = await mockApi(page, 'responder', {
    [`GET /api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}`]: () => (decided ? { ...fxDecided(), history: [] } : fxAssessmentDetail(FX_ASSESS_TOOL)),
    [`POST /api/ai/supply-chain/assessments/${FX_ASSESS_TOOL}/decision`]: () => {
      decided = true;
      return fxDecided();
    },
  });
  await page.goto('/ai?tab=cadeia');
  const table = page.getByRole('table', { name: /Reavaliações da cadeia de suprimentos/ });
  await expect(table).toBeVisible();
  await axe(page, '/ai?tab=cadeia (reavaliações)');

  // keyboard: the status tile is a toggle button and lives in the URL
  const openTile = page.getByRole('button', { name: /Abertas/ });
  await openTile.focus();
  await page.keyboard.press('Enter');
  await expect(openTile).toHaveAttribute('aria-pressed', 'true');
  await expect(page).toHaveURL(/status=open/);

  const opener = table.getByRole('button', { name: 'criar_branch' });
  await opener.focus();
  await page.keyboard.press('Enter');
  const panel = page.getByRole('complementary', { name: 'criar_branch' });
  await expect(panel.getByRole('region', { name: 'Exceções incompatíveis' })).toContainText('Fixada na identidade antiga');
  await expect(page).toHaveURL(new RegExp(`aval=${FX_ASSESS_TOOL}`));
  await axe(page, 'painel da reavaliação');
  await narrow(page, 'painel da reavaliação');

  // decide by keyboard: the radio group, the note and the submit button
  const decision = panel.getByRole('region', { name: 'Decisão' });
  await decision.getByRole('radio', { name: 'Aceitar', exact: true }).focus();
  await page.keyboard.press('ArrowRight');
  await page.keyboard.press('ArrowRight');
  await expect(decision.getByRole('radio', { name: 'Recusar' })).toBeChecked();
  await page.keyboard.press('Tab');
  await expect(decision.getByRole('textbox', { name: /Nota/ })).toBeFocused();
  await page.keyboard.type('Descrição nova pede segredo.');
  await page.keyboard.press('Tab');
  await expect(decision.getByRole('button', { name: 'Registrar a decisão' })).toBeFocused();
  await page.keyboard.press('Enter');
  await expect(decision).toContainText('Recusada por Ana Exemplo (fictícia)');
  await expect(decision.getByRole('button', { name: 'Registrar a decisão' })).toBeDisabled();
  await axe(page, 'reavaliação decidida');

  await dark(page);
  await axe(page, 'reavaliação decidida (escuro)');
  await page.keyboard.press('Escape');
  await expect(panel).toBeHidden();
  await axe(page, '/ai?tab=cadeia (escuro)');
  await narrow(page, '/ai?tab=cadeia (escuro)');
  expect(errors).toEqual([]);
});

test('AI-BOM e controles: exportar e editar um controle (axe nos dois temas, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, 'admin', {
    'PUT /api/ai/supply-chain/controls/aibom-exportada': () => ({ ...FX_CONTROLS.items[2], scope: 'Toda a organização', owner: 'exemplo', status: 'valid' }),
  });
  await page.goto('/ai?tab=cadeia&secao=aibom');
  await expect(page.getByText('CycloneDX 1.7', { exact: true })).toBeVisible();
  await axe(page, 'AI-BOM');
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: /Exportar AI-BOM/ }).click();
  expect((await download).suggestedFilename()).toMatch(/^ai-bom-organizacao-\d{4}-\d{2}-\d{2}\.cdx\.json$/);
  await expect(page.getByText(/AI-BOM exportada/)).toBeVisible();
  await page.getByRole('radio', { name: 'Um host' }).click();
  await expect(page.getByRole('combobox', { name: /Host/ })).toBeVisible();
  await axe(page, 'AI-BOM de um host');
  await narrow(page, 'AI-BOM');

  await page.getByRole('radio', { name: 'Controles' }).click();
  await expect(page.getByRole('radio', { name: 'Controles' })).toBeChecked();
  await expect(page.getByText('O mapeamento indica evidência do produto; não certifica conformidade.')).toBeVisible();
  const table = page.getByRole('table', { name: /Controles e a evidência/ });
  await expect(table).toContainText('Sem escopo definido');
  await axe(page, 'controles');
  await table.getByRole('button', { name: 'Editar o controle AI-BOM exportada' }).click();
  const panel = page.getByRole('complementary', { name: 'AI-BOM exportada' });
  await panel.getByRole('textbox', { name: /Escopo/ }).fill('Toda a organização');
  await panel.getByRole('textbox', { name: /Responsável/ }).fill('exemplo');
  await panel.getByRole('button', { name: 'Salvar o controle' }).click();
  await expect(panel.getByText('Controle salvo.')).toBeVisible();
  await axe(page, 'edição do controle');
  await narrow(page, 'edição do controle');
  await dark(page);
  await axe(page, 'edição do controle (escuro)');
  await page.keyboard.press('Escape');
  await axe(page, 'controles (escuro)');
  await narrow(page, 'controles (escuro)');
  await page.getByRole('radio', { name: 'AI-BOM' }).click();
  await expect(page.getByRole('radio', { name: 'AI-BOM' })).toBeChecked();
  await axe(page, 'AI-BOM (escuro)');
  expect(errors).toEqual([]);
});
