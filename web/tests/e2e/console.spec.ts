import { expect, test, type Page } from '@playwright/test';
import { base32Decode, freshTotp, loadLastStep, saveLastStep } from './totp';

/**
 * End-to-end run against a REAL stack (nginx console + API + ClickHouse), e.g. the one left
 * running by e2e/run.sh:
 *
 *   E2E_BASE_URL=https://127.0.0.1:19443 E2E_USER=<tenant admin> E2E_PASSWORD=<password> \
 *   E2E_MFA_SECRET=<base32 TOTP secret, if the account has MFA> npm run test:e2e
 *
 * Requirements: E2E_USER is a tenant administrator whose password is definitive (not temporary),
 * with MFA already enrolled when the tenant requires it, and the tenant has at least one device.
 * A single login is used for the whole flow (nginx allows 10 logins per minute per address).
 */

const BASE_URL = process.env.E2E_BASE_URL ?? 'https://127.0.0.1:19443';
const USER = process.env.E2E_USER ?? '';
const PASSWORD = process.env.E2E_PASSWORD ?? '';
// Set by e2e/run.sh: the stack has telemetry and alerts, so empty lists are failures.
const EXPECT_DATA = process.env.E2E_EXPECT_DATA === '1';
const WRITE_CASES = process.env.E2E_WRITE_CASES === '1';
const PAGE_ERRORS = '.state-error:not([data-testid="license-notice"])';
const MFA_SECRET = process.env.E2E_MFA_SECRET ?? '';

test.skip(!USER || !PASSWORD, 'Defina E2E_USER e E2E_PASSWORD (e E2E_BASE_URL) para rodar contra uma stack real.');

function nav(page: Page) {
  return page.getByRole('navigation', { name: 'Navegação principal' });
}

/** Second factor: a TOTP from E2E_MFA_SECRET, never the step of the last accepted code. */
async function secondFactor(page: Page) {
  if (!MFA_SECRET) {
    throw new Error('A conta E2E_USER tem MFA: defina E2E_MFA_SECRET com o segredo TOTP (base32).');
  }
  const secret = base32Decode(MFA_SECRET);
  const key = `${BASE_URL}|${USER}`;
  let lastStep = loadLastStep(key);
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const { code, step } = await freshTotp(secret, lastStep, (ms) => page.waitForTimeout(ms));
    await page.getByLabel('Código de 6 dígitos').fill(code);
    const answer = page.waitForResponse(
      (r) => r.url().endsWith('/api/auth/mfa/verify') && r.request().method() === 'POST',
    );
    await page.getByRole('button', { name: 'Verificar' }).click();
    if ((await answer).ok()) {
      saveLastStep(key, step);
      return;
    }
    // Refused: this step may already have been used (by another login of this account): next one.
    lastStep = step;
  }
  throw new Error('O segundo fator foi recusado duas vezes: confira E2E_MFA_SECRET e o relógio desta máquina.');
}

/**
 * Chromium drops every open connection when a network interface of the machine appears or goes, and the runners of the
 * pool share one Docker host (a container of another job is enough). The console repeats a read by itself, never a
 * write, so the login is sent again here; only for this error, which is printed. Any other failure is a failure.
 */
const NETWORK_CHANGED = 'net::ERR_NETWORK_CHANGED';

async function login(page: Page) {
  let networkChanged = false;
  page.on('requestfailed', (r) => {
    const reason = r.failure()?.errorText ?? '';
    if (reason === 'net::ERR_ABORTED') return; // the page itself gave the request up
    console.log(`request failed: ${r.method()} ${new URL(r.url()).pathname}: ${reason}`);
    if (reason === NETWORK_CHANGED && r.url().endsWith('/api/auth/login')) networkChanged = true;
  });
  await page.goto('/login');
  await expect(page.getByRole('heading', { name: 'Entrar no console' })).toBeVisible();
  await page.getByLabel('Usuário', { exact: true }).fill(USER);
  await page.getByLabel('Senha', { exact: true }).fill(PASSWORD);
  await page.getByRole('button', { name: 'Entrar' }).click();

  const mfaStep = page.getByRole('heading', { name: 'Verificação em duas etapas' });
  const changeRequired = page.getByRole('heading', { name: 'Troca de senha obrigatória' });
  const enrollRequired = page.getByRole('heading', { name: 'Cadastro obrigatório do segundo fator (MFA)' });
  // Only an error on the login card itself means the login was refused.
  const refused = page.locator('.auth-card').getByRole('alert');
  const answered = nav(page).or(mfaStep).or(changeRequired).or(enrollRequired);
  await expect(answered.or(refused).first()).toBeVisible();
  if (networkChanged && (await refused.isVisible())) {
    await page.getByRole('button', { name: 'Entrar' }).click();
    await expect(answered.first()).toBeVisible();
  }
  if (await refused.isVisible()) throw new Error(`Login recusado: ${await refused.innerText()}`);
  if (await mfaStep.isVisible()) {
    await secondFactor(page);
    await expect(nav(page).or(changeRequired).or(enrollRequired).first()).toBeVisible();
  }
  if (await changeRequired.isVisible()) {
    throw new Error('A conta E2E_USER ainda tem senha temporária: troque a senha antes de rodar o e2e.');
  }
  if (await enrollRequired.isVisible()) {
    throw new Error('O tenant exige MFA para E2E_USER: cadastre o MFA e passe o segredo em E2E_MFA_SECRET.');
  }
}

test('console: login, painel, dispositivos, detecções, busca de eventos e auditoria', async ({ page }) => {
  // Room for waiting up to two TOTP steps (2 × 30 s) during the login.
  test.setTimeout(180_000);
  const pageErrors: string[] = [];
  const cspViolations: string[] = [];
  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.on('console', (msg) => {
    if (msg.type() === 'error' && /Content Security Policy/i.test(msg.text())) cspViolations.push(msg.text());
  });

  await test.step('login', async () => {
    await login(page);
    await expect(page.getByRole('heading', { name: 'Visão geral', level: 1 })).toBeVisible();
    // Dashboard widgets come from PostgreSQL even when the data lake is slow (R4-07).
    await expect(page.getByRole('link', { name: /Detecções abertas/ }).first()).toBeVisible();
    await expect(page.getByRole('region', { name: 'Saúde dos dispositivos' })).toBeVisible();
    await expect(page.locator(PAGE_ERRORS)).toHaveCount(0);
    // The access token lives only in memory.
    const stored = await page.evaluate(() => JSON.stringify({ ...window.localStorage, ...window.sessionStorage }));
    expect(stored).not.toMatch(/eyJ[A-Za-z0-9_-]+\./);
  });

  let hostname = '';
  await test.step('lista de dispositivos', async () => {
    await nav(page).getByRole('link', { name: 'Dispositivos' }).click();
    await expect(page.getByRole('heading', { name: 'Dispositivos', level: 1 })).toBeVisible();
    const table = page.getByRole('table', { name: 'Lista de dispositivos' });
    await expect(table).toBeVisible();
    const firstDevice = table.getByRole('row').nth(1).getByRole('link').first();
    await expect(firstDevice).toBeVisible();
    hostname = (await firstDevice.innerText()).trim();
    await firstDevice.click();
  });

  await test.step('detalhe do dispositivo', async () => {
    await expect(page).toHaveURL(/\/devices\/[0-9a-f-]+$/);
    await expect(page.getByRole('heading', { name: hostname, level: 1 })).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Identificação e estado' })).toBeVisible();
    const trail = page.getByRole('navigation', { name: 'Trilha de navegação' });
    await expect(trail.getByRole('link', { name: 'Voltar', exact: true })).toHaveAttribute('href', '/devices');
    await expect(page.getByRole('heading', { name: 'Saúde do agente' })).toHaveCount(0);
    await page.getByRole('button', { name: 'Abrir diagnóstico' }).click();
    await expect(page).toHaveURL(/tab=diagnostics/);
    await expect(trail.locator('[aria-current=page]')).toHaveText('Diagnóstico');
    await expect(page.getByRole('heading', { name: 'Saúde do agente' })).toBeVisible();
    await expect(page.getByRole('tabpanel')).toBeFocused();
    const tabs = page.getByRole('tablist', { name: 'Seções do dispositivo' });
    const desktop = page.viewportSize();
    if (desktop) {
      await page.setViewportSize({ width: 320, height: 844 });
      await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBe(320);
      expect(await tabs.evaluate((element) => getComputedStyle(element).overflow)).toBe('visible');
      await page.setViewportSize(desktop);
    }
    // One tab per task; "Proteção" gathers the host controls and the policies in force (a second row of links).
    await tabs.getByRole('tab', { name: 'Proteção' }).click();
    await expect(page).toHaveURL(/tab=controls/);
    await page.getByRole('navigation', { name: 'Partes de Proteção' }).getByRole('link', { name: 'Políticas em vigor' }).click();
    await expect(page).toHaveURL(/tab=policies/);
    await expect(page.getByRole('heading', { name: 'Política: desejada × aplicada' })).toBeVisible();
    await expect(page.getByText(/Em sincronia|Fora de sincronia/).first()).toBeVisible();
    await tabs.getByRole('tab', { name: 'Resposta' }).click();
    await expect(page).toHaveURL(/tab=actions/);
    await expect(page.getByRole('heading', { name: 'Histórico de ações' })).toBeVisible();
  });

  await test.step('detecções', async () => {
    await nav(page).getByRole('link', { name: 'Detecções' }).click();
    await expect(page.getByRole('heading', { name: 'Detecções', level: 1 })).toBeVisible();
    const filtersButton = page.getByRole('button', { name: /^Filtros/ });
    if (await filtersButton.isVisible()) await filtersButton.click();
    const facets = page.getByRole('complementary', { name: 'Filtros de detecções' });
    const resolved = facets.getByRole('checkbox', { name: 'Resolvido', exact: true });
    await expect(resolved).toBeVisible();
    if (EXPECT_DATA) {
      // A stack prepared by e2e/run.sh has at least one alert: new (smoke) or already triaged and
      // resolved (scenario). The default view lists open alerts only: include resolved ones (the
      // facet applies at once) and require an alert row with its status on screen (R3-06).
      await resolved.check();
      await expect(page).toHaveURL(/status=new%2Cin_progress%2Cresolved/);
      const alerts = page.getByRole('table', { name: 'Lista de detecções' });
      await expect(alerts).toBeVisible();
      await expect(alerts.getByText(/^(Novo|Em andamento|Resolvido)$/).first()).toBeVisible();
      expect(await alerts.getByRole('row').count()).toBeGreaterThan(1);
      // The facet counts agree that there is data.
      await expect(facets.getByRole('region', { name: 'Status' })).toBeVisible();
    } else {
      await expect(
        page
          .getByRole('table', { name: 'Lista de detecções' })
          .or(page.getByText('Nenhuma detecção com estes filtros. Amplie o período ou remova filtros.')),
      ).toBeVisible();
    }
    await expect(page.locator(PAGE_ERRORS)).toHaveCount(0);
  });

  await test.step('cria caso persistente a partir de uma detecção', async () => {
    if (!WRITE_CASES) return;
    const queue = page.getByRole('table', { name: 'Lista de detecções' });
    await queue.getByRole('button', { name: /^Pré-visualizar/ }).first().click();
    const preview = page.getByRole('complementary').filter({ has: page.getByRole('button', { name: 'Fechar a pré-visualização' }) });
    const create = preview.getByRole('button', { name: 'Criar caso' });
    const existing = preview.getByRole('link', { name: 'Abrir caso' });
    await expect(create.or(existing)).toBeVisible();
    const linked = await create.isVisible();
    if (linked) {
      await create.click();
    } else {
      await expect(existing).toHaveAttribute('href', /\/cases\/.+/);
      await nav(page).getByRole('link', { name: 'Casos' }).click();
      await page.getByRole('button', { name: 'Criar caso' }).click();
    }
    const dialog = page.getByRole('dialog', { name: 'Criar caso' });
    const title = `Investigação da suíte ${Date.now()}`;
    await dialog.getByLabel('Título').fill(title);
    await dialog.getByRole('button', { name: 'Criar caso' }).click();
    if (linked) {
      // Na fila, criar o caso não tira o analista da triagem: o aviso oferece o caso e a
      // pré-visualização passa a mostrar "Abrir caso" (triagem em três ações, ad330627).
      await expect(page.getByRole('status').filter({ hasText: 'Caso criado.' })).toBeVisible();
      await expect(existing).toHaveAttribute('href', /\/cases\/.+/);
      await existing.click();
    }
    await expect(page.getByRole('heading', { name: title, level: 1 })).toBeVisible();
    if (linked) {
      await page.getByRole('tab', { name: /^Detecções/ }).click();
      await expect(page.getByRole('table', { name: 'Detecções vinculadas' }).getByRole('row')).toHaveCount(2);
    }
    // the case's evidence tab (Lote 3: "Evidências e notas (N)", was "Notas (N)")
    await page.getByRole('tab', { name: /^Evidências e notas/ }).click();
    await expect(page.getByRole('navigation', { name: 'Trilha de navegação' }).locator('[aria-current=page]')).toHaveText(/^Evidências e notas/);
    await page.getByLabel('Nota da equipe').fill('Contexto registrado pela suíte de integração.');
    await page.getByLabel('Anexo (opcional)').setInputFiles({
      name: 'evidencia.txt', mimeType: 'text/plain', buffer: Buffer.from('Evidência sintética da suíte.'),
    });
    await page.getByRole('button', { name: 'Adicionar nota' }).click();
    // o campo só esvazia depois da resposta: antes disso o texto "visível" é o do próprio campo, e o reload cortava o envio
    await expect(page.getByLabel('Nota da equipe')).toHaveValue('');
    await expect(page.getByText('Contexto registrado pela suíte de integração.')).toBeVisible();
    await page.reload();
    await expect(page.getByText('Contexto registrado pela suíte de integração.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Baixar evidencia.txt' })).toBeVisible();
    await page.getByRole('button', { name: 'Encerrar caso' }).click();
    const close = page.getByRole('dialog', { name: 'Encerrar caso' });
    await close.getByLabel('Justificativa').fill('Validação do fluxo concluída.');
    await close.getByRole('button', { name: 'Encerrar caso' }).click();
    await expect(page.getByText('Encerrado', { exact: true })).toBeVisible();
  });

  await test.step('implantação e usuários em tela estreita', async () => {
    const desktop = page.viewportSize();
    if (!desktop) return;
    for (const name of ['Implantação', 'Usuários']) {
      await nav(page).getByRole('link', { name, exact: true }).click();
      await expect(page.getByRole('heading', { name, level: 1 })).toBeVisible();
      for (const width of [390, 320]) {
        await page.setViewportSize({ width, height: 844 });
        await expect.poll(() => page.evaluate(() => document.documentElement.scrollWidth)).toBe(width);
      }
      await page.setViewportSize(desktop);
    }
  });

  await test.step('busca de eventos', async () => {
    // "Data Lake" no menu virou "Busca de eventos" (a biblioteca SQL ficou em "Consultas")
    await nav(page).getByRole('link', { name: 'Busca de eventos', exact: true }).click();
    await expect(page.getByRole('region', { name: 'Consultas do catálogo' })).toBeVisible();
    await page.getByRole('tab', { name: 'Busca livre' }).click();
    const form = page.getByRole('form', { name: 'Construtor de busca de eventos' });
    await expect(form).toBeVisible();
    await form.getByLabel('Período').selectOption('24h');
    const response = page.waitForResponse(
      (r) => r.url().endsWith('/api/search/events') && r.request().method() === 'POST',
    );
    await form.getByRole('button', { name: 'Buscar', exact: true }).click();
    const searched = await response;
    expect(searched.status()).toBe(200);
    if (EXPECT_DATA) {
      expect(((await searched.json()) as { items: unknown[] }).items.length).toBeGreaterThan(0);
      const events = page.getByRole('table', { name: 'Eventos encontrados' });
      await expect(events).toBeVisible();
      expect(await events.getByRole('row').count()).toBeGreaterThan(1);
    } else {
      await expect(
        page.getByRole('table', { name: 'Eventos encontrados' }).or(page.getByText(/Nenhum evento encontrado/)),
      ).toBeVisible();
    }
  });

  await test.step('auditoria', async () => {
    // "Auditoria e histórico" junta a trilha de auditoria, as ações remotas e as sessões de Live Response;
    // para o administrador o link abre na aba "Trilha de auditoria" (/audit).
    await nav(page).getByRole('link', { name: 'Auditoria e histórico', exact: true }).click();
    await expect(page.getByRole('heading', { name: 'Auditoria e histórico', level: 1 })).toBeVisible();
    await expect(page.getByRole('tab', { name: 'Trilha de auditoria' })).toHaveAttribute('aria-selected', 'true');
    // The login above is itself an audit event.
    const table = page.getByRole('table', { name: 'Eventos de auditoria' });
    await expect(table).toBeVisible();
    await expect(table.getByText('auth.login').first()).toBeVisible();
  });

  expect(pageErrors, 'erros de JavaScript na página').toEqual([]);
  expect(cspViolations, 'violações da CSP').toEqual([]);
});
