import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import {
  FX_CHANGES,
  FX_DEVICE,
  FX_HEALTH,
  FX_HOST,
  FX_INSTANCES,
  FX_ORDER,
  fxAssets,
  fxOrder,
  fxPartial,
} from '../../src/pages/ai/aiFixtures';
import {
  FX_COVERAGE,
  FX_HOSTS,
  FX_POLICY,
  FX_SIMULATION,
  FX_SUMMARY,
  fromNow,
  fxApproval,
  fxCalls,
  fxLock,
  fxPending,
} from '../../src/pages/ai/governanceFixtures';
import { deviceFixture } from '../../src/test/fixtures';

/*
 * Governança de IA na console contra uma API SIMULADA (page.route) e DADOS FICTÍCIOS (src/pages/ai/aiFixtures.ts):
 * axe (WCAG 2.0/2.1/2.2 A e AA automatizáveis), teclado, tema escuro e 320 px. Não substitui a verificação manual
 * com leitor de tela.
 */

const USER = {
  id: '11111111-1111-4111-8111-111111111111',
  tenant_id: '99999999-9999-4999-8999-999999999999',
  username: 'ana',
  full_name: 'Ana Analista (fictícia)',
  email: null,
  role: 'responder',
  is_platform_admin: false,
  disabled: false,
  must_change_password: false,
  last_login_at: '2026-12-20T08:00:00Z',
  created_at: '2026-10-01T12:00:00Z',
};

type Handler = (url: URL, method: string) => unknown;

async function mockApi(page: Page, extra: Record<string, Handler> = {}) {
  const errors: string[] = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const routes: Record<string, Handler> = {
    'POST /api/auth/refresh': () => ({ access_token: 'fict', token_type: 'bearer', expires_in: 900, must_change_password: false, user: USER }),
    'GET /api/auth/me': () => ({ ...USER, tenant: { id: USER.tenant_id, slug: 'ficticio', name: 'Cliente fictício' } }),
    'GET /api/ai/assets': (u) => fxAssets(fxAssets().items.filter((i) => !u.searchParams.get('type') || i.asset_type === u.searchParams.get('type'))),
    'GET /api/ai/changes': () => ({ available: true, days: 30, total: FX_CHANGES.length, limit: 50, offset: 0, items: FX_CHANGES }),
    'GET /api/ai/health': () => ({ available: true, items: FX_HEALTH }),
    'GET /api/ai/instances': () => ({ available: true, days: 7, items: FX_INSTANCES }),
    'GET /api/ai/containments': () => ({ items: [], total: 0, limit: 50, offset: 0 }),
    'GET /api/ai/supply-chain/assessments': () => ({ available: true, sync: 'ok', total: 0, counts: { open: 0, accepted: 0, accepted_with_exception: 0, rejected: 0, superseded: 0 }, items: [] }),
    [`GET /api/ai/containments/${FX_ORDER}`]: () => fxOrder(),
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
    // o navegador congela a transição do que não desenha (dentro de um <details> fechado): ela nunca terminaria
    const drawn = document.getAnimations().filter((a) => (a.effect as KeyframeEffect | null)?.target?.checkVisibility() ?? true);
    await Promise.all(drawn.map((a) => a.finished.catch(() => undefined)));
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

test('inventário de IA: ativos, mudanças e saúde da coleta (axe, teclado, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page);
  // o endereço antigo da aba leva ao inventário
  await page.goto('/ai?tab=ativos');
  await expect(page).toHaveURL(/\/ai\/inventario/);
  await expect(page.getByRole('heading', { level: 1, name: 'Inventário de IA' })).toBeVisible();
  await expect(page.getByRole('table', { name: 'Ativos de IA nos hosts' })).toBeVisible();
  await axe(page, '/ai (ativos)');

  // keyboard: the tile is a toggle button
  const models = page.getByRole('button', { name: /Modelos locais/ });
  await models.focus();
  await page.keyboard.press('Enter');
  await expect(models).toHaveAttribute('aria-pressed', 'true');
  await expect(page).toHaveURL(/type=model/);
  await page.keyboard.press('Space');
  await expect(models).toHaveAttribute('aria-pressed', 'false');

  // keyboard: open the asset panel and close it with Escape, focus back on the opener
  const open = page.getByRole('button', { name: 'repositorio-ficticio' });
  await open.focus();
  await page.keyboard.press('Enter');
  const panel = page.getByRole('complementary', { name: 'repositorio-ficticio' });
  await expect(panel).toBeVisible();
  await axe(page, 'painel do ativo');
  await page.keyboard.press('Escape');
  await expect(panel).toBeHidden();
  await expect(open).toBeFocused();

  await narrow(page, '/ai (ativos)');
  await dark(page);
  await axe(page, '/ai (ativos, escuro)');

  // tabs by arrow keys
  await page.getByRole('tab', { name: 'Ativos' }).focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.getByRole('tab', { name: 'Mudanças' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByRole('list', { name: /Mudanças, da mais recente/ })).toBeVisible();
  await axe(page, '/ai?tab=mudancas (escuro)');
  await page.keyboard.press('ArrowRight');
  await expect(page.getByRole('tab', { name: 'Cadeia de suprimentos' })).toHaveAttribute('aria-selected', 'true');
  await expect(page.getByText(/Nenhuma reavaliação\. Ela abre quando/)).toBeVisible();
  await axe(page, '/ai?tab=cadeia (escuro)');
  await page.goto('/ai?tab=saude');
  await expect(page).toHaveURL(/\/ai\/politicas\?tab=saude/);
  await expect(page.getByRole('table', { name: 'Fontes da varredura incompletas agora' })).toBeVisible();
  await axe(page, '/ai?tab=saude (escuro)');
  await narrow(page, '/ai?tab=saude (escuro)');
  await page.goto('/ai?tab=contencoes');
  await expect(page).toHaveURL(/\/ai\/resposta\?tab=contencoes/);
  await expect(page.getByRole('table', { name: 'Instâncias de agente de IA com detecção' })).toBeVisible();
  await axe(page, '/ai?tab=contencoes (escuro)');
  expect(errors).toEqual([]);
});

test('contenção: autorizar só pelo teclado (axe, escuro, 320 px)', async ({ page }) => {
  let approved = false;
  const errors = await mockApi(page, {
    [`GET /api/ai/containments/${FX_ORDER}`]: () => (approved ? fxOrder({ state: 'approved' }) : fxOrder()),
    [`POST /api/ai/containments/${FX_ORDER}/approve`]: () => {
      approved = true;
      return fxOrder({ state: 'approved', permissions: { approve: false, approve_blocker: null, execute: true, cancel: true } });
    },
  });
  await page.goto(`/ai/containments/${FX_ORDER}`);
  await expect(page.getByRole('heading', { level: 1 })).toContainText(`PID 4242 em ${FX_HOST}`);
  await axe(page, 'ordem aguardando autorização');

  // keyboard only: reach the approve button with Tab, open, confirm
  const approve = page.getByRole('button', { name: 'Autorizar esta contenção…' });
  let reached = false;
  for (let i = 0; i < 80 && !reached; i++) {
    await page.keyboard.press('Tab');
    reached = await approve.evaluate((el) => el === document.activeElement);
  }
  expect(reached, 'o botão de autorizar é alcançável por Tab').toBe(true);
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(FX_HOST);
  expect(await dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
  await axe(page, 'diálogo de autorização');
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(approve).toBeFocused();
  await page.keyboard.press('Enter');
  await dialog.getByRole('button', { name: 'Autorizar' }).click();
  await expect(page.getByRole('button', { name: 'Executar a contenção…' })).toBeVisible();

  await narrow(page, 'ordem autorizada');
  await dark(page);
  await axe(page, 'ordem autorizada (escuro)');
  expect(errors).toEqual([]);
});

test('contenção parcial e host offline (axe nos dois temas)', async ({ page }) => {
  let offline = false;
  const pending = () =>
    fxOrder({
      state: 'executing',
      device: { id: FX_DEVICE, hostname: FX_HOST, os: 'linux', online: false },
      execution: { action: { id: 'a-ficticia', state: 'queued', created_at: null, delivered_at: null, completed_at: null, expires_at: '2099-01-01T00:00:00Z' }, attempts: 1 },
      permissions: { approve: false, approve_blocker: null, execute: false, cancel: false },
    });
  const errors = await mockApi(page, { [`GET /api/ai/containments/${FX_ORDER}`]: () => (offline ? pending() : fxPartial()) });
  await page.goto(`/ai/containments/${FX_ORDER}`);
  await expect(page.getByRole('table', { name: 'Resultado por processo' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Repetir para os sobreviventes…' })).toBeVisible();
  await axe(page, 'recibo parcial');
  await dark(page);
  await axe(page, 'recibo parcial (escuro)');
  await narrow(page, 'recibo parcial (escuro)');
  offline = true;
  await page.getByRole('button', { name: 'Atualizar a ordem' }).click();
  await expect(page.getByText(/Pendente: o host está offline/)).toBeVisible();
  await axe(page, 'ordem pendente com host offline (escuro)');
  expect(errors).toEqual([]);
});

test('aba IA e aplicativos do host (axe, 320 px)', async ({ page }) => {
  const device = { ...deviceFixture({ id: FX_DEVICE, hostname: FX_HOST }), os: 'linux' };
  const errors = await mockApi(page, {
    [`GET /api/devices/${FX_DEVICE}`]: () => device,
    [`GET /api/devices/${FX_DEVICE}/ai`]: () => ({
      os: 'linux',
      app_control_versions: '1',
      inventory_supported: true,
      containment: { supported: false, code: 'agent_too_old', text: 'O agente deste host não anuncia a governança de IA da fase 2 (fictício).' },
    }),
  });
  await page.goto(`/devices/${FX_DEVICE}?tab=ai`);
  await expect(page.getByRole('heading', { name: 'Ativos de IA neste host' })).toBeVisible();
  await expect(page.getByText(/Contenção de instância de IA indisponível/)).toBeVisible();
  await axe(page, 'aba IA e aplicativos');
  await narrow(page, 'aba IA e aplicativos');
  expect(errors).toEqual([]);
});

// ----------------------------------------------------------------------------- governança ativa (fase 3A)

function govRoutes(state: { decided: boolean }): Record<string, Handler> {
  return {
    'GET /api/ai/governance/approvals/pending': () => ({ available: true, items: state.decided ? [] : [fxPending({ requirements: { ttl_s: 600, four_eyes: false, rule_known: true, note: null } })], total: state.decided ? 0 : 1 }),
    'GET /api/ai/governance/approvals': () => ({ items: [fxApproval()], total: 1, limit: 20, offset: 0 }),
    'POST /api/ai/governance/approvals': () => {
      state.decided = true;
      return fxApproval({ state: 'sending', four_eyes: false, second: null });
    },
    'GET /api/ai/governance/calls': () => fxCalls(),
    'GET /api/ai/governance/coverage': () => FX_COVERAGE,
    'GET /api/ai/governance/hosts': () => ({ items: FX_HOSTS }),
    'GET /api/ai/governance/locks': () => ({ items: [fxLock(), fxLock({ id: 'l-2', state: 'lock_failed', scope: 'host', target: null, can_request_unlock: false })], total: 2, limit: 25, offset: 0 }),
    'GET /api/ai/governance/policy': () => FX_POLICY,
    'POST /api/ai/governance/simulate': () => FX_SIMULATION,
    'GET /api/ai/governance/changed-tools': () => ({ available: true, items: [], total: 0 }),
    'GET /api/ai/governance/auto-locks': () => ({ available: true, items: [], total: 0, now: fromNow(0) }),
  };
}

test('governança ativa: aprovar uma chamada retida só pelo teclado (axe, escuro, 320 px)', async ({ page }) => {
  const state = { decided: false };
  const errors = await mockApi(page, govRoutes(state));
  await page.goto('/ai/ativa');
  await expect(page.getByRole('heading', { level: 1, name: 'Aprovações e resposta' })).toBeVisible();
  await expect(page.getByRole('list', { name: 'Chamadas retidas' })).toBeVisible();
  await axe(page, '/ai/ativa (aprovações)');

  const approve = page.getByRole('button', { name: 'Aprovar…' });
  let reached = false;
  for (let i = 0; i < 80 && !reached; i++) {
    await page.keyboard.press('Tab');
    reached = await approve.evaluate((el) => el === document.activeElement);
  }
  expect(reached, 'o botão de aprovar é alcançável por Tab').toBe(true);
  await page.keyboard.press('Enter');
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(FX_HOST);
  await expect(dialog).toContainText('branch');
  expect(await dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
  await axe(page, 'diálogo de aprovação');
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(approve).toBeFocused();
  await page.keyboard.press('Enter');
  // ação destrutiva: sem a justificativa, o botão não envia
  await expect(dialog.getByRole('button', { name: 'Aprovar e enviar' })).toBeDisabled();
  await dialog.getByRole('textbox', { name: /Justificativa/ }).fill('IR-2026-014, limpeza combinada (fictício)');
  await dialog.getByRole('button', { name: 'Aprovar e enviar' }).click();
  await expect(page.getByText(/Nenhuma chamada retida agora/)).toBeVisible();

  await narrow(page, '/ai/ativa (aprovações)');
  await dark(page);
  await axe(page, '/ai/ativa (aprovações, escuro)');
  expect(errors).toEqual([]);
});

test('governança ativa: chamadas, cobertura e trava (axe, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, govRoutes({ decided: false }));
  await page.goto('/ai/ativa?tab=chamadas');
  await expect(page.getByRole('table', { name: /Chamadas de ferramenta decididas/ })).toBeVisible();
  await axe(page, 'chamadas');
  await narrow(page, 'chamadas');

  await page.goto('/ai/ativa?tab=cobertura');
  await expect(page).toHaveURL(/\/ai\/politicas\?tab=cobertura&secao=ferramentas/);
  await expect(page.getByRole('table', { name: /Cobertura da governança por host/ })).toBeVisible();
  await expect(page.getByText('Sem mediação não é bloqueio.')).toBeVisible();
  await axe(page, 'cobertura');
  await narrow(page, 'cobertura');

  await page.goto('/ai/ativa?tab=travas');
  await expect(page.getByRole('table', { name: /Travas do gateway de ferramentas/ })).toBeVisible();
  await expect(page.getByText('Trava não aplicada')).toBeVisible();
  await axe(page, 'trava');
  await page.getByRole('button', { name: 'Pedir liberação…' }).click();
  await expect(page.getByRole('dialog')).toContainText('Outro operador precisa confirmar');
  await axe(page, 'diálogo de liberação');
  await page.keyboard.press('Escape');
  await narrow(page, 'trava');
  expect(errors).toEqual([]);
});

test('governança ativa: política, entrega e simulação (axe, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, govRoutes({ decided: false }));
  await page.goto('/ai/ativa?tab=politica');
  await expect(page).toHaveURL(/\/ai\/politicas$/);
  await expect(page.getByRole('list', { name: 'Regras de ferramenta' })).toBeVisible();
  // o estado real da entrega por host, sem o aviso antigo de envio indisponível
  const delivery = page.getByRole('table', { name: 'Entrega da política de controle de aplicativos por host' });
  await expect(delivery.getByRole('row').nth(1)).toContainText('Aplicada pelo agente');
  await expect(delivery.getByRole('row').nth(2)).toContainText('Assinada, aguardando o agente');
  await expect(page.getByText(/Envio assinado aos hosts ainda não disponível/)).toHaveCount(0);
  await page.getByRole('button', { name: 'Simular' }).click();
  await expect(page.getByRole('region', { name: 'Resultado da simulação' })).toContainText('Retida para aprovação');
  await axe(page, 'política e simulação');
  await narrow(page, 'política');
  expect(errors).toEqual([]);
});

test('governança ativa: gancho e contingência pelo formulário, só pelo teclado (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, govRoutes({ decided: false }));
  await page.goto('/ai/politicas');
  const hooks = page.getByRole('group', { name: 'Instalar o gancho em' });
  const claude = hooks.getByRole('checkbox', { name: /Claude Code/ });
  const before = await claude.isChecked();
  await claude.focus();
  await page.keyboard.press('Space');
  await expect(claude).toBeChecked({ checked: !before });
  await expect(page.getByRole('region', { name: 'Mudanças ainda não salvas' })).toContainText('Claude Code');
  await expect(page.getByRole('group', { name: 'Se o serviço de decisão do host parar' })).toBeVisible();
  await axe(page, 'formulário com gancho');
  await narrow(page, 'formulário com gancho');
  await dark(page);
  await axe(page, 'formulário com gancho (escuro)');
  expect(errors).toEqual([]);
});

test('governança ativa: chamadas, cobertura, trava e política no tema escuro (axe)', async ({ page }) => {
  const errors = await mockApi(page, govRoutes({ decided: false }));
  await page.goto('/ai/politicas');
  await dark(page);
  for (const [name, url] of [['chamadas', '/ai/resposta?tab=chamadas'], ['cobertura', '/ai/politicas?tab=cobertura&secao=ferramentas'], ['travas', '/ai/resposta?tab=travas'], ['política', '/ai/politicas']]) {
    await page.goto(url);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    await axe(page, `${name} (escuro)`);
  }
  expect(errors).toEqual([]);
});

/** Com E2E_SHOTS=<pasta>, guarda a tela para conferir a olho. */
async function shot(page: Page, name: string) {
  if (process.env.E2E_SHOTS) await page.screenshot({ path: `${process.env.E2E_SHOTS}/${name}.png`, fullPage: true });
}

test('prevenção com risco: formulário (axe, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, govRoutes({ decided: true }));
  await page.goto('/ai/politicas');
  const risk = page.getByRole('region', { name: 'Risco' });
  await risk.getByRole('combobox', { name: 'Texto com sinal de injeção' }).selectOption('audit');
  await risk.getByRole('combobox', { name: 'Trava automática da sessão' }).selectOption('audit');
  await expect(risk.getByRole('combobox', { name: 'A trava dura' })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Mudanças ainda não salvas' })).toContainText('Trava automática da sessão: Desligada → Auditar');
  await axe(page, 'formulário de risco');
  await shot(page, 'risco');
  await narrow(page, 'formulário de risco');
  expect(errors).toEqual([]);
});

test('prevenção com risco: trava automática e ferramenta alterada (axe, 320 px)', async ({ page }) => {
  const lock = { device_id: FX_DEVICE, hostname: FX_HOST, lock_id: 'auto-1', cause: 'credential', at: fromNow(-1), until: fromNow(14), scope: 'ai_session', target: 'ses-ficticia', call_id: 'cal-1', client: 'claude_code', server: 'builtin', tool: 'Bash' };
  const tool = { device_id: FX_DEVICE, hostname: FX_HOST, tool_key: 'tk-1', summary: FX_SUMMARY, binding_hash: 'ab'.repeat(32), tool_identity: 'cd'.repeat(32), effective: 'audit', requirements: { ttl_s: 900, four_eyes: true, rule_known: true, note: null }, at: fromNow(-2), awaiting_second: null };
  const errors = await mockApi(page, {
    ...govRoutes({ decided: true }),
    'GET /api/ai/governance/auto-locks': () => ({ available: true, items: [lock, { ...lock, lock_id: 'auto-2', scope: null, target: null }], total: 2, now: fromNow(0) }),
    'GET /api/ai/governance/changed-tools': () => ({ available: true, items: [tool], total: 1 }),
  });
  await page.goto('/ai/resposta?tab=travas');
  await expect(page.getByRole('table', { name: /Travas automáticas em vigor/ })).toBeVisible();
  await axe(page, 'travas automáticas');
  await shot(page, 'travas');
  await narrow(page, 'travas automáticas');
  await page.goto('/ai/resposta');
  await expect(page.getByRole('table', { name: /Ferramentas com a definição alterada/ })).toBeVisible();
  await axe(page, 'ferramentas alteradas');
  await shot(page, 'ferramentas');
  await narrow(page, 'ferramentas alteradas');
  expect(errors).toEqual([]);
});

test('controle de aplicativos do próprio Windows no host (axe, escuro, 320 px)', async ({ page }) => {
  const errors = await mockApi(page, {
    [`GET /api/devices/${FX_DEVICE}`]: () => ({
      ...deviceFixture({ id: FX_DEVICE, hostname: FX_HOST }),
      os: 'windows',
      app_control_native: { phase: 'audit', denials: 3, skipped: [{ code: 'command_line_only', items: 2 }, { code: 'signer_not_seen', items: 1 }], hold: null },
    }),
    [`GET /api/devices/${FX_DEVICE}/ai`]: () => ({ os: 'windows', app_control_versions: '1', inventory_supported: false, inventory_mode: 'on_demand', containment: { supported: false, code: 'agent_too_old', text: 'fictício' } }),
  });
  await page.goto(`/devices/${FX_DEVICE}?tab=ai`);
  await expect(page.getByText('só registrando, nada é bloqueado')).toBeVisible();
  await dark(page);
  await axe(page, 'controle do Windows (escuro)');
  await shot(page, 'windows');
  await narrow(page, 'controle do Windows');
  expect(errors).toEqual([]);
});
