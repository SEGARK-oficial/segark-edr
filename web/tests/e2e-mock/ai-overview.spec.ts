import { expect, test, type Locator, type Page } from '@playwright/test';
import { FX_KEY_CODE } from '../../src/pages/ai/conversationFixtures';
import { FX_SUMMARY, fromNow, fxPending } from '../../src/pages/ai/governanceFixtures';
import { FX_OVERVIEW_EMPTY, FX_OVERVIEW_PARTIAL, fxOverview } from '../../src/pages/ai/overviewFixtures';
import { axe, fail, manyAssets, mockAi, narrow, settle, theme } from './support';

/*
 * A governança de IA como um conjunto: a visão geral, os cinco destinos, volume, vazio, parcial e erro, contra uma API
 * SIMULADA e DADOS FICTÍCIOS. axe (WCAG 2.0 a 2.2, A e AA automatizáveis), teclado, escuro e 320 px. Não substitui a
 * verificação com leitor de tela.
 */

// cada teste passa axe em várias telas, temas e larguras
test.describe.configure({ timeout: 240_000 });
test.use({ reducedMotion: 'reduce', viewport: { width: 1280, height: 900 } });

const DESTINATIONS = [
  ['Visão geral', '/ai', 'Governança de IA'],
  ['Inventário', '/ai/inventario', 'Inventário de IA'],
  ['Sessões', '/ai/conversas', 'Sessões de IA'],
  ['Aprovações e resposta', '/ai/resposta', 'Aprovações e resposta'],
  ['Políticas e cobertura', '/ai/politicas', 'Políticas e cobertura'],
] as const;

async function tabTo(page: Page, target: Locator, max = 60) {
  for (let i = 0; i < max; i++) {
    if (await target.evaluate((el) => el === document.activeElement)) return;
    await page.keyboard.press('Tab');
  }
  await expect(target, 'alcançável por Tab').toBeFocused();
}

test('os cinco destinos pelo teclado, com o atual marcado (axe, escuro, 320 px)', async ({ page }) => {
  const problems = await mockAi(page, 'responder');
  await page.goto('/ai');
  const nav = page.getByRole('navigation', { name: 'Governança de IA' });
  for (const [label, path, title] of DESTINATIONS) {
    const link = nav.getByRole('link', { name: label, exact: true });
    await tabTo(page, link);
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(new RegExp(`${path}$`));
    await expect(page.getByRole('heading', { level: 1, name: title })).toBeVisible();
    await expect(link).toHaveAttribute('aria-current', 'page');
    await expect(nav.locator('[aria-current="page"]')).toHaveCount(1);
    await page.waitForLoadState('networkidle');
    await axe(page, path);
    await narrow(page, path);
    await theme(page, 'dark');
    await axe(page, `${path} (escuro)`);
    await narrow(page, `${path} (escuro)`);
    await theme(page, 'light');
  }
  expect(problems).toEqual([]);
});

test('cada número da visão geral abre a lista dele', async ({ page }) => {
  const problems = await mockAi(page, 'responder');
  await page.goto('/ai');
  await expect(page.locator('main .ai-queue')).toBeVisible();
  const links = await page.locator('main .ai-queue a, main .ai-agents a, main .ai-facts a').evaluateAll((as) => as.map((a) => (a as HTMLAnchorElement).getAttribute('href')!));
  expect(links.length).toBeGreaterThan(15);
  for (const href of [...new Set(links)]) {
    await page.locator(`main a[href="${href}"]`).first().click();
    await expect(page.locator('main .ai-queue')).toHaveCount(0);
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    // nenhum link da visão geral cai num endereço antigo nem perde o filtro
    const url = new URL(page.url());
    expect(url.pathname + url.search, href).toBe(href);
    // navegação dentro do app, sem recarregar os módulos a cada destino
    await page.goBack();
    await expect(page.locator('main .ai-queue')).toBeVisible();
  }
  expect(problems).toEqual([]);
});

test('visão geral: primeiro uso, parcial, erro com nova tentativa e dado antigo', async ({ page }) => {
  let mode: 'empty' | 'partial' | 'error' | 'old' | 'ok' = 'empty';
  await mockAi(page, 'admin', {
    'GET /api/ai/overview': () =>
      mode === 'empty' ? FX_OVERVIEW_EMPTY : mode === 'partial' ? FX_OVERVIEW_PARTIAL : mode === 'error' ? fail(503) : fxOverview(mode === 'old' ? { generated_at: '2026-01-02T03:04:05Z' } : {}),
  });
  await page.goto('/ai');
  await expect(page.getByText('Nenhuma IA vista ainda')).toBeVisible();
  await expect(page.getByText(/ausência de dados, não prova/)).toBeVisible();
  await axe(page, 'primeiro uso');
  await narrow(page, 'primeiro uso');

  mode = 'partial';
  await page.reload();
  await expect(page.getByText(/Sem leitura agora: sessões/)).toBeVisible();
  await expect(page.getByText('não medido').first()).toBeVisible();
  await axe(page, 'parcial');

  mode = 'error';
  await page.reload();
  await expect(page.getByRole('alert')).toBeVisible();
  await axe(page, 'erro');
  mode = 'ok';
  await page.getByRole('button', { name: /Tentar (de novo|novamente)/ }).click();
  await expect(page.getByText('Exige ação agora')).toBeVisible();

  mode = 'old';
  await page.reload();
  await expect(page.getByText(/Estes números são de/)).toBeVisible();
});

test('620 ativos: página do servidor, ordem no cabeçalho pelo teclado e cabeçalho que fica', async ({ page }) => {
  const asked: string[] = [];
  const problems = await mockAi(page, 'analyst', {
    'GET /api/ai/assets': (url) => {
      asked.push(url.search);
      return manyAssets(url);
    },
  });
  await page.goto('/ai/inventario');
  const table = page.getByRole('table', { name: 'Ativos de IA nos hosts' });
  await expect(table.getByRole('row')).toHaveCount(51);
  await expect(page.getByText('1–50 de 620')).toBeVisible();

  // o cabeçalho acompanha a rolagem da lista
  const head = table.getByRole('columnheader', { name: 'Host' });
  const before = (await head.boundingBox())!.y;
  await table.getByRole('row').nth(45).scrollIntoViewIfNeeded();
  await expect(head).toBeInViewport();
  expect(Math.abs((await head.boundingBox())!.y - before), 'cabeçalho fixo').toBeLessThan(before);

  await page.getByRole('button', { name: 'Próxima' }).click();
  await expect(page.getByText('51–100 de 620')).toBeVisible();
  await head.getByRole('button').focus();
  await page.keyboard.press('Enter');
  await expect(head).toHaveAttribute('aria-sort', 'ascending');
  await expect(page.getByText('1–50 de 620')).toBeVisible();
  expect(asked.at(-1)).toContain('sort=host');
  expect(asked.at(-1)).toContain('order=asc');
  await axe(page, '620 ativos');
  await narrow(page, '620 ativos');
  expect(problems).toEqual([]);
});

test('várias chamadas retidas: prazo, segundo aprovador e vencida (axe, escuro, 320 px)', async ({ page }) => {
  const second = { by: { id: 'op-b', name: 'Bruno (fictício)' }, at: fromNow(-1), id: 'x' };
  const items = [
    fxPending({ pending_id: 'p-vencida', expires_at: fromNow(-3), summary: { ...FX_SUMMARY, tool: 'vencida' } }),
    fxPending({ pending_id: 'p-longe', expires_at: fromNow(42.5), summary: { ...FX_SUMMARY, tool: 'write_file', action: 'write' }, conversation: null }),
    fxPending({ pending_id: 'p-segunda', expires_at: fromNow(9.5), awaiting_second: { ...second, mine: false } }),
    fxPending({ pending_id: 'p-perto', expires_at: fromNow(1.8) }),
  ];
  const problems = await mockAi(page, 'responder', { 'GET /api/ai/governance/approvals/pending': () => ({ available: true, total: items.length, items }) });
  await page.goto('/ai/resposta');
  const calls = page.getByRole('list', { name: 'Chamadas retidas' }).getByRole('article');
  await expect(calls).toHaveCount(4);
  // abrir a tela não leva o foco a um cartão
  expect(await calls.evaluateAll((els) => els.some((el) => el.contains(document.activeElement)))).toBe(false);
  await expect(calls.nth(0)).toContainText('vence em 1 min');
  await expect(calls.nth(1)).toContainText('1 de 2 · Bruno (fictício) aprovou');
  await expect(calls.nth(1).getByRole('button', { name: 'Confirmar a aprovação…' })).toBeVisible();
  await expect(calls.nth(3)).toContainText('Prazo vencido');
  await expect(calls.nth(3).getByRole('button')).toHaveCount(0);
  // comparar: os mesmos pares e as ações começam na mesma coluna em todos os cartões
  for (const part of ['h3', 'dt >> nth=2', '.ai-call-actions >> nth=0']) {
    const lefts = await Promise.all([0, 1, 2].map(async (i) => (await calls.nth(i).locator(part).first().boundingBox())!.x));
    expect(new Set(lefts.map(Math.round)).size, `alinhamento de ${part}`).toBe(1);
  }
  await axe(page, 'chamadas retidas');
  await narrow(page, 'chamadas retidas');
  await theme(page, 'dark');
  await axe(page, 'chamadas retidas (escuro)');
  await narrow(page, 'chamadas retidas (escuro)');
  expect(problems).toEqual([]);
});

test('menu fechado em 320 px: nada dele aparece na página; aberto, tem sombra', async ({ page }) => {
  await mockAi(page, 'analyst');
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto('/ai/conversas');
  await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
  const shadow = () => page.locator('.sidebar').evaluate((el) => getComputedStyle(el).boxShadow);
  expect(await shadow()).toBe('none');
  await page.getByRole('button', { name: /menu/i }).first().click();
  await expect.poll(shadow).not.toBe('none');
});

test('da aprovação aos argumentos: a sessão abre no evento, e sem conversa a tela diz', async ({ page }) => {
  const eventId = '0a'.repeat(32);
  const problems = await mockAi(page, 'responder', {
    'GET /api/ai/governance/approvals/pending': () => ({ available: true, total: 2, items: [fxPending(), fxPending({ pending_id: 'pnd-sem-conversa', conversation: null })] }),
  });
  await page.goto('/ai/resposta');
  await expect(page.getByText(/Sem conversa ligada a esta chamada/)).toBeVisible();
  await page.getByRole('link', { name: 'Ver os argumentos na sessão' }).click();
  await expect(page).toHaveURL(new RegExp(`/ai/conversas/${FX_KEY_CODE}\\?evento=${eventId}`));
  const focused = page.locator('.conv-thread :focus');
  await expect(focused).toBeInViewport();
  await expect(focused).toContainText('Argumentos');
  await axe(page, 'sessão aberta pelo evento');

  await page.goto(`/ai/conversas/${FX_KEY_CODE}?evento=nao-existe`);
  await expect(page.getByText(/não está nesta sessão/)).toBeVisible();
  expect(problems).toEqual([]);
});

test('política pelo formulário: regra nova só pelo teclado, o que muda à vista e saída protegida', async ({ page }) => {
  let saved: Record<string, unknown> | null = null;
  const problems = await mockAi(page, 'admin', {
    'POST /api/ai/governance/policy': (_u, _m, body) => {
      saved = body as Record<string, unknown>;
      return {};
    },
  });
  await page.goto('/ai/politicas');
  const add = page.getByRole('button', { name: 'Nova regra' });
  await tabTo(page, add);
  await page.keyboard.press('Enter');
  await page.getByRole('textbox', { name: 'Ferramenta' }).first().fill('apagar_tudo');
  await page.getByRole('combobox', { name: 'Decisão' }).selectOption('deny');
  await expect(page.getByRole('region', { name: 'Mudanças ainda não salvas' })).toContainText('Regra nova: negar ferramenta apagar_tudo');
  await axe(page, 'editor com uma regra aberta');
  await narrow(page, 'editor com uma regra aberta');
  await theme(page, 'dark');
  await axe(page, 'editor com uma regra aberta (escuro)');

  // sair com mudança pendente pergunta antes
  await page.getByRole('navigation', { name: 'Governança de IA' }).getByRole('link', { name: 'Sessões' }).click();
  const leave = page.getByRole('dialog', { name: 'Sair sem salvar a política?' });
  await expect(leave).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(leave).toBeHidden();

  await page.getByRole('button', { name: 'Revisar e salvar…' }).click();
  const dialog = page.getByRole('dialog', { name: 'Salvar a política' });
  await expect(dialog).toContainText('Regra nova: negar ferramenta apagar_tudo');
  await axe(page, 'revisão da política');
  await dialog.getByRole('button', { name: 'Salvar' }).click();
  await expect(dialog).toBeHidden();
  expect(JSON.stringify(saved)).toContain('apagar_tudo');
  expect(problems).toEqual([]);
});

test('a 320 px nada vaza do cartão nem quebra letra por letra (conectores, erro)', async ({ page }) => {
  await mockAi(page, 'admin');
  await page.setViewportSize({ width: 320, height: 900 });
  await page.goto('/ai/politicas?tab=conectores');
  const caption = page.locator('caption.aiid-caption').first();
  await expect(caption).toBeVisible();
  await settle(page);
  expect((await caption.boundingBox())!.height).toBeLessThan(40);
  const leaks = await page.evaluate(() =>
    [...document.querySelectorAll<HTMLElement>('.table-cards tbody td')]
      .filter((td) => {
        const range = document.createRange();
        range.selectNodeContents(td);
        return [...range.getClientRects()].some((r) => r.width > 0 && r.right > td.closest('tr')!.getBoundingClientRect().right + 0.5);
      })
      .map((td) => td.textContent),
  );
  expect(leaks).toEqual([]);

  await page.goto('/ai/politicas?tab=execucao');
  const stacked = page.locator('.table-cards td.num:has(> .cell-sub)').first();
  await expect(stacked).toBeVisible();
  await expect(stacked).toHaveCSS('text-align', 'left');

  await page.route('**/api/ai/overview?*', (r) => r.fulfill({ status: 503, contentType: 'application/json', body: JSON.stringify({ error: { code: 'unavailable', message: 'indisponível' } }) }));
  await page.goto('/ai');
  const error = page.locator('.state-error').first();
  await expect(error).toBeVisible();
  // a mensagem usa a largura da tela, com o botão embaixo dela
  expect((await error.locator('.state-body').boundingBox())!.width).toBeGreaterThan(180);
});

test('o subtexto da célula nunca cola no texto, e o cartão sem margem não corta a última linha', async ({ page }) => {
  await mockAi(page, 'admin');
  for (const url of ['/ai/politicas?tab=execucao', '/ai/resposta', '/ai/politicas?tab=captura']) {
    for (const width of [1280, 320]) {
      await page.setViewportSize({ width, height: 900 });
      await page.goto(url);
      await expect(page.locator('.card-flush table').first()).toBeVisible();
      await page.waitForLoadState('networkidle');
      await settle(page);
      const found = await page.evaluate(() => {
        const subs = [...document.querySelectorAll('td .cell-sub')];
        const glued = subs.filter((el) => {
          // o texto que vem antes, na mesma célula, está em outra linha
          const range = document.createRange();
          range.setStart(el.parentElement!, 0);
          range.setEndBefore(el);
          const above = [...range.getClientRects()].filter((r) => r.width > 0);
          const top = el.getBoundingClientRect().top;
          return above.some((r) => r.top + r.height / 2 > top + 1);
        });
        const cut = [...document.querySelectorAll<HTMLElement>('.card-flush')].filter((card) => {
          const last = [...card.querySelectorAll('tr')].pop();
          return last && last.getBoundingClientRect().bottom > card.getBoundingClientRect().bottom + 0.5;
        });
        return { subs: subs.length, glued: glued.map((e) => e.parentElement!.textContent), cut: cut.map((c) => c.querySelector('h2, h3')?.textContent) };
      });
      expect(found.subs, url).toBeGreaterThan(0);
      expect(found.glued, `${url} a ${width}px`).toEqual([]);
      expect(found.cut, `${url} a ${width}px`).toEqual([]);
    }
  }
});
