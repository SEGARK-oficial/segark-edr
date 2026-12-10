/**
 * Captura as telas do console para a documentação (docs.segark.com, repositório segark-docs,
 * static/img/edr/<página>/<nome>.png). Instruções em docs/docs-screenshots.md.
 *
 * Não rode à mão: `e2e/run.sh docs-screenshots <dir>` sobe a pilha do e2e, semeia dados SINTÉTICOS
 * (e2e/docs_seed.py: empresa "suaempresa", hosts e endereços fictícios, licença e versões do agente
 * assinadas por chaves descartáveis), põe o agente substituto no ar e chama este script com:
 *
 *   E2E_BASE_URL=https://127.0.0.1:<porta do console>  DOCS_STATE=<work>/docs-state.json
 *   DOCS_COMPOSE_PS=<work>/compose-ps.txt  node scripts/docs-screenshots.mjs <dir de saída>
 *
 * Regras da doc: PNG, 1600 px de largura, tema claro, sem dado real de cliente e sem segredo visível.
 * Viewport de 1280 px com deviceScaleFactor 1,25 = 1600 px: o layout é o de um notebook comum e o
 * texto não sai borrado quando a página da doc reduz a imagem. O comando de instalação e o segredo do
 * MFA aparecem mascarados (são de uma pilha descartável, mas a regra é não mostrar segredo nenhum).
 */
/* global window, document -- used only inside page.evaluate(), which runs in the browser */
import { chromium } from '@playwright/test';
import { createHmac } from 'node:crypto';
import { mkdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const BASE = process.env.E2E_BASE_URL ?? 'https://127.0.0.1:19443';
const STATE = JSON.parse(readFileSync(process.env.DOCS_STATE ?? 'docs-state.json', 'utf8'));
const COMPOSE_PS = process.env.DOCS_COMPOSE_PS ?? '';
const OUT = process.argv[2];
if (!OUT) throw new Error('uso: node scripts/docs-screenshots.mjs <dir de saída>');

const WIDTH = 1280; // × 1,25 = 1600 px
const SCALE = 1.25;
const HEIGHT = 800;
const done = [];
const failed = [];

// ── TOTP (RFC 6238), o mesmo de tests/e2e/totp.ts ────────────────────────────────────────────────────
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32(text) {
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of text.replace(/=+$/, '').toUpperCase()) {
    value = ((value << 5) | B32.indexOf(ch)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function totp(secret, step) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', base32(secret)).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
let lastStep = STATE.admin_last_step ?? -1;
/** A code of a step the server has not seen yet (it never accepts the same step twice). */
async function freshCode(page) {
  let step = Math.floor(Date.now() / 30_000);
  while (step <= lastStep) {
    await page.waitForTimeout(1000);
    step = Math.floor(Date.now() / 30_000);
  }
  lastStep = step;
  return totp(STATE.admin_mfa_secret, step);
}

// ── helpers ──────────────────────────────────────────────────────────────────────────────────────────
function file(name) {
  const path = join(OUT, `${name}.png`);
  mkdirSync(dirname(path), { recursive: true });
  return path;
}

async function settle(page, ms = 600) {
  await page.waitForLoadState('networkidle').catch(() => {});
  // Fonts and the last React render (no spinner in the picture).
  await page.evaluate(() => document.fonts.ready);
  await page.locator('.spinner, [aria-busy="true"]').first().waitFor({ state: 'hidden', timeout: 10_000 }).catch(() => {});
  await page.waitForTimeout(ms);
}

/** Page height (CSS px) down to the bottom of `locator` plus a margin, with the page scrolled to the top. */
async function bottomOf(page, locator, pad = 24) {
  await locator.first().waitFor();
  await settle(page);
  await page.evaluate(() => window.scrollTo(0, 0));
  const bottom = await locator.first().evaluate((el) => el.getBoundingClientRect().bottom + window.scrollY);
  return Math.max(HEIGHT, Math.ceil(bottom + pad));
}

/** The page from its top (1600 px wide); `height` grows the viewport for a taller picture. */
async function shot(page, name, height = HEIGHT) {
  await page.setViewportSize({ width: WIDTH, height });
  await page.evaluate(() => window.scrollTo(0, 0));
  await settle(page);
  await page.screenshot({ path: file(name) });
  await page.setViewportSize({ width: WIDTH, height: HEIGHT });
  done.push(name);
  console.log(`ok  ${name}`);
}

/**
 * One part of the page in context: the top bar and the menu stay, the part is scrolled up to just below the
 * top bar (`top` px from the top of the window) and the window is at least as tall as the part. Full width, so
 * the image is 1600 px wide like the others.
 */
async function focus(page, locator, name, { pad = 24, top = 76 } = {}) {
  await locator.first().waitFor();
  await settle(page);
  const height = await locator.first().evaluate((el) => el.getBoundingClientRect().height);
  await page.setViewportSize({ width: WIDTH, height: Math.max(HEIGHT, Math.ceil(height + top + pad)) });
  await locator.first().evaluate((el, offset) => {
    window.scrollTo(0, Math.max(0, el.getBoundingClientRect().top + window.scrollY - offset));
  }, top);
  await page.waitForTimeout(400);
  await page.screenshot({ path: file(name) });
  await page.setViewportSize({ width: WIDTH, height: HEIGHT });
  done.push(name);
  console.log(`ok  ${name}`);
}

async function step(name, fn) {
  try {
    await fn();
  } catch (err) {
    failed.push(`${name}: ${String(err?.message ?? err).split('\n')[0]}`);
    console.log(`ERRO ${name}: ${String(err?.message ?? err).split('\n')[0]}`);
  }
}

const nav = (page) => page.getByRole('navigation', { name: 'Navegação principal' });

async function login(page, username, password) {
  await page.goto(`${BASE}/login`);
  await page.getByLabel('Usuário', { exact: true }).fill(username);
  await page.getByLabel('Senha', { exact: true }).fill(password);
  await page.getByRole('button', { name: 'Entrar' }).click();
}

// ── capture ──────────────────────────────────────────────────────────────────────────────────────────
const browser = await chromium.launch();
const newContext = () =>
  browser.newContext({
    viewport: { width: WIDTH, height: HEIGHT },
    deviceScaleFactor: SCALE,
    locale: 'pt-BR',
    timezoneId: 'America/Sao_Paulo',
    colorScheme: 'light',
    ignoreHTTPSErrors: true, // the e2e stack's private CA
  });

// 1. `docker compose ps`: the real output of the stack, in a plain monospaced page.
await step('edr/instalacao/compose-ps', async () => {
  const text = readFileSync(COMPOSE_PS, 'utf8').replace(/\s+$/, '');
  const ctx = await newContext();
  const page = await ctx.newPage();
  await page.setContent(`<!doctype html><meta charset="utf-8"><style>
    html,body{margin:0;background:#f6f8fa}
    pre{margin:24px;padding:20px 24px;background:#ffffff;color:#1f2328;border:1px solid #d0d7de;border-radius:8px;
        font:14px/1.55 "SF Mono",Menlo,Consolas,"DejaVu Sans Mono",monospace;white-space:pre;overflow:hidden}
    .prompt{color:#57606a}
  </style><pre></pre>`);
  await page.locator('pre').evaluate((pre, value) => {
    const [first, ...rest] = value.split('\n');
    const prompt = document.createElement('span');
    prompt.className = 'prompt';
    prompt.textContent = first;
    pre.append(prompt, '\n' + rest.join('\n'));
  }, text);
  const box = await page.locator('pre').boundingBox();
  await page.screenshot({ path: file('edr/instalacao/compose-ps'), clip: { x: 0, y: 0, width: WIDTH, height: Math.ceil(box.y + box.height + 24) } });
  done.push('edr/instalacao/compose-ps');
  console.log('ok  edr/instalacao/compose-ps');
  await ctx.close();
});

// 2. First access of a new user: the login screen, then the mandatory MFA enrolment (after the password change).
await step('edr/primeiro-acesso/login + mfa', async () => {
  const ctx = await newContext();
  const page = await ctx.newPage();
  await page.goto(`${BASE}/login`);
  await page.getByRole('heading', { name: 'Entrar no console' }).waitFor();
  await page.getByLabel('Usuário', { exact: true }).fill('admin@suaempresa');
  await page.getByLabel('Usuário', { exact: true }).blur();
  await shot(page, 'edr/primeiro-acesso/login');
  await login(page, STATE.newcomer_username, STATE.newcomer_password);
  await page.getByRole('heading', { name: 'Troca de senha obrigatória' }).waitFor();
  const form = page.getByRole('form', { name: 'Trocar a senha' });
  await form.locator('input[type=password]').nth(0).fill(STATE.newcomer_password);
  await form.locator('input[type=password]').nth(1).fill(STATE.newcomer_new_password);
  await form.locator('input[type=password]').nth(2).fill(STATE.newcomer_new_password);
  await form.getByRole('button', { name: 'Trocar senha e continuar' }).click();
  await page.getByRole('heading', { name: 'Cadastro obrigatório do segundo fator (MFA)' }).waitFor();
  await page.getByRole('button', { name: 'Gerar segredo' }).click();
  await page.getByLabel(/Código/).first().waitFor();
  // The base32 secret printed next to the QR code: masked (the QR code stays, it is what the page is about).
  await page.evaluate(() => {
    for (const code of document.querySelectorAll('code.secret-text')) {
      code.textContent = code.textContent
        .replace(/secret=[^&\s]+/g, 'secret=••••')
        .replace(/^[A-Z2-7 ]{16,}$/, (m) => m.replace(/[A-Z2-7]/g, '•'));
    }
  });
  await shot(page, 'edr/primeiro-acesso/mfa');
  await ctx.close();
});

// The rest as admin@suaempresa (password already definitive, MFA enrolled by the seed).
const ctx = await newContext();
const page = await ctx.newPage();
await login(page, STATE.admin_username, STATE.admin_password);
await page.getByLabel('Código de 6 dígitos').fill(await freshCode(page));
await page.getByRole('button', { name: 'Verificar' }).click();
await nav(page).waitFor();

await step('edr/primeiro-acesso/licenca', async () => {
  await page.goto(`${BASE}/license`);
  await page.getByRole('heading', { name: 'Licença', level: 1 }).waitFor();
  await page.getByText('Capacidade desta instalação').waitFor();
  await shot(page, 'edr/primeiro-acesso/licenca');
});

await step('edr/agente-linux/gerar-comando', async () => {
  await page.goto(`${BASE}/install`);
  await page.getByRole('button', { name: 'Obter o comando de instalação' }).click();
  const command = page.locator('textarea.install-command-text');
  await command.waitFor();
  // The link secret (and the enrollment credential it carries) is masked; the rest is the real command.
  await command.evaluate((el) => {
    el.value = el.value
      .replace(/(OPENEDR_TOKEN=)['"]?[A-Za-z0-9_.~-]+['"]?/g, '$1<segredo do link>')
      .replace(/(\/install\/)[A-Za-z0-9_-]{16,}/g, '$1SEGREDO-DO-LINK');
  });
  await shot(page, 'edr/agente-linux/gerar-comando', await bottomOf(page, page.locator('.quick-install')));
});

await step('edr/agente-linux/dispositivo-online', async () => {
  await page.goto(`${BASE}/devices`);
  await page.getByRole('table', { name: 'Lista de dispositivos' }).waitFor();
  await page.getByText('Online').first().waitFor();
  await shot(page, 'edr/agente-linux/dispositivo-online');
});

await step('edr/politicas/formulario', async () => {
  await page.goto(`${BASE}/policies/${STATE.pilot_policy}`);
  const notRecommended = page.getByText('Fora do recomendado', { exact: true }).first();
  await notRecommended.waitFor();
  const section = page.locator('fieldset, section, .card').filter({ has: notRecommended }).last();
  // Below the sticky "Configurações da versão" bar.
  await focus(page, section, 'edr/politicas/formulario', { top: 140 });
});

await step('edr/anti-ransomware/alerta', async () => {
  await page.goto(`${BASE}/alerts/${STATE.alerts['files-01']}`);
  const card = page.locator('.card').filter({ has: page.getByRole('button', { name: /Liberar/ }) });
  await focus(page, card, 'edr/anti-ransomware/alerta');
});

await step('edr/alertas/detalhe', async () => {
  await page.goto(`${BASE}/alerts/${STATE.alerts['web-01']}`);
  await page.getByText('História da detecção').waitFor();
  await page.getByText('disparou a detecção').waitFor();
  const tree = page.getByRole('region', { name: 'História da detecção' });
  await shot(page, 'edr/alertas/detalhe', await bottomOf(page, tree));
});

await step('edr/alertas/cadeia-comportamental', async () => {
  await page.goto(`${BASE}/alerts/${STATE.alerts['app-01']}`);
  const card = page.getByRole('region', { name: 'Cadeia comportamental' });
  await shot(page, 'edr/alertas/cadeia-comportamental', await bottomOf(page, card));
});

await step('edr/investigacao/historia-do-incidente', async () => {
  // The investigation is a tab of the detection: the chain to the detection as a graph, with its inspector.
  await page.goto(`${BASE}/alerts/${STATE.alerts['app-01']}?tab=investigation`);
  await page.getByRole('list', { name: 'Caminho até a detecção' }).waitFor();
  await page.getByRole('group', { name: 'Grafo da detecção' }).waitFor();
  await shot(page, 'edr/investigacao/historia-do-incidente', await bottomOf(page, page.locator('.sx-card')));
});

await step('edr/comportamental/dispositivo', async () => {
  await page.goto(`${BASE}/devices/${STATE.devices['app-01']}`);
  await page.getByRole('tablist', { name: 'Seções do dispositivo' }).getByRole('tab', { name: 'Atividade' }).click(); // opens on "Linha do tempo"
  const card = page.locator('.card').filter({ hasText: /motor comportamental/i }).last();
  await focus(page, card, 'edr/comportamental/dispositivo');
});

await step('edr/comportamental/promocao', async () => {
  await page.goto(`${BASE}/policies/${STATE.threat_policy}`);
  await page.getByRole('tab', { name: 'Promoção a alerta' }).click();
  await page.getByLabel('Conteúdo do sombra.json').fill(readFileSync(STATE.sombra, 'utf8'));
  await page.getByRole('button', { name: 'Validar proposta' }).click();
  await page.getByRole('table', { name: 'Regras propostas' }).waitFor();
  for (const box of await page.getByRole('checkbox', { name: /^Aceitar / }).all()) {
    if (!(await box.isChecked()) && (await box.isEnabled())) await box.check();
  }
  await page.getByRole('button', { name: 'Ver a diferença da nova versão' }).click();
  const diff = page.getByRole('table', { name: 'Diferença da nova versão' });
  await diff.waitFor();
  const tabs = page.getByRole('tab', { name: 'Promoção a alerta' });
  await settle(page);
  const top = await tabs.evaluate((el) => el.getBoundingClientRect().top + window.scrollY - 100);
  const bottom = await diff.evaluate((el) => el.closest('.card').getBoundingClientRect().bottom + window.scrollY + 24);
  await page.setViewportSize({ width: WIDTH, height: Math.ceil(bottom - top) + 64 });
  await page.evaluate((y) => window.scrollTo(0, y), Math.max(0, top - 64));
  await page.waitForTimeout(400);
  await page.screenshot({ path: file('edr/comportamental/promocao') });
  await page.setViewportSize({ width: WIDTH, height: HEIGHT });
  done.push('edr/comportamental/promocao');
  console.log('ok  edr/comportamental/promocao');
});

await step('edr/comportamental/resposta', async () => {
  await page.goto(`${BASE}/policies/${STATE.threat_policy}`);
  await page.getByRole('tab', { name: 'Resposta automática' }).click();
  const form = page.getByRole('region', { name: 'Resposta automática do motor comportamental' });
  await form.getByText(/dry-run/i).first().waitFor();
  // From the tabs (the risk warning sits right below them) to the end of the form.
  await settle(page);
  const tabs = page.getByRole('tab', { name: 'Resposta automática' });
  const top = await tabs.evaluate((el) => el.getBoundingClientRect().top + window.scrollY - 140);
  const bottom = await form.evaluate((el) => el.getBoundingClientRect().bottom + window.scrollY + 24);
  await page.setViewportSize({ width: WIDTH, height: Math.max(HEIGHT, Math.ceil(bottom - top)) });
  await page.evaluate((y) => window.scrollTo(0, y), Math.max(0, top));
  await page.waitForTimeout(400);
  await page.screenshot({ path: file('edr/comportamental/resposta') });
  await page.setViewportSize({ width: WIDTH, height: HEIGHT });
  done.push('edr/comportamental/resposta');
  console.log('ok  edr/comportamental/resposta');
});

await step('edr/atualizacoes/aneis', async () => {
  await page.goto(`${BASE}/platform?section=versions`);
  const card = page.getByRole('region', { name: 'Anéis de atualização', exact: true });
  await card.getByText('piloto').first().waitFor();
  await shot(page, 'edr/atualizacoes/aneis', await bottomOf(page, card));
});

await step('edr/live-query/resultado', async () => {
  await page.goto(`${BASE}/investigation/live-discover`);
  const library = page.getByRole('navigation', { name: 'Biblioteca de consultas' });
  await library.getByLabel('Buscar consultas').fill('Inventário de portas em escuta');
  await library.getByRole('button', { name: /Inventário de portas em escuta/ }).first().click();
  await page.getByRole('radio', { name: 'Todos online' }).or(page.getByRole('button', { name: 'Todos online' })).first().click();
  await page.getByLabel('Comentário (opcional, registrado na auditoria)').fill('Inventário de portas em escuta nos servidores');
  await page.getByRole('button', { name: /^Executar em \d+ dispositivos$/ }).click();
  const confirm = page.getByRole('dialog').getByRole('button', { name: /^Executar em/ });
  if (await confirm.isVisible({ timeout: 2000 }).catch(() => false)) await confirm.click();
  await page.getByText('postgres').first().waitFor({ timeout: 90_000 });
  const results = page.getByRole('region', { name: /^Resultados: / });
  await results.getByText('web-01').first().waitFor({ timeout: 60_000 });
  await page.getByRole('status').getByRole('button').first().click().catch(() => {}); // the "sent" toast
  await focus(page, results, 'edr/live-query/resultado');
});

await step('edr/resposta/live-response', async () => {
  await page.goto(`${BASE}/devices/${STATE.devices['web-01']}/live-response`);
  await page.locator('textarea').first().fill('Investigar a shell reversa detectada em web-01 (alerta de 19/11)');
  await page.getByRole('button', { name: 'Iniciar sessão' }).click();
  const term = page.locator('.xterm').first();
  await term.waitFor({ timeout: 60_000 });
  await page.getByText('root@web-01').first().waitFor({ timeout: 60_000 }).catch(() => {});
  await term.click();
  for (const command of ['id', 'ls -la /tmp', 'cat /tmp/.upd.sh | head -3', 'ss -tlnp']) {
    await page.keyboard.type(command, { delay: 15 });
    await page.keyboard.press('Enter');
    await page.waitForTimeout(700);
  }
  await shot(page, 'edr/resposta/live-response', 900);
  // End the session, so the transcript is closed and nothing stays open on the stand-in agent.
  await page.getByRole('button', { name: /Encerrar/ }).first().click().catch(() => {});
});

await ctx.close();
await browser.close();
console.log(`\n${done.length} capturas em ${OUT}`);
if (failed.length) {
  console.log(`falharam (${failed.length}):\n  ${failed.join('\n  ')}`);
  process.exitCode = 1;
}
