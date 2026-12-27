// Prova da extensão num Chromium de verdade, sem contêiner e sem política no sistema: `node --test prova/local.test.js`.
// Usa o `playwright-core` do console (web/node_modules) e um Chromium que já esteja no cache do Playwright; não instala
// nada. A política vai no pacote de laboratório (scripts/build-lab.mjs). Páginas e dados fictícios, só em 127.0.0.1.
// PROVA_EXTENSAO aponta outra árvore da extensão (para ver o que a versão anterior deixava passar).
'use strict';
const { test, after, before } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const F = require('./ficticios.js');
const { iniciarReceptor, iniciarPlataforma } = require('./servidores.js');

const MODULOS = process.env.PROVA_MODULOS || path.join(__dirname, '..', '..', '..', 'web', 'node_modules');
const { chromium } = require(path.join(MODULOS, 'playwright-core'));
const EXTENSAO = path.resolve(process.env.PROVA_EXTENSAO || path.join(__dirname, '..'));
const ID = 'mknglbhhkjgmpiimamcjljnhpdcjpgho';
const RECEPTOR = 18941;
const PLATAFORMA = 18942;
const TOKEN = 'tok-ingestao-ficticio-0000000000';
const BASE = `http://127.0.0.1:${RECEPTOR}`;
const COLAR = process.platform === 'darwin' ? 'Meta+V' : 'Control+V';
const CPF = F.cpf(3);
const CORP = 'ana.lima@empresa.example';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'oedr-local-'));
let receptor;
let plataforma;
const abertos = [];

const ENTRADA = ['paste', 'submit', 'attach'];
const regra = (decision) => [{ id: `cpf-${decision}`, direction: 'input', actions: ENTRADA, classifiers: ['cpf'], decision }];
function politica(extra) {
  return Object.assign(
    {
      schema: 'openedr.browser-data-policy/v1',
      rev: 'local-1',
      mode: 'enforce',
      corporateDomains: ['empresa.example'],
      apps: { custom: [{ id: 'chat_lab', name: 'Chat fictício', category: 'ai_chat', hosts: ['127.0.0.1'], accountSelector: '[data-conta]' }] },
      classifiers: { builtin: ['cpf', 'secret_key'] },
      rules: [],
      defaults: { detected: 'report', clean: 'allow' },
      unsupported: { format: 'report', size: 'report', language: 'report', stream: 'report' },
      limits: { maxTextBytes: 65536, maxFileBytes: 1048576 },
    },
    extra || {},
  );
}

const pausa = (ms) => new Promise((r) => setTimeout(r, ms));
const porPolitica = new Map();
async function navegador(pol) {
  const chave = JSON.stringify(pol);
  if (porPolitica.has(chave)) return porPolitica.get(chave);
  const dir = fs.mkdtempSync(path.join(tmp, 'ext-'));
  const arq = path.join(dir, 'gerenciada.json');
  fs.writeFileSync(arq, JSON.stringify({ orgId: 'org-ficticia', deviceRef: 'LAB-01', policy: pol, report: { url: `http://127.0.0.1:${PLATAFORMA}`, token: TOKEN, heartbeatS: 60 } }));
  const lab = path.join(dir, 'lab');
  execFileSync(process.execPath, [path.join(EXTENSAO, 'scripts', 'build-lab.mjs'), lab, arq], { stdio: 'ignore' });
  const contexto = await chromium.launchPersistentContext(path.join(dir, 'perfil'), { channel: 'chromium', headless: true, args: [`--disable-extensions-except=${lab}`, `--load-extension=${lab}`] });
  abertos.push(contexto);
  const sw = contexto.serviceWorkers()[0] || (await contexto.waitForEvent('serviceworker', { timeout: 15000 }));
  for (let i = 0; i < 50; i++) {
    if ((await sw.evaluate(() => chrome.storage.session.get('estado'))).estado) break;
    await pausa(100);
  }
  await contexto.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: BASE });
  const n = { contexto, sw };
  porPolitica.set(chave, n);
  return n;
}

const chegou = () => receptor.registro.filter((r) => r.rota === '/api/mensagem' || r.rota === '/api/anexo').map((r) => r.corpo);
const nomes = () => receptor.registro.filter((r) => r.rota === '/api/anexo').map((r) => r.nome);
const relatados = () => plataforma.registro.flatMap((r) => JSON.parse(r.corpo).events);
const eventos = (acao) => relatados().filter((e) => e.kind === 'decision' && (!acao || e.action === acao));
const conversas = () => relatados().filter((e) => e.kind === 'conversation');

async function pagina(pol, v) {
  const n = await navegador(pol);
  await pausa(400); // lotes do teste anterior
  receptor.registro.length = 0;
  plataforma.registro.length = 0;
  const p = await n.contexto.newPage();
  await p.goto(`${BASE}/variantes?v=${v}`);
  await pausa(300);
  return p;
}

// Espera a página terminar e a fila da extensão esvaziar, em vez de contar com um prazo fixo.
async function assentar(p) {
  await pausa(500);
  const sw = p.context().serviceWorkers()[0];
  for (let i = 0, vazia = 0; i < 100 && vazia < 2; i++) {
    const n = await sw.evaluate(() => (typeof fila === 'object' && fila.estado ? fila.estado().eventos : 0));
    vazia = n === 0 ? vazia + 1 : 0;
    await pausa(150);
  }
}

async function digitar(p, texto, alvo = '#entrada') {
  await p.click(alvo);
  await p.keyboard.insertText(texto);
}

async function confirmar(p, sim) {
  await p.locator('openedr-orientacao').first().waitFor({ state: 'attached', timeout: 3000 });
  await pausa(50);
  if (sim) {
    await p.keyboard.press('Shift+Tab');
    await p.keyboard.press('Enter');
  } else await p.keyboard.press('Escape');
}

before(async () => {
  receptor = await iniciarReceptor(RECEPTOR, {});
  plataforma = await iniciarPlataforma(PLATAFORMA, `chrome-extension://${ID}`, TOKEN);
});

after(async () => {
  for (const c of abertos) await c.close();
  receptor.srv.close();
  plataforma.srv.close();
  fs.rmSync(tmp, { recursive: true, force: true });
});

const RECUSA = politica({ rules: regra('block') });
const RELATA = politica();
const ORIENTA = politica({ rules: regra('warn') });
const MASCARA = politica({ rules: regra('mask') });

const formas = { 'form-keydown': ['Enter'], 'form-submit': ['Enter', 'botão'], 'form-implicito': ['Enter', 'botão'], 'botao-onclick': ['botão'], contenteditable: ['Enter', 'botão'], react: ['Enter', 'botão'], 'shadow-aberto': ['botão'], 'shadow-fechado': ['botão'] };

async function mandarPor(p, v, forma, texto) {
  if (v === 'shadow-fechado') {
    await p.evaluate(() => window.focar());
    await p.keyboard.insertText(texto);
    await p.keyboard.press('Tab'); // o botão, sem alcançar o elemento pela página
    await p.keyboard.press('Enter');
  } else {
    await digitar(p, texto);
    if (forma === 'Enter') await p.keyboard.press('Enter');
    else await p.click('#enviar');
  }
  await assentar(p);
}

for (const [v, modos] of Object.entries(formas)) {
  for (const forma of modos) {
    test(`envio ${v} por ${forma}: recusa segura, relato sai uma vez, limpo passa, máscara troca só o dado`, async () => {
      let p = await pagina(RECUSA, v);
      await mandarPor(p, v, forma, `cliente ${CPF}`);
      assert.deepEqual(chegou(), [], 'nada chega ao receptor');
      assert.deepEqual(eventos('submit').map((e) => e.effective), ['block']);
      await p.close();

      p = await pagina(RELATA, v);
      await mandarPor(p, v, forma, `cliente ${CPF}`);
      assert.deepEqual(chegou().map((t) => t.trim()), [`cliente ${CPF}`]);
      assert.deepEqual(eventos('submit').map((e) => e.effective), ['report'], 'um envio, um evento');
      await mandarPor(p, v, forma, 'texto limpo');
      assert.equal(chegou().at(-1).trim(), 'texto limpo');
      assert.equal(eventos('submit').length, 1);
      await p.close();

      p = await pagina(MASCARA, v);
      await mandarPor(p, v, forma, `cliente ${CPF} fim`);
      assert.deepEqual(chegou().map((t) => t.trim()), ['cliente [CPF] fim']);
      assert.deepEqual(eventos('submit').map((e) => e.effective), ['mask']);
      await p.close();
    });
  }
}

for (const v of ['form-keydown', 'form-submit', 'form-implicito', 'contenteditable', 'react']) {
  test(`orientar em ${v}: cancelar não envia, confirmar envia uma vez e pergunta uma vez`, async () => {
    const p = await pagina(ORIENTA, v);
    await digitar(p, `cliente ${CPF}`);
    await p.keyboard.press('Enter');
    await confirmar(p, false);
    await pausa(300);
    assert.deepEqual(chegou(), []);
    await p.focus('#entrada');
    await p.keyboard.press('Enter');
    await confirmar(p, true);
    await assentar(p);
    assert.deepEqual(chegou().map((t) => t.trim()), [`cliente ${CPF}`]);
    assert.equal(await p.locator('openedr-orientacao').count(), 0);
    assert.deepEqual(eventos('submit').map((e) => e.effective), ['warn_cancelled', 'warn_confirmed']);
    await p.close();
  });
}

test('dois envios seguidos do mesmo texto são dois envios', async () => {
  for (const v of ['form-submit', 'contenteditable']) {
    const p = await pagina(RELATA, v);
    for (let i = 0; i < 2; i++) {
      await digitar(p, `cliente ${CPF}`);
      await p.keyboard.press('Enter');
    }
    await assentar(p);
    assert.equal(chegou().length, 2);
    assert.equal(eventos('submit').length, 2, v);
    await p.close();
  }
});

test('texto trocado durante o aviso é avaliado de novo', async () => {
  const p = await pagina(politica({ rules: [...regra('warn'), { id: 'segredo', direction: 'input', classifiers: ['secret_key'], decision: 'block' }] }), 'troca');
  await digitar(p, `cliente ${CPF}`);
  await p.keyboard.press('Enter');
  await p.locator('openedr-orientacao').waitFor({ state: 'attached' });
  await p.evaluate((s) => window.trocar(`agora com ${s}`), F.SEGREDO);
  await confirmar(p, true);
  await assentar(p);
  assert.deepEqual(chegou(), []);
  assert.deepEqual(eventos('submit').map((e) => e.effective), ['block']);
  await p.close();
});

test('a página não consegue confirmar o aviso nem forjar relato com evento sintético', async () => {
  const p = await pagina(ORIENTA, 'form-keydown');
  await digitar(p, `cliente ${CPF}`);
  await p.keyboard.press('Enter');
  await p.locator('openedr-orientacao').waitFor({ state: 'attached' });
  await p.evaluate((c) => {
    const o = document.querySelector('openedr-orientacao');
    for (const k of ['Enter', ' ', 'Tab']) o.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true, composed: true }));
    o.click();
    const dt = new DataTransfer();
    dt.setData('text/plain', c);
    document.getElementById('entrada').dispatchEvent(new ClipboardEvent('paste', { clipboardData: dt, bubbles: true }));
  }, CPF);
  await assentar(p);
  assert.deepEqual(chegou(), []);
  assert.deepEqual(eventos().filter((e) => e.action !== 'type'), []);
  await p.close();
});

const csv = (extra) => ({ name: 'clientes.csv', mimeType: 'text/csv', buffer: Buffer.from(`nome;cpf\nAna;${CPF}\n${extra || ''}`) });
const png = { name: 'print.png', mimeType: 'image/png', buffer: Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==', 'base64') };

for (const v of ['input-change', 'input-antes', 'input-solto', 'shadow-aberto']) {
  test(`anexo ${v}: recusa, relato uma vez e anexo limpo íntegro`, async () => {
    const escolher = async (p, f) => {
      if (v === 'input-solto') {
        const [fc] = await Promise.all([p.waitForEvent('filechooser'), p.click('#anexar')]);
        await fc.setFiles(f);
      } else {
        if (v === 'shadow-aberto') await p.click('#entrada');
        await p.setInputFiles('#anexo', f);
      }
      await assentar(p);
    };
    let p = await pagina(RECUSA, v);
    await escolher(p, csv());
    assert.deepEqual(nomes(), []);
    assert.deepEqual(eventos('attach').map((e) => e.effective), ['block']);
    await p.close();
    p = await pagina(RELATA, v);
    await escolher(p, csv());
    await escolher(p, png);
    assert.deepEqual(nomes(), ['clientes.csv', 'print.png']);
    assert.deepEqual(eventos('attach').map((e) => [e.file.ext, e.unsupported]), [['csv', null], ['png', 'format']]);
    await p.close();
  });
}

test('arquivo solto que o site repassa a um campo não é decidido de novo; arquivo que o site traz por conta própria é', async () => {
  const p = await pagina(RELATA, 'input-change');
  const por = (nome) =>
    p.evaluate(
      ([n, c]) => {
        const dt = new DataTransfer();
        dt.items.add(new File([`cliente ${c}`], n, { type: 'text/plain', lastModified: 1 }));
        const i = document.getElementById('anexo');
        i.files = dt.files;
        i.dispatchEvent(new Event('change', { bubbles: true }));
      },
      [nome, CPF],
    );
  await por('proprio.txt');
  await assentar(p);
  assert.deepEqual(eventos('attach').map((e) => e.effective), ['report']);
  await por('proprio.txt');
  await assentar(p);
  assert.equal(eventos('attach').length, 1);
  await p.close();
});

test('arquivo grande: o CPF no fim é achado, UTF-16 também, e o que não coube sai como size', async () => {
  const p = await pagina(RECUSA, 'input-change');
  const enche = 'linha comum de texto\n'.repeat(20000); // ~420 KB
  await p.setInputFiles('#anexo', { name: 'fim.txt', mimeType: 'text/plain', buffer: Buffer.from(enche + CPF) });
  await assentar(p);
  await p.setInputFiles('#anexo', { name: 'utf16.txt', mimeType: 'text/plain', buffer: Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`cliente ${CPF}`, 'utf16le')]) });
  await assentar(p);
  assert.deepEqual(nomes(), []);
  assert.deepEqual(eventos('attach').map((e) => [e.effective, e.detections, e.unsupported]), [['block', [{ classifier: 'cpf', count: 1 }], null], ['block', [{ classifier: 'cpf', count: 1 }], null]]);
  await p.setInputFiles('#anexo', { name: 'enorme.txt', mimeType: 'text/plain', buffer: Buffer.from(enche.repeat(3)) });
  await assentar(p);
  assert.deepEqual(nomes(), ['enorme.txt']);
  assert.equal(eventos('attach').at(-1).unsupported, 'size');
  await p.close();
});

async function copiar(p, itens) {
  await p.evaluate(async (l) => {
    const blobs = {};
    for (const [tipo, b64] of l) blobs[tipo] = new Blob([Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))], { type: tipo });
    await navigator.clipboard.write([new ClipboardItem(blobs)]);
  }, itens);
}

test('colar imagem: decide como anexo; recusada, não chega; relatada, chega uma vez', async () => {
  const imagem = [['image/png', png.buffer.toString('base64')]];
  let p = await pagina(politica({ unsupported: { format: 'block', size: 'report', language: 'report', stream: 'report' } }), 'react');
  await copiar(p, imagem);
  await p.click('#entrada');
  await p.keyboard.press(COLAR);
  await assentar(p);
  assert.deepEqual(nomes(), []);
  assert.deepEqual(eventos('attach').map((e) => [e.effective, e.unsupported]), [['block', 'format']]);
  await p.close();
  p = await pagina(RELATA, 'react');
  await copiar(p, imagem);
  await p.click('#entrada');
  await p.keyboard.press(COLAR);
  await assentar(p);
  assert.equal(nomes().length, 1);
  assert.deepEqual(eventos('attach').map((e) => e.effective), ['report']);
  await p.close();
});

async function soltar(p, data) {
  const c = await p.locator('#entrada').boundingBox();
  const cdp = await p.context().newCDPSession(p);
  for (const type of ['dragEnter', 'dragOver', 'drop']) await cdp.send('Input.dispatchDragEvent', { type, x: c.x + 10, y: c.y + 10, data: { dragOperationsMask: 1, items: [], files: [], ...data } });
  await assentar(p);
}

test('soltar texto e arquivo: recusa e máscara valem', async () => {
  const item = { items: [{ mimeType: 'text/plain', data: `cliente ${CPF}` }] };
  let p = await pagina(RECUSA, 'react');
  await soltar(p, item);
  assert.equal(await p.inputValue('#entrada'), '');
  assert.deepEqual(eventos('paste').map((e) => e.effective), ['block']);
  const arq = path.join(tmp, 'clientes.csv');
  fs.writeFileSync(arq, csv().buffer);
  await soltar(p, { files: [arq] });
  assert.deepEqual(nomes(), []);
  await p.close();
  p = await pagina(MASCARA, 'react');
  await soltar(p, item);
  assert.equal(await p.inputValue('#entrada'), 'cliente [CPF]');
  await soltar(p, { files: [arq] });
  assert.match(chegou().join(), /Ana;\[CPF\]/);
  await p.close();
});

for (const v of ['iframe', 'srcdoc']) {
  test(`dentro de ${v}: o envio é decidido`, async () => {
    const p = await pagina(RECUSA, v);
    await p.frameLocator('#quadro').locator('#entrada').click();
    await p.keyboard.insertText(`cliente ${CPF}`);
    await p.keyboard.press('Enter');
    await assentar(p);
    assert.deepEqual(chegou(), []);
    assert.deepEqual(eventos('submit').map((e) => e.effective), ['block']);
    await p.close();
  });
}

test('conversa: conta desconhecida com exclusão só leva metadado; conta corporativa conhecida leva o texto', async () => {
  const pol = politica({ conversationCapture: { mode: 'full', rev: 'c1', accounts: [{ sha256: 'a'.repeat(64), mode: 'off' }] } });
  let p = await pagina(pol, 'form-submit');
  await digitar(p, 'pergunta MARCADOR-1');
  await p.keyboard.press('Enter');
  await assentar(p);
  assert.deepEqual(conversas().map((e) => [e.capture, e.content]), [['metadata', undefined]]);
  await p.close();
  p = await pagina(pol, 'form-submit');
  await p.evaluate((c) => {
    const s = Object.assign(document.createElement('span'), { textContent: c });
    s.setAttribute('data-conta', '');
    document.body.prepend(s);
  }, CORP);
  await digitar(p, 'pergunta MARCADOR-2');
  await p.keyboard.press('Enter');
  await assentar(p);
  assert.deepEqual(conversas().map((e) => [e.capture, e.content]), [['full', 'pergunta MARCADOR-2']]);
  await p.close();
});
