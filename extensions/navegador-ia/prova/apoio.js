// Apoio da prova local: política de laboratório, escrita da política corporativa REAL nos caminhos que o navegador
// lê no Linux, abertura do Chromium do Playwright com perfil temporário e leitura do estado da extensão.
'use strict';
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('@playwright/test');

const ID = 'mknglbhhkjgmpiimamcjljnhpdcjpgho';
const PORTA_RECEPTOR = 18931;
const PORTA_PLATAFORMA = 18932;
const TOKEN = 'tok-ingestao-ficticio-0000000000';
const EXT_LAB = process.env.EXT_LAB || path.join(__dirname, '..', 'dist', 'lab');
const EXT_PROD = process.env.EXT_PROD || path.join(__dirname, '..');

// Caminhos de política gerenciada no Linux: Chromium, Chrome e Chrome for Testing.
const DIRS_POLITICA = ['/etc/chromium/policies/managed', '/etc/opt/chrome/policies/managed', '/etc/opt/chrome_for_testing/policies/managed'];
const ARQ_POLITICA = 'openedr-navegador-ia.json';

function politicaLab(extra) {
  return Object.assign(
    {
      schema: 'openedr.browser-data-policy/v1',
      rev: 'bdp-lab-2026-12-20.1',
      mode: 'enforce',
      corporateDomains: ['empresa.example'],
      apps: {
        custom: [
          { id: 'chat_lab', name: 'Chat de IA fictício', category: 'ai_chat', hosts: ['127.0.0.1'], accountSelector: '[data-conta]', composerSelector: '#entrada', sendSelector: '#enviar', responseSelector: '#respostas' },
          { id: 'chat_proibido', name: 'Chat proibido fictício', category: 'ai_chat', hosts: ['localhost'] },
        ],
        blocked: ['chat_proibido'],
      },
      classifiers: {
        builtin: ['cpf', 'cnpj', 'secret_key', 'private_key', 'jwt', 'email'],
        custom: [{ id: 'projeto_x', label: 'Projeto X', pattern: 'PROJ-X-[0-9]{4}', flags: 'i' }],
        keywords: [{ id: 'confidencial', terms: ['CONFIDENCIAL-FICTICIO'] }],
      },
      rules: [
        { id: 'corp-mascara', account: ['corporate'], direction: 'input', actions: ['paste', 'submit', 'attach'], classifiers: ['cpf', 'cnpj'], decision: 'mask' },
        { id: 'pessoal-recusa', account: ['personal'], direction: 'input', actions: ['paste', 'submit', 'attach'], classifiers: ['cpf', 'cnpj', 'email', 'projeto_x', 'confidencial'], decision: 'block', message: 'Conta pessoal: dados da empresa não podem ser enviados.' },
        { id: 'desconhecida-orienta', account: ['unknown'], direction: 'input', actions: ['paste', 'submit', 'attach'], classifiers: ['cpf', 'cnpj'], decision: 'warn' },
        { id: 'segredo', account: ['corporate', 'personal', 'unknown'], direction: 'input', actions: ['paste', 'submit', 'attach'], classifiers: ['secret_key', 'private_key', 'jwt'], decision: 'block' },
        { id: 'digitar-corp', account: ['corporate'], direction: 'input', actions: ['type'], classifiers: ['cpf', 'cnpj'], decision: 'report' },
        { id: 'digitar-pessoal', account: ['personal'], direction: 'input', actions: ['type'], classifiers: ['cpf', 'cnpj'], decision: 'warn' },
        { id: 'saida-pessoal', account: ['personal'], direction: 'output', actions: ['response_stream'], classifiers: ['cpf'], decision: 'block' },
        { id: 'saida-corp', account: ['corporate'], direction: 'output', actions: ['response_stream'], classifiers: ['cpf'], decision: 'report' },
      ],
      defaults: { detected: 'report', clean: 'allow' },
      unsupported: { format: 'block', size: 'warn', language: 'report', stream: 'report' },
      limits: { maxTextBytes: 4096, maxFileBytes: 65536 },
    },
    extra || {},
  );
}

function gerenciada(policy) {
  return { orgId: 'org-ficticia-lab', deviceRef: 'LAB-01', policy, report: { url: `http://127.0.0.1:${PORTA_PLATAFORMA}`, token: TOKEN, heartbeatS: 60 } };
}

// Escreve a política corporativa no formato do Linux (`3rdparty.extensions.<id>`); null = sem política (perfil
// não gerenciado). `dirs` restringe os caminhos (descoberta de qual o navegador lê).
function escreverPolitica(managed, dirs) {
  for (const d of DIRS_POLITICA) {
    const arq = path.join(d, ARQ_POLITICA);
    fs.rmSync(arq, { force: true });
    if (managed && (!dirs || dirs.includes(d))) {
      fs.mkdirSync(d, { recursive: true });
      fs.writeFileSync(arq, JSON.stringify({ '3rdparty': { extensions: { [ID]: managed } } }, null, 2));
    }
  }
}

async function abrir({ extensao = EXT_LAB } = {}) {
  const perfil = fs.mkdtempSync(path.join(os.tmpdir(), 'oedr-perfil-'));
  const args = extensao ? [`--disable-extensions-except=${extensao}`, `--load-extension=${extensao}`] : ['--disable-extensions'];
  const contexto = await chromium.launchPersistentContext(perfil, { channel: 'chromium', headless: true, args });
  let sw = null;
  if (extensao) {
    sw = contexto.serviceWorkers().find((w) => w.url().startsWith(`chrome-extension://${ID}/`));
    if (!sw) sw = await contexto.waitForEvent('serviceworker', { predicate: (w) => w.url().startsWith(`chrome-extension://${ID}/`), timeout: 15000 });
  }
  await contexto.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: `http://127.0.0.1:${PORTA_RECEPTOR}` });
  return { contexto, sw, perfil };
}

async function estadoExtensao(sw, esperar) {
  const limite = Date.now() + 10000;
  for (;;) {
    const s = await sw.evaluate(() => chrome.storage.session.get(null));
    if (s.estado && (!esperar || esperar(s))) return s;
    if (Date.now() > limite) return s;
    await new Promise((r) => setTimeout(r, 200));
  }
}

async function fechar(a) {
  await a.contexto.close();
  fs.rmSync(a.perfil, { recursive: true, force: true });
}

module.exports = { ID, PORTA_RECEPTOR, PORTA_PLATAFORMA, TOKEN, EXT_LAB, EXT_PROD, DIRS_POLITICA, politicaLab, gerenciada, escreverPolitica, abrir, estadoExtensao, fechar };
