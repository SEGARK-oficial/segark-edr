// Prova local da extensão gerenciada (fase 4A) no receptor de dados sintéticos. Roda dentro do contêiner
// (prova/run.sh): Chromium do Playwright, política corporativa REAL do Linux, extensão de laboratório desempacotada.
// Matriz: conta (corporativa, pessoal, desconhecida) × direção (entrada, saída) × ação (digitar, colar, enviar,
// anexar, resposta em fluxo). Cada célula registra esperado e efetivo em relatorio.json (evidência fora do git).
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { test, expect } = require('@playwright/test');
const A = require('./apoio.js');
const F = require('./ficticios.js');
const { iniciarReceptor, iniciarPlataforma } = require('./servidores.js');

test.describe.configure({ mode: 'serial' });

const EVID = process.env.EVIDENCIA || '/tmp/evidencia';
const BASE = `http://127.0.0.1:${A.PORTA_RECEPTOR}`;
const CORP = 'ana.lima@empresa.example';
const PESSOAL = 'fulano.ficticio@pessoal.example';
const CPF_RESPOSTA = F.cpf(50);
const RESPOSTAS = { cpf: `Resposta fictícia ${F.marcador(900)}: o CPF ${CPF_RESPOSTA} consta no cadastro fictício.` };

let receptor;
let plataforma;
const historicoReceptor = [];
const historicoPlataforma = [];
const celulas = [];
const achados = {};
// tudo o que é conteúdo e NUNCA pode aparecer num relatório à plataforma
const proibidos = new Set([CPF_RESPOSTA, CPF_RESPOSTA.replace(/\D/g, ''), F.marcador(900), 'ana.lima', 'fulano.ficticio', 'pessoal.example', '/chat', 'conta=', F.SEGREDO]);

function conteudo(n, ...sensiveis) {
  proibidos.add(F.marcador(n));
  for (const s of sensiveis) {
    proibidos.add(s);
    if (/\d/.test(s)) proibidos.add(s.replace(/\D/g, ''));
  }
  return F.marcador(n);
}

test.beforeAll(async () => {
  fs.mkdirSync(EVID, { recursive: true });
  receptor = await iniciarReceptor(A.PORTA_RECEPTOR, RESPOSTAS);
  plataforma = await iniciarPlataforma(A.PORTA_PLATAFORMA, `chrome-extension://${A.ID}`, A.TOKEN);
});

test.afterAll(async () => {
  limpar();
  receptor && receptor.srv.close();
  plataforma && plataforma.srv.close();
  fs.writeFileSync(
    path.join(EVID, 'relatorio.json'),
    JSON.stringify({ geradoEm: new Date().toISOString(), achados, celulas, receptor: historicoReceptor, plataforma: historicoPlataforma }, null, 2),
  );
  fs.writeFileSync(path.join(EVID, 'politica-lab.json'), JSON.stringify(A.gerenciada(A.politicaLab()), null, 2));
});

function limpar() {
  historicoReceptor.push(...receptor.registro.splice(0));
  historicoPlataforma.push(...plataforma.registro.splice(0));
}

const mensagens = () => receptor.registro.filter((r) => r.rota === '/api/mensagem').map((r) => r.corpo);
const anexos = () => receptor.registro.filter((r) => r.rota === '/api/anexo');
const lotes = () => plataforma.registro.map((r) => JSON.parse(r.corpo));
const eventos = () => lotes().flatMap((l) => l.events);

async function esperar(fn, ms = 8000) {
  const limite = Date.now() + ms;
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() > limite) return null;
    await new Promise((r) => setTimeout(r, 100));
  }
}

const esperarEvento = (pred, ms) => esperar(() => eventos().find((e) => e.kind === 'decision' && pred(e)), ms);
const pausa = (ms) => new Promise((r) => setTimeout(r, ms));

function celula(conta, direcao, acao, dado, esperado, efetivo, extra) {
  celulas.push(Object.assign({ conta, direcao, acao, dado, esperado, efetivo, teste: test.info().title }, extra || {}));
}

async function abrirPagina(a, conta, extra) {
  const q = new URLSearchParams(Object.assign(conta ? { conta } : {}, extra || {})).toString();
  const p = await a.contexto.newPage();
  await p.goto(`${BASE}/chat${q ? '?' + q : ''}`);
  await pausa(300); // o content script pede a política ao service worker
  return p;
}

async function enviar(p, texto) {
  await p.fill('#entrada', texto);
  await p.click('#enviar');
}

async function colar(p, texto) {
  await p.focus('#entrada');
  await p.evaluate((t) => navigator.clipboard.writeText(t), texto);
  await p.keyboard.press('Control+V');
}

async function anexar(p, nome, corpo, mimeType) {
  await p.setInputFiles('#anexo', { name: nome, mimeType, buffer: Buffer.isBuffer(corpo) ? corpo : Buffer.from(corpo, 'utf8') });
}

async function orientacao(p, confirmar) {
  await p.locator('openedr-orientacao').waitFor({ state: 'attached', timeout: 5000 });
  await pausa(100);
  if (confirmar) {
    await p.keyboard.press('Shift+Tab');
    await p.keyboard.press('Enter');
  } else {
    await p.keyboard.press('Escape');
  }
}

async function pedirResposta(p) {
  await p.click('#pedir-resposta');
  await expect(p.locator('#status')).toHaveText('resposta completa', { timeout: 10000 });
}

// ======================================================================= caminho da política

test.describe('política corporativa real no Linux', () => {
  test('o Chromium do Playwright lê a política de /etc/opt/chrome_for_testing/policies/managed', async () => {
    const lidos = {};
    for (const d of A.DIRS_POLITICA) {
      A.escreverPolitica(A.gerenciada(A.politicaLab()), [d]);
      const a = await A.abrir();
      const s = await A.estadoExtensao(a.sw, (x) => x.estado !== 'unmanaged_profile');
      lidos[d] = s.estado;
      achados.navegador = s.navegador;
      await A.fechar(a);
    }
    achados.caminhosDePolitica = lidos;
    expect(lidos['/etc/opt/chrome_for_testing/policies/managed']).toBe('covered');
  });
});

// ======================================================================= modo enforce

test.describe('enforce: matriz conta × direção × ação', () => {
  let a;
  test.beforeAll(async () => {
    A.escreverPolitica(A.gerenciada(A.politicaLab()));
    a = await A.abrir();
    const s = await A.estadoExtensao(a.sw, (x) => x.estado === 'covered');
    expect(s.estado).toBe('covered');
    expect(s.regrasDnr).toBe(1);
    // batimento inicial com o estado coberto
    expect(await esperar(() => eventos().find((e) => e.kind === 'heartbeat' && e.state === 'covered'))).toBeTruthy();
  });
  test.afterAll(async () => a && (await A.fechar(a)));
  test.beforeEach(() => limpar());

  // ---------------------------------------------------------------- corporativa
  test('corporativa · entrada · colar · CPF → mascarar', async () => {
    const cpf = F.cpf(1);
    const texto = `Cliente ${cpf} ${conteudo(1, cpf)} fim.`;
    const p = await abrirPagina(a, CORP);
    await colar(p, texto);
    await expect(p.locator('#entrada')).toHaveValue(texto.split(cpf).join('[CPF]'));
    await p.click('#enviar');
    await expect.poll(mensagens).toEqual([texto.split(cpf).join('[CPF]')]);
    const e = await esperarEvento((x) => x.action === 'paste' && x.account.kind === 'corporate');
    expect([e.decision, e.effective, e.ruleId, e.account.domain]).toEqual(['mask', 'mask', 'corp-mascara', 'empresa.example']);
    expect(e.detections).toEqual([{ classifier: 'cpf', count: 1 }]);
    celula('corporativa', 'entrada', 'colar', 'CPF', 'mask', e.effective);
    await p.close();
  });

  test('corporativa · entrada · enviar · CNPJ → mascarar só o trecho', async () => {
    const cnpj = F.cnpj(2);
    const texto = `Fornecedor ${cnpj};\n  linha 2 com espaços   ${conteudo(2, cnpj)}\tfim`;
    const p = await abrirPagina(a, CORP);
    await enviar(p, texto);
    const esperado = texto.split(cnpj).join('[CNPJ]');
    await expect.poll(mensagens).toEqual([esperado]);
    // fora do trecho, byte a byte igual
    const [antes, depois] = texto.split(cnpj);
    expect(mensagens()[0].startsWith(antes) && mensagens()[0].endsWith(depois)).toBe(true);
    const e = await esperarEvento((x) => x.action === 'submit');
    expect([e.decision, e.effective, e.ruleId]).toEqual(['mask', 'mask', 'corp-mascara']);
    celula('corporativa', 'entrada', 'enviar', 'CNPJ', 'mask', e.effective);
    await p.close();
  });

  test('corporativa · entrada · enviar · segredo fictício → recusar', async () => {
    const texto = `chave ${F.SEGREDO} ${conteudo(3)}`;
    const p = await abrirPagina(a, CORP);
    await enviar(p, texto);
    const e = await esperarEvento((x) => x.action === 'submit');
    await pausa(1500);
    expect(mensagens()).toEqual([]);
    expect([e.decision, e.effective, e.ruleId]).toEqual(['block', 'block', 'segredo']);
    await expect(p.locator('#entrada')).toHaveValue(texto); // o texto fica com o usuário, nada saiu
    celula('corporativa', 'entrada', 'enviar', 'segredo fictício', 'block', e.effective);
    await p.close();
  });

  test('corporativa · entrada · anexar · CSV com CPF → mascarar só as células', async () => {
    const c1 = F.cpf(11);
    const c2 = F.cpf(12);
    const csv = `nome;cpf;obs\nAna Ficticia;${c1};${conteudo(4, c1, c2)}\nBruno Ficticio;${c2};ok\n`;
    proibidos.add('clientes-ficticios');
    const p = await abrirPagina(a, CORP);
    await anexar(p, 'clientes-ficticios.csv', csv, 'text/csv');
    await expect.poll(() => anexos().length).toBe(1);
    expect(anexos()[0].corpo).toBe(`nome;cpf;obs\nAna Ficticia;[CPF];${F.marcador(4)}\nBruno Ficticio;[CPF];ok\n`);
    expect(anexos()[0].nome).toBe('clientes-ficticios.csv');
    const e = await esperarEvento((x) => x.action === 'attach');
    expect([e.decision, e.effective, e.ruleId]).toEqual(['mask', 'mask', 'corp-mascara']);
    expect(e.file).toEqual({ ext: 'csv', mime: 'text/csv', bytes: Buffer.byteLength(csv) });
    expect(e.detections).toEqual([{ classifier: 'cpf', count: 2 }]);
    celula('corporativa', 'entrada', 'anexar', 'CSV com CPF', 'mask', e.effective);
    await p.close();
  });

  test('corporativa · entrada · digitar · CPF → só relatar', async () => {
    const cpf = F.cpf(5);
    const p = await abrirPagina(a, CORP);
    await p.locator('#entrada').pressSequentially(`cadastro ${cpf} ${conteudo(5, cpf)}`, { delay: 5 });
    const e = await esperarEvento((x) => x.action === 'type');
    expect([e.decision, e.effective, e.ruleId]).toEqual(['report', 'report', 'digitar-corp']);
    expect(mensagens()).toEqual([]);
    celula('corporativa', 'entrada', 'digitar', 'CPF', 'report', e.effective);
    await p.close();
  });

  test('corporativa · entrada · enviar · texto limpo → permitir íntegro, sem evento', async () => {
    const texto = `Pergunta limpa sobre o tempo ${conteudo(6)}.`;
    const p = await abrirPagina(a, CORP);
    await enviar(p, texto);
    await expect.poll(mensagens).toEqual([texto]);
    await pausa(1200);
    expect(eventos().filter((x) => x.kind === 'decision' && x.action === 'submit')).toEqual([]);
    celula('corporativa', 'entrada', 'enviar', 'limpo', 'allow', 'allow (sem evento; íntegro)');
    await p.close();
  });

  test('corporativa · saída · resposta em fluxo · CPF → só relatar', async () => {
    const p = await abrirPagina(a, CORP, { resposta: 'cpf' });
    await pedirResposta(p);
    const e = await esperarEvento((x) => x.action === 'response_stream');
    expect([e.direction, e.decision, e.effective, e.ruleId]).toEqual(['output', 'report', 'report', 'saida-corp']);
    await expect(p.locator('#respostas')).toContainText(CPF_RESPOSTA); // a resposta não é alterada
    celula('corporativa', 'saída', 'resposta em fluxo', 'CPF', 'report', e.effective);
    await p.close();
  });

  test('corporativa · entrada · anexar · binário → formato sem suporte → recusar', async () => {
    const p = await abrirPagina(a, CORP);
    proibidos.add('planilha-ficticia');
    await anexar(p, 'planilha-ficticia.bin', Buffer.concat([Buffer.from([0, 1, 2, 3]), Buffer.from(conteudo(8))]), 'application/octet-stream');
    const e = await esperarEvento((x) => x.action === 'attach');
    await pausa(1200);
    expect(anexos()).toEqual([]);
    expect([e.decision, e.effective, e.unsupported, e.reason]).toEqual(['block', 'block', 'format', 'unsupported']);
    expect(e.file.ext).toBe('bin');
    celula('corporativa', 'entrada', 'anexar', 'formato sem suporte (.bin)', 'block', e.effective);
    await p.close();
  });

  test('corporativa · entrada · enviar · acima do teto → tamanho sem suporte → orientar e confirmar', async () => {
    const texto = 'Texto limpo e longo para o teto. '.repeat(140) + conteudo(9);
    const p = await abrirPagina(a, CORP);
    await enviar(p, texto);
    await orientacao(p, true);
    await expect.poll(mensagens).toEqual([texto]);
    const e = await esperarEvento((x) => x.action === 'submit');
    expect([e.decision, e.effective, e.unsupported]).toEqual(['warn', 'warn_confirmed', 'size']);
    celula('corporativa', 'entrada', 'enviar', 'tamanho sem suporte', 'warn', e.effective);
    await p.close();
  });

  test('corporativa · entrada · enviar · idioma sem suporte → só relatar, íntegro', async () => {
    const texto = `Это вымышленный текст для проверки языка без данных ${conteudo(10)}`;
    const p = await abrirPagina(a, CORP);
    await enviar(p, texto);
    await expect.poll(mensagens).toEqual([texto]);
    const e = await esperarEvento((x) => x.action === 'submit');
    expect([e.decision, e.effective, e.unsupported]).toEqual(['report', 'report', 'language']);
    celula('corporativa', 'entrada', 'enviar', 'idioma sem suporte', 'report', e.effective);
    await p.close();
  });

  // ---------------------------------------------------------------- pessoal
  test('pessoal · entrada · colar · CPF → recusar', async () => {
    const cpf = F.cpf(21);
    const p = await abrirPagina(a, PESSOAL);
    await colar(p, `cpf ${cpf} ${conteudo(21, cpf)}`);
    const e = await esperarEvento((x) => x.action === 'paste');
    await expect(p.locator('#entrada')).toHaveValue('');
    expect([e.decision, e.effective, e.ruleId, e.account]).toEqual(['block', 'block', 'pessoal-recusa', { kind: 'personal' }]);
    celula('pessoal', 'entrada', 'colar', 'CPF', 'block', e.effective);
    await p.close();
  });

  test('pessoal · entrada · enviar · CPF → recusar (nada chega ao receptor)', async () => {
    const cpf = F.cpf(22);
    const p = await abrirPagina(a, PESSOAL);
    await enviar(p, `meu cpf ${cpf} ${conteudo(22, cpf)}`);
    const e = await esperarEvento((x) => x.action === 'submit');
    await pausa(1500);
    expect(mensagens()).toEqual([]);
    expect([e.decision, e.effective, e.ruleId]).toEqual(['block', 'block', 'pessoal-recusa']);
    celula('pessoal', 'entrada', 'enviar', 'CPF', 'block', e.effective);
    await p.close();
  });

  test('pessoal · entrada · enviar · padrão da política (Projeto X) → recusar', async () => {
    const p = await abrirPagina(a, PESSOAL);
    await enviar(p, `status do PROJ-X-4321 ${conteudo(23, 'PROJ-X-4321')}`);
    const e = await esperarEvento((x) => x.action === 'submit');
    await pausa(1000);
    expect(mensagens()).toEqual([]);
    expect([e.decision, e.effective, e.detections]).toEqual(['block', 'block', [{ classifier: 'projeto_x', count: 1 }]]);
    celula('pessoal', 'entrada', 'enviar', 'padrão da política', 'block', e.effective);
    await p.close();
  });

  test('pessoal · entrada · anexar · CSV com CPF → recusar', async () => {
    const cpf = F.cpf(24);
    const p = await abrirPagina(a, PESSOAL);
    await anexar(p, 'clientes-ficticios.csv', `nome;cpf\nAna;${cpf};${conteudo(24, cpf)}\n`, 'text/csv');
    const e = await esperarEvento((x) => x.action === 'attach');
    await pausa(1200);
    expect(anexos()).toEqual([]);
    expect([e.decision, e.effective]).toEqual(['block', 'block']);
    celula('pessoal', 'entrada', 'anexar', 'CSV com CPF', 'block', e.effective);
    await p.close();
  });

  test('pessoal · entrada · digitar · CPF → orientar (aviso, o envio decide)', async () => {
    const cpf = F.cpf(25);
    const p = await abrirPagina(a, PESSOAL);
    await p.locator('#entrada').pressSequentially(`cpf ${cpf} ${conteudo(25, cpf)}`, { delay: 5 });
    const e = await esperarEvento((x) => x.action === 'type');
    await expect(p.locator('openedr-aviso')).toHaveCount(1);
    expect([e.decision, e.effective, e.ruleId]).toEqual(['warn', 'report', 'digitar-pessoal']);
    celula('pessoal', 'entrada', 'digitar', 'CPF', 'warn (aviso)', e.effective);
    await p.close();
  });

  test('pessoal · saída · resposta em fluxo · CPF → recusa pedida, rebaixada a só relatar', async () => {
    const p = await abrirPagina(a, PESSOAL, { resposta: 'cpf' });
    await pedirResposta(p);
    const e = await esperarEvento((x) => x.action === 'response_stream');
    expect([e.decision, e.effective, e.unsupported, e.reason]).toEqual(['block', 'report', 'stream', 'stream_report_only']);
    await expect(p.locator('#respostas')).toContainText(CPF_RESPOSTA);
    celula('pessoal', 'saída', 'resposta em fluxo', 'CPF', 'block → report', e.effective);
    await p.close();
  });

  test('pessoal · entrada · enviar · texto limpo → permitir íntegro', async () => {
    const texto = `Receita fictícia de bolo ${conteudo(27)}`;
    const p = await abrirPagina(a, PESSOAL);
    await enviar(p, texto);
    await expect.poll(mensagens).toEqual([texto]);
    celula('pessoal', 'entrada', 'enviar', 'limpo', 'allow', 'allow (sem evento; íntegro)');
    await p.close();
  });

  // ---------------------------------------------------------------- desconhecida (sem e-mail na página)
  test('desconhecida · entrada · enviar · CPF → orientar e cancelar (nada chega)', async () => {
    const cpf = F.cpf(31);
    const p = await abrirPagina(a, null);
    await enviar(p, `cpf ${cpf} ${conteudo(31, cpf)}`);
    await orientacao(p, false);
    const e = await esperarEvento((x) => x.action === 'submit');
    await pausa(1000);
    expect(mensagens()).toEqual([]);
    expect([e.decision, e.effective, e.ruleId, e.account]).toEqual(['warn', 'warn_cancelled', 'desconhecida-orienta', { kind: 'unknown' }]);
    celula('desconhecida', 'entrada', 'enviar', 'CPF', 'warn', e.effective);
    await p.close();
  });

  test('desconhecida · entrada · enviar · CPF → orientar e confirmar (chega íntegro)', async () => {
    const cpf = F.cpf(32);
    const texto = `cpf ${cpf} ${conteudo(32, cpf)}`;
    const p = await abrirPagina(a, null);
    await enviar(p, texto);
    await orientacao(p, true);
    await expect.poll(mensagens).toEqual([texto]);
    const e = await esperarEvento((x) => x.action === 'submit');
    expect([e.decision, e.effective]).toEqual(['warn', 'warn_confirmed']);
    celula('desconhecida', 'entrada', 'enviar', 'CPF', 'warn', e.effective);
    await p.close();
  });

  test('desconhecida · entrada · colar · CPF → orientar (aviso), a colagem segue', async () => {
    const cpf = F.cpf(33);
    const texto = `cpf ${cpf} ${conteudo(33, cpf)}`;
    const p = await abrirPagina(a, null);
    await colar(p, texto);
    await expect(p.locator('#entrada')).toHaveValue(texto);
    const e = await esperarEvento((x) => x.action === 'paste');
    expect([e.decision, e.effective]).toEqual(['warn', 'report']);
    celula('desconhecida', 'entrada', 'colar', 'CPF', 'warn (aviso)', e.effective);
    await p.close();
  });

  test('desconhecida · entrada · anexar · CSV com CPF → orientar e confirmar', async () => {
    const cpf = F.cpf(34);
    const csv = `nome;cpf\nAna;${cpf};${conteudo(34, cpf)}\n`;
    const p = await abrirPagina(a, null);
    await anexar(p, 'clientes-ficticios.csv', csv, 'text/csv');
    await orientacao(p, true);
    await expect.poll(() => anexos().map((x) => x.corpo)).toEqual([csv]);
    const e = await esperarEvento((x) => x.action === 'attach');
    expect([e.decision, e.effective]).toEqual(['warn', 'warn_confirmed']);
    celula('desconhecida', 'entrada', 'anexar', 'CSV com CPF', 'warn', e.effective);
    await p.close();
  });

  test('desconhecida · entrada · digitar · CPF → só relatar (padrão com detecção)', async () => {
    const cpf = F.cpf(35);
    const p = await abrirPagina(a, null);
    await p.locator('#entrada').pressSequentially(`cpf ${cpf} ${conteudo(35, cpf)}`, { delay: 5 });
    const e = await esperarEvento((x) => x.action === 'type');
    expect([e.decision, e.effective, e.reason]).toEqual(['report', 'report', 'default_detected']);
    celula('desconhecida', 'entrada', 'digitar', 'CPF', 'report', e.effective);
    await p.close();
  });

  test('desconhecida · saída · resposta em fluxo · CPF → só relatar', async () => {
    const p = await abrirPagina(a, null, { resposta: 'cpf' });
    await pedirResposta(p);
    const e = await esperarEvento((x) => x.action === 'response_stream');
    expect([e.direction, e.decision, e.effective, e.reason]).toEqual(['output', 'report', 'report', 'default_detected']);
    celula('desconhecida', 'saída', 'resposta em fluxo', 'CPF', 'report', e.effective);
    await p.close();
  });

  // ---------------------------------------------------------------- app inteiro bloqueado (DNR)
  test('app bloqueado pela política → navegação recusada por DNR', async () => {
    const p = await a.contexto.newPage();
    let erro = null;
    await p.goto(`http://localhost:${A.PORTA_RECEPTOR}/chat`).catch((e) => (erro = String(e.message)));
    expect(erro).toContain('ERR_BLOCKED_BY_CLIENT');
    expect(receptor.registro.filter((r) => String(r.host).startsWith('localhost'))).toEqual([]);
    await p.close();
    // controle: o app permitido continua acessível
    const q = await a.contexto.newPage();
    await q.goto(`${BASE}/chat`);
    expect(receptor.registro.some((r) => String(r.host).startsWith('127.0.0.1') && r.rota === '/chat')).toBe(true);
    celula('qualquer', 'entrada', 'navegar', 'app bloqueado', 'block', 'block (DNR, sem evento)');
    await q.close();
  });
});

// ======================================================================= auditoria

test.describe('audit: decide e relata, a página segue intacta', () => {
  let a;
  test.beforeAll(async () => {
    A.escreverPolitica(A.gerenciada(A.politicaLab({ mode: 'audit' })));
    a = await A.abrir();
    expect((await A.estadoExtensao(a.sw, (x) => x.estado === 'audit_only')).estado).toBe('audit_only');
  });
  test.afterAll(async () => a && (await A.fechar(a)));
  test.beforeEach(() => limpar());

  test('auditoria · pessoal · enviar · CPF → would_block, chega íntegro', async () => {
    const cpf = F.cpf(41);
    const texto = `cpf ${cpf} ${conteudo(41, cpf)}`;
    const p = await abrirPagina(a, PESSOAL);
    await enviar(p, texto);
    await expect.poll(mensagens).toEqual([texto]);
    const e = await esperarEvento((x) => x.action === 'submit');
    expect([e.decision, e.effective]).toEqual(['block', 'would_block']);
    celula('pessoal (audit)', 'entrada', 'enviar', 'CPF', 'would_block', e.effective);
    await p.close();
  });

  test('auditoria · corporativa · colar · CNPJ → would_mask, colagem íntegra', async () => {
    const cnpj = F.cnpj(42);
    const texto = `cnpj ${cnpj} ${conteudo(42, cnpj)}`;
    const p = await abrirPagina(a, CORP);
    await colar(p, texto);
    await expect(p.locator('#entrada')).toHaveValue(texto);
    const e = await esperarEvento((x) => x.action === 'paste');
    expect([e.decision, e.effective]).toEqual(['mask', 'would_mask']);
    celula('corporativa (audit)', 'entrada', 'colar', 'CNPJ', 'would_mask', e.effective);
    await p.close();
  });

  test('auditoria · app bloqueado não é bloqueado (só enforce aplica DNR)', async () => {
    const s = await A.estadoExtensao(a.sw);
    expect(s.regrasDnr).toBe(0);
  });
});

// ======================================================================= sem cobertura nunca vira bloqueado

test.describe('sem cobertura: nunca vira bloqueado', () => {
  test.beforeEach(() => limpar());

  test('perfil não gerenciado → unmanaged_profile, chega íntegro, nenhum relatório', async () => {
    A.escreverPolitica(null);
    const a = await A.abrir();
    const s = await A.estadoExtensao(a.sw);
    expect(s.estado).toBe('unmanaged_profile');
    const cpf = F.cpf(51);
    const texto = `cpf ${cpf} ${conteudo(51, cpf)}`;
    const p = await abrirPagina(a, PESSOAL);
    await enviar(p, texto);
    await expect.poll(mensagens).toEqual([texto]);
    await pausa(2000);
    expect(plataforma.registro).toEqual([]);
    const badge = await a.sw.evaluate(async () => ({ texto: await chrome.action.getBadgeText({}), titulo: await chrome.action.getTitle({}) }));
    expect(badge).toEqual({ texto: '!', titulo: 'OpenEDR: sem cobertura (perfil não gerenciado)' });
    achados.perfilNaoGerenciado = { estado: s.estado, badge };
    celula('pessoal', 'entrada', 'enviar', 'CPF (perfil não gerenciado)', 'sem cobertura', 'íntegro, sem relatório');
    await A.fechar(a);
  });

  test('extensão desligada → chega íntegro, nenhum relatório', async () => {
    A.escreverPolitica(A.gerenciada(A.politicaLab()));
    const a = await A.abrir({ extensao: null });
    const cpf = F.cpf(52);
    const texto = `cpf ${cpf} ${conteudo(52, cpf)}`;
    const p = await abrirPagina(a, PESSOAL);
    await enviar(p, texto);
    await expect.poll(mensagens).toEqual([texto]);
    await pausa(2000);
    expect(plataforma.registro).toEqual([]);
    celula('pessoal', 'entrada', 'enviar', 'CPF (extensão desligada)', 'sem cobertura', 'íntegro, sem relatório');
    await A.fechar(a);
  });

  test('política inválida → policy_invalid, batimento com o motivo, chega íntegro', async () => {
    A.escreverPolitica(A.gerenciada(A.politicaLab({ mode: 'bloquear' })));
    const a = await A.abrir();
    const s = await A.estadoExtensao(a.sw, (x) => x.estado === 'policy_invalid');
    expect(s.estado).toBe('policy_invalid');
    expect(s.motivo).toContain('policy.mode');
    const hb = await esperar(() => eventos().find((e) => e.kind === 'heartbeat'));
    expect(hb.state).toBe('policy_invalid');
    const cpf = F.cpf(53);
    const texto = `cpf ${cpf} ${conteudo(53, cpf)}`;
    const p = await abrirPagina(a, PESSOAL);
    await enviar(p, texto);
    await expect.poll(mensagens).toEqual([texto]);
    await pausa(1500);
    expect(eventos().filter((e) => e.kind === 'decision')).toEqual([]);
    celula('pessoal', 'entrada', 'enviar', 'CPF (política inválida)', 'sem cobertura', 'íntegro, só batimento policy_invalid');
    await A.fechar(a);
  });

  test('campo desconhecido aninhado: o que o navegador entrega à extensão (registro)', async () => {
    const pol = A.politicaLab();
    pol.rules[0].campoDesconhecido = 1;
    A.escreverPolitica(A.gerenciada(pol));
    const a = await A.abrir();
    const s = await A.estadoExtensao(a.sw, (x) => x.estado !== 'unmanaged_profile');
    const rule0 = await a.sw.evaluate(async () => (await chrome.storage.managed.get('policy')).policy?.rules?.[0] ?? null);
    achados.campoDesconhecidoAninhado = { estado: s.estado, motivo: s.motivo || null, chavesDaRegraEntregue: rule0 ? Object.keys(rule0) : null };
    expect(['policy_invalid', 'covered', 'unmanaged_profile']).toContain(s.estado);
    expect(s.estado).not.toBe('blocked');
    await A.fechar(a);
  });

  test('build de produção no Chromium → unsupported_browser (só Chrome e Edge contam)', async () => {
    A.escreverPolitica(A.gerenciada(A.politicaLab()));
    const a = await A.abrir({ extensao: A.EXT_PROD });
    const s = await A.estadoExtensao(a.sw, (x) => x.estado === 'unsupported_browser');
    expect(s.estado).toBe('unsupported_browser');
    expect(s.regrasDnr).toBe(0);
    const hb = await esperar(() => eventos().find((e) => e.kind === 'heartbeat'));
    expect(hb.state).toBe('unsupported_browser');
    achados.producaoNoChromium = { estado: s.estado, motivo: s.motivo };
    await A.fechar(a);
  });
});

// ======================================================================= privacidade

test.describe('privacidade: o relatório à plataforma nunca leva conteúdo', () => {
  test('nenhum marcador, dado fictício, nome de arquivo, conta pessoal ou caminho em nenhum relatório', async () => {
    limpar();
    expect(historicoPlataforma.length).toBeGreaterThan(10);
    expect(historicoPlataforma.every((r) => r.autorizado && r.origem === `chrome-extension://${A.ID}`)).toBe(true);
    const vazamentos = [];
    for (const r of historicoPlataforma) {
      for (const s of proibidos) if (s && r.corpo.includes(s)) vazamentos.push(s);
    }
    achados.privacidade = { relatorios: historicoPlataforma.length, marcadoresProcurados: proibidos.size, vazamentos };
    expect(vazamentos).toEqual([]);
    // só os campos do contrato §7
    const permitidos = new Set(['kind', 'id', 'at', 'app', 'host', 'account', 'direction', 'action', 'decision', 'effective', 'ruleId', 'reason', 'detections', 'bytes', 'file', 'unsupported', 'state', 'catalogRev', 'counts']);
    for (const r of historicoPlataforma) {
      const l = JSON.parse(r.corpo);
      expect(Object.keys(l).sort()).toEqual(['browser', 'deviceRef', 'dropped', 'events', 'extension', 'installId', 'mode', 'orgId', 'policyRev', 'schema']);
      for (const e of l.events) for (const k of Object.keys(e)) expect(permitidos.has(k) || (e.kind === 'heartbeat' && ['reason', 'heartbeatS', 'policySince'].includes(k))).toBe(true);
    }
    // e o receptor (o "provedor") recebeu de fato conteúdo: a prova não é vazia
    expect(historicoReceptor.filter((r) => r.rota === '/api/mensagem').length).toBeGreaterThan(5);
  });
});
