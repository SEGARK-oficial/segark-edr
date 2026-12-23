// Prova local da captura de conversa (contrato da plataforma investigacao-conversas-ia §1.2 e §5) no receptor
// sintético. Roda dentro do contêiner (prova/run.sh), com a política corporativa REAL do Linux e a extensão de
// laboratório desempacotada. Prova que:
//   (a) com `conversationCapture.mode = content`, o prompt e a resposta chegam à plataforma com o segredo fictício
//       mascarado: o valor bruto NUNCA aparece em nenhum corpo recebido pela plataforma (ele chega, sim, ao "provedor");
//   (b) com `off`, nenhum evento `conversation` chega;
//   (c) com `metadata`, o evento chega sem `content` (hash e contagens, sim);
//   (d) a resposta em fluxo vira UM evento com `stream: complete` (e `partial` quando a página sai no meio);
//   (e) a conta em `off` (sha256 do e-mail) não captura; o envio recusado pela 4A não vira prompt capturado.
// Um lote real recebido vai para a evidência (lote-conversa.json), para o teste de ingestão da plataforma.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { test, expect } = require('@playwright/test');
const A = require('./apoio.js');
const F = require('./ficticios.js');
const { iniciarReceptor, iniciarPlataforma } = require('./servidores.js');

test.describe.configure({ mode: 'serial' });

const EVID = process.env.EVIDENCIA || '/tmp/evidencia';
const BASE = `http://127.0.0.1:${A.PORTA_RECEPTOR}`;
const CORP = 'ana.lima@empresa.example';
// segredos FICTÍCIOS (marcados FAKE/FICTICIO): nunca podem aparecer num corpo recebido pela plataforma
const AWS_PROMPT = 'AKIAFAKEFAKEFAKE1234';
const SENHA_PROMPT = 'SenhaFicticia42';
const GH_RESPOSTA = 'ghp_' + 'FAKEFICTICIO'.repeat(3);
const SECRETOS = [AWS_PROMPT, SENHA_PROMPT, GH_RESPOSTA, F.SEGREDO];
const RESP_SEGREDO = `Resposta fictícia ${F.marcador(950)}: configure o repositório com o token ${GH_RESPOSTA} e rode o build. Nada mais a declarar sobre o projeto fictício.`;
const RESP_LONGA = `Resposta longa fictícia ${F.marcador(951)}: ` + 'texto de exemplo em fluxo. '.repeat(60);
const RESPOSTAS = { segredo: RESP_SEGREDO, longa: RESP_LONGA, cpf: 'Resposta fictícia sem dados.' };

let receptor;
let plataforma;
const historicoPlataforma = [];
const achados = {};
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

test.beforeAll(async () => {
  fs.mkdirSync(EVID, { recursive: true });
  receptor = await iniciarReceptor(A.PORTA_RECEPTOR, RESPOSTAS);
  plataforma = await iniciarPlataforma(A.PORTA_PLATAFORMA, `chrome-extension://${A.ID}`, A.TOKEN);
});

test.afterAll(async () => {
  limpar();
  receptor && receptor.srv.close();
  plataforma && plataforma.srv.close();
  fs.writeFileSync(path.join(EVID, 'relatorio-conversa.json'), JSON.stringify({ geradoEm: new Date().toISOString(), achados, plataforma: historicoPlataforma }, null, 2));
});

function limpar() {
  receptor.registro.splice(0);
  historicoPlataforma.push(...plataforma.registro.splice(0));
}

const lotes = () => plataforma.registro.map((r) => JSON.parse(r.corpo));
const conversas = () => lotes().flatMap((l) => l.events.filter((e) => e.kind === 'conversation'));
const mensagens = () => receptor.registro.filter((r) => r.rota === '/api/mensagem').map((r) => r.corpo);
const pausa = (ms) => new Promise((r) => setTimeout(r, ms));

async function esperar(fn, ms = 10000) {
  const limite = Date.now() + ms;
  for (;;) {
    const v = fn();
    if (v) return v;
    if (Date.now() > limite) return null;
    await pausa(100);
  }
}

// política do laboratório sem a regra que recusa segredo (para o prompt com segredo ser de fato enviado) e com a
// seção de captura; `regras4a = true` mantém as regras da 4A (o segredo é recusado no envio)
function politica(captura, regras4a) {
  const p = A.politicaLab();
  if (!regras4a) p.rules = p.rules.filter((r) => r.id !== 'segredo');
  if (captura !== undefined) p.conversationCapture = captura;
  return p;
}

async function abrirCom(pol) {
  A.escreverPolitica(A.gerenciada(pol));
  const a = await A.abrir();
  const s = await A.estadoExtensao(a.sw, (x) => x.estado === 'covered');
  expect(s.estado).toBe('covered');
  return a;
}

async function pagina(a, resposta) {
  const p = await a.contexto.newPage();
  await p.goto(`${BASE}/chat?${new URLSearchParams({ conta: CORP, resposta }).toString()}`);
  await pausa(400);
  return p;
}

async function enviar(p, texto) {
  await p.fill('#entrada', texto);
  await p.click('#enviar');
  await expect(p.locator('#status')).toHaveText('mensagem enviada', { timeout: 5000 });
}

async function pedirResposta(p) {
  await p.click('#pedir-resposta');
  await expect(p.locator('#status')).toHaveText('resposta completa', { timeout: 15000 });
}

function semSegredoBruto() {
  const vazou = [];
  for (const r of plataforma.registro) for (const s of SECRETOS) if (r.corpo.includes(s)) vazou.push(s);
  return vazou;
}

test.describe('captura de conversa no receptor sintético', () => {
  test.beforeEach(() => limpar());

  test('(a)+(d) full: prompt e resposta chegam com o segredo mascarado; a resposta em fluxo é um evento só', async () => {
    const a = await abrirCom(politica({ mode: 'full', maxContentBytes: 4096, rev: 'cc-lab-1' }));
    const p = await pagina(a, 'segredo');
    const prompt = `Revise ${F.marcador(940)} com a chave ${AWS_PROMPT} e senha=${SENHA_PROMPT}, por favor.`;
    await enviar(p, prompt);
    await pedirResposta(p);
    const evs = await esperar(() => {
      const c = conversas();
      return c.some((e) => e.role === 'user') && c.some((e) => e.role === 'assistant') ? c : null;
    });
    expect(evs).not.toBeNull();
    await pausa(2500); // nenhum evento a mais da mesma resposta depois que o fluxo parou
    const todos = conversas();
    const user = todos.filter((e) => e.role === 'user');
    const asst = todos.filter((e) => e.role === 'assistant');
    expect(user).toHaveLength(1);
    expect(asst).toHaveLength(1);
    // o "provedor" recebeu o prompt íntegro: o segredo só some no que vai à plataforma
    expect(mensagens()).toContain(prompt);
    const u = user[0];
    const r = asst[0];
    expect(u.capture).toBe('full');
    expect(u.content).toContain(F.marcador(940));
    expect(u.content).toContain('[SEGREDO-aws_key]');
    expect(u.content).toContain('[SEGREDO-password_assignment]');
    expect(u.redactions).toEqual([
      { kind: 'aws_key', count: 1 },
      { kind: 'password_assignment', count: 1 },
    ]);
    expect(u.contentLenOriginal).toBe(Buffer.byteLength(prompt, 'utf8'));
    expect(u.truncated).toBe(false);
    expect(u.contentSha256).toBe(sha(u.content));
    expect(u.id).toBe(sha(`extension|${u.session}|${u.turn}|${u.seq}|user`));
    expect(u.stream).toBe('complete');
    expect(u.captureRev).toBe('cc-lab-1');
    expect(u.account).toEqual({ kind: 'corporate', domain: 'empresa.example' });
    expect(r.content).toContain(F.marcador(950));
    expect(r.content).toContain('[SEGREDO-github_token]');
    expect(r.content.trim()).toBe(RESP_SEGREDO.replace(GH_RESPOSTA, '[SEGREDO-github_token]'));
    expect(r.stream).toBe('complete');
    expect(r.session).toBe(u.session);
    expect(r.turn).toBe(u.turn);
    expect(r.seq).toBe(u.seq + 1);
    const vazou = semSegredoBruto();
    expect(vazou).toEqual([]);
    // o lote real, para o teste de ingestão da plataforma
    const lote = plataforma.registro.map((x) => JSON.parse(x.corpo)).find((l) => l.events.some((e) => e.kind === 'conversation'));
    const loteTudo = { ...lote, events: lotes().flatMap((l) => l.events).filter((e) => e.kind === 'conversation') };
    fs.writeFileSync(path.join(EVID, 'lote-conversa.json'), JSON.stringify(loteTudo, null, 2));
    achados.content = { eventos: todos.length, user: u, assistant: r, segredosProcurados: SECRETOS.length, vazou, corposNaPlataforma: plataforma.registro.length };
    await A.fechar(a);
  });

  test('(b) off: nenhum evento de conversa chega (as decisões e o batimento seguem)', async () => {
    const a = await abrirCom(politica({ mode: 'off', maxContentBytes: 4096, rev: 'cc-lab-2' }));
    const p = await pagina(a, 'segredo');
    await enviar(p, `Texto ${F.marcador(941)} com a chave ${AWS_PROMPT}.`);
    await pedirResposta(p);
    await pausa(3000);
    expect(plataforma.registro.length).toBeGreaterThan(0); // a extensão relatou (decisão/batimento)
    expect(conversas()).toEqual([]);
    expect(semSegredoBruto()).toEqual([]);
    achados.off = { corposNaPlataforma: plataforma.registro.length, conversas: 0 };
    await A.fechar(a);
  });

  test('(b2) sem a seção conversationCapture (política da 4A): nenhum evento de conversa', async () => {
    const a = await abrirCom(politica(undefined));
    const p = await pagina(a, 'segredo');
    await enviar(p, `Texto ${F.marcador(942)} sem captura.`);
    await pedirResposta(p);
    await pausa(3000);
    expect(conversas()).toEqual([]);
    achados.semSecao = { corposNaPlataforma: plataforma.registro.length, conversas: 0 };
    await A.fechar(a);
  });

  test('(c) metadata: chega sem content, com hash, tamanho e contagens', async () => {
    const a = await abrirCom(politica({ mode: 'metadata', maxContentBytes: 4096, rev: 'cc-lab-3' }));
    const p = await pagina(a, 'segredo');
    const prompt = `Metadados ${F.marcador(943)} chave ${AWS_PROMPT}.`;
    await enviar(p, prompt);
    await pedirResposta(p);
    const evs = await esperar(() => (conversas().length >= 2 ? conversas() : null));
    expect(evs).not.toBeNull();
    for (const e of evs) {
      expect(e.capture).toBe('metadata');
      expect('content' in e).toBe(false);
      expect(e.contentSha256).toMatch(/^[0-9a-f]{64}$/);
    }
    const u = evs.find((e) => e.role === 'user');
    expect(u.redactions).toEqual([{ kind: 'aws_key', count: 1 }]);
    expect(u.contentLenOriginal).toBe(Buffer.byteLength(prompt, 'utf8'));
    for (const r of plataforma.registro) expect(r.corpo.includes(F.marcador(943))).toBe(false);
    expect(semSegredoBruto()).toEqual([]);
    achados.metadata = { eventos: evs.length, exemplo: u };
    await A.fechar(a);
  });

  test('(e) conta em off pelo sha256 do e-mail: nada; envio recusado pela 4A: nenhum prompt capturado', async () => {
    let a = await abrirCom(politica({ mode: 'full', maxContentBytes: 4096, rev: 'cc-lab-4', accounts: [{ sha256: sha(CORP), mode: 'off' }] }));
    let p = await pagina(a, 'segredo');
    await enviar(p, `Conta em off ${F.marcador(944)}.`);
    await pedirResposta(p);
    await pausa(3000);
    expect(conversas()).toEqual([]);
    await A.fechar(a);
    limpar();
    // regras da 4A: segredo no envio é recusado → nada é enviado ao provedor nem capturado como prompt
    a = await abrirCom(politica({ mode: 'full', maxContentBytes: 4096, rev: 'cc-lab-5' }, true));
    p = await pagina(a, 'segredo');
    await p.fill('#entrada', `Recusado ${F.marcador(945)} ${F.SEGREDO}`);
    await p.click('#enviar');
    await esperar(() => lotes().flatMap((l) => l.events).find((e) => e.kind === 'decision' && e.effective === 'block'));
    await pausa(1500);
    expect(mensagens()).toEqual([]);
    expect(conversas().filter((e) => e.role === 'user')).toEqual([]);
    expect(semSegredoBruto()).toEqual([]);
    achados.contaOffERecusado = { conversas: conversas().length };
    await A.fechar(a);
  });

  test('(d2) a página sai no meio do fluxo: a resposta chega como partial', async () => {
    const a = await abrirCom(politica({ mode: 'full', maxContentBytes: 4096, rev: 'cc-lab-6' }));
    const p = await pagina(a, 'longa');
    await enviar(p, `Pergunta longa ${F.marcador(946)}.`);
    await p.click('#pedir-resposta');
    await pausa(700); // o fluxo (12 caracteres a cada 60 ms) ainda está no começo
    await p.goto(`${BASE}/chat.css`);
    const r = await esperar(() => conversas().find((e) => e.role === 'assistant'));
    achados.partial = r ? { stream: r.stream, bytes: Buffer.byteLength(r.content || '', 'utf8'), total: Buffer.byteLength(RESP_LONGA, 'utf8') } : null;
    expect(r).not.toBeNull();
    expect(r.stream).toBe('partial');
    expect(Buffer.byteLength(r.content, 'utf8')).toBeLessThan(Buffer.byteLength(RESP_LONGA, 'utf8'));
    await A.fechar(a);
  });

  test('corte no limite: resposta acima de maxContentBytes chega cortada, com o hash do texto inteiro', async () => {
    const a = await abrirCom(politica({ mode: 'full', maxContentBytes: 1024, rev: 'cc-lab-7' }));
    const p = await pagina(a, 'longa');
    await enviar(p, `Pergunta ${F.marcador(947)}.`);
    await pedirResposta(p);
    const r = await esperar(() => conversas().find((e) => e.role === 'assistant'));
    expect(r).not.toBeNull();
    expect(r.truncated).toBe(true);
    expect(Buffer.byteLength(r.content, 'utf8')).toBeLessThanOrEqual(1024);
    expect(r.contentLenOriginal).toBeGreaterThan(1024);
    expect(r.contentSha256).not.toBe(sha(r.content));
    achados.corte = { bytes: Buffer.byteLength(r.content, 'utf8'), original: r.contentLenOriginal, stream: r.stream };
    await A.fechar(a);
  });
});
