// Captura de conversa (contrato da plataforma investigacao-conversas-ia §1.2 e §5): máscara de segredos, corte UTF-8,
// hash, id determinístico, política estrita e modo `off`. Segredos FICTÍCIOS (marcados FAKE/FICTICIO).
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const cv = require('../src/nucleo/conversa.js');
const pol = require('../src/nucleo/politica.js');
const ev = require('../src/nucleo/evento.js');

const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const AWS = 'AKIAFAKEFAKEFAKE1234';
const GH = 'ghp_' + 'F'.repeat(36);
const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaWN0aWNpbyJ9.ZmFrZWFzc2luYXR1cmFmYWtl';
const PEM = '-----BEGIN PRIVATE KEY-----\nMIIFAKEFAKEFAKE\n-----END PRIVATE KEY-----';

function politica(captura) {
  const p = {
    schema: 'openedr.browser-data-policy/v1',
    rev: 't1',
    mode: 'enforce',
    defaults: { detected: 'report', clean: 'allow' },
    unsupported: { format: 'block', size: 'warn', language: 'report', stream: 'report' },
  };
  if (captura !== undefined) p.conversationCapture = captura;
  return p;
}

function base(extra) {
  return Object.assign(
    {
      captura: { mode: 'full', maxContentBytes: 16384, rev: 'cc-1', accounts: [] },
      emailSha256: null,
      session: '11111111-1111-4111-8111-111111111111',
      turn: '22222222-2222-4222-8222-222222222222',
      seq: 0,
      role: 'user',
      at: 1766300000000,
      app: { id: 'chat_lab', category: 'ai_chat' },
      host: '127.0.0.1',
      account: { kind: 'corporate', domain: 'empresa.example' },
      stream: 'complete',
      droppedBefore: 0,
    },
    extra || {},
  );
}

async function evento(texto, extra) {
  const prep = cv.preparar(texto);
  return cv.montarEvento(base(Object.assign({ mascarado: prep.mascarado, redactions: prep.redactions, contentLenOriginal: prep.contentLenOriginal }, extra || {})));
}

test('segredos sempre mascarados, com a contagem por tipo', () => {
  const texto = [
    `chave ${AWS} e token ${GH}`,
    `jwt ${JWT}`,
    PEM,
    'banco postgres://app:SenhaFicticia123@db.interno:5432/app',
    'Server=sql.interno;Database=x;User Id=app;Password=SenhaFicticia999;',
    'senha = SenhaFicticia42',
    'sk-proj-FAKEFAKEFAKEFAKEFAKEFAKE00',
    'AIza' + 'F'.repeat(35),
    'xoxb-FAKE-FAKE-FAKEFAKE',
  ].join('\n');
  const m = cv.mascararSegredos(texto);
  for (const bruto of [AWS, GH, JWT, 'MIIFAKEFAKEFAKE', 'SenhaFicticia123', 'SenhaFicticia999', 'SenhaFicticia42', 'sk-proj-FAKE', 'AIzaFFF', 'xoxb-FAKE']) {
    assert.ok(!m.texto.includes(bruto), `vazou ${bruto}: ${m.texto}`);
  }
  const tipos = Object.fromEntries(m.redactions.map((r) => [r.kind, r.count]));
  assert.deepEqual(tipos, {
    api_key: 1,
    aws_key: 1,
    connection_string: 1,
    github_token: 1,
    google_api_key: 1,
    jwt: 1,
    password_assignment: 1,
    password_url: 1,
    private_key: 1,
    slack_token: 1,
  });
  assert.match(m.texto, /\[SEGREDO-aws_key\]/);
  // o resto do texto fica igual
  assert.ok(m.texto.startsWith('chave [SEGREDO-aws_key] e token [SEGREDO-github_token]'));
});

test('máscara idempotente: mascarar de novo não muda nada', () => {
  const uma = cv.mascararSegredos(`token ${GH} e ${AWS} senha=SenhaFicticia42 ${JWT}`);
  const duas = cv.mascararSegredos(uma.texto);
  assert.equal(duas.texto, uma.texto);
  assert.deepEqual(duas.redactions, []);
});

test('texto sem segredo passa íntegro e sem máscara', () => {
  const t = 'Explique o relatório trimestral. CPF e e-mail não são segredos aqui: fulano@empresa.example';
  const m = cv.mascararSegredos(t);
  assert.equal(m.texto, t);
  assert.deepEqual(m.redactions, []);
});

test('corte em bytes UTF-8 sem partir caractere', () => {
  assert.deepEqual(cv.cortarUtf8('abc', 3), { texto: 'abc', truncated: false });
  assert.deepEqual(cv.cortarUtf8('ação', 3), { texto: 'aç', truncated: true }); // "ã" (2 bytes) já não cabe
  assert.deepEqual(cv.cortarUtf8('ação', 2), { texto: 'a', truncated: true }); // nunca meio "ç"
  assert.deepEqual(cv.cortarUtf8('aç', 3), { texto: 'aç', truncated: false });
  const emoji = 'x😀y'; // 😀 = 4 bytes, par substituto
  assert.deepEqual(cv.cortarUtf8(emoji, 4), { texto: 'x', truncated: true });
  assert.deepEqual(cv.cortarUtf8(emoji, 5), { texto: 'x😀', truncated: true });
  assert.equal(cv.bytesUtf8('ação😀'), 1 + 2 + 2 + 1 + 4);
});

test('evento: hash do texto mascarado ANTES do corte, id determinístico, corte no limite', async () => {
  const texto = `${AWS} ` + 'á'.repeat(3000); // 6000 bytes de "á"
  const e = await evento(texto, { captura: { mode: 'full', maxContentBytes: 1024, rev: 'cc-1', accounts: [] } });
  const mascarado = cv.mascararSegredos(texto).texto;
  assert.equal(e.kind, 'conversation');
  assert.equal(e.contentSha256, sha(mascarado));
  assert.equal(e.id, sha('extension|11111111-1111-4111-8111-111111111111|22222222-2222-4222-8222-222222222222|0|user'));
  assert.equal(e.truncated, true);
  assert.ok(Buffer.byteLength(e.content, 'utf8') <= 1024);
  assert.ok(mascarado.startsWith(e.content));
  assert.ok(!e.content.includes(AWS));
  assert.equal(e.contentLenOriginal, Buffer.byteLength(texto, 'utf8'));
  assert.deepEqual(e.redactions, [{ kind: 'aws_key', count: 1 }]);
  assert.equal(e.captureRev, 'cc-1');
  // mesmo (sessão, turno, seq, papel) → mesmo id: o reenvio deduplica
  const e2 = await evento('outro texto');
  assert.equal(e2.id, e.id);
  // sem corte: o hash é o do próprio conteúdo
  const curto = await evento('pergunta curta');
  assert.equal(curto.truncated, false);
  assert.equal(curto.contentSha256, sha(curto.content));
  // chave exatamente na ordem do contrato §1.2 e sanear não muda nada
  assert.deepEqual(Object.keys(curto), ['kind', 'id', 'at', 'app', 'host', 'account', 'session', 'turn', 'seq', 'role', 'capture', 'content', 'contentLenOriginal', 'contentSha256', 'truncated', 'redactions', 'stream', 'captureRev', 'droppedBefore']);
  assert.deepEqual(ev.sanear(curto), curto);
});

test('modo metadata: sem content, com hash e contagens; content presente recusa no saneamento', async () => {
  const e = await evento(`token ${GH}`, { captura: { mode: 'metadata', maxContentBytes: 16384, rev: 'cc-2', accounts: [] } });
  assert.equal(e.capture, 'metadata');
  assert.equal('content' in e, false);
  assert.match(e.contentSha256, /^[0-9a-f]{64}$/);
  assert.deepEqual(e.redactions, [{ kind: 'github_token', count: 1 }]);
  assert.deepEqual(ev.sanear(e), e);
  assert.equal(ev.sanear(Object.assign({}, e, { content: 'x' })), null);
});

test('modo off (política ou conta) e seção ausente: nenhum evento', async () => {
  assert.equal(await evento('olá', { captura: { mode: 'off', maxContentBytes: 16384, rev: 'cc-3', accounts: [] } }), null);
  assert.equal(await evento('olá', { captura: null }), null);
  const email = sha('maria.souza@empresa.example');
  const captura = { mode: 'full', maxContentBytes: 16384, rev: 'cc-4', accounts: [{ sha256: email, mode: 'off' }] };
  assert.equal(await evento('olá', { captura, emailSha256: email }), null);
  // outra conta: o modo da política
  assert.equal((await evento('olá', { captura, emailSha256: sha('outra@empresa.example') })).capture, 'full');
  // a conta só reduz: content numa política metadata continua metadata
  const reduz = { mode: 'metadata', maxContentBytes: 16384, rev: 'cc-5', accounts: [{ sha256: email, mode: 'full' }] };
  assert.equal(cv.modoEfetivo(reduz, email), 'metadata');
});

test('segunda máscara no service worker: texto que chegou sem máscara é mascarado e contado', async () => {
  const e = await cv.montarEvento(base({ mascarado: `sem máscara ${AWS}`, redactions: [], contentLenOriginal: 30 }));
  assert.ok(!e.content.includes(AWS));
  assert.deepEqual(e.redactions, [{ kind: 'aws_key', count: 1 }]);
});

test('política: conversationCapture estrita e normalizada', () => {
  const ok = pol.validarPolitica(politica({ mode: 'full', maxContentBytes: 4096, rev: '2026-12-20.1', accounts: [{ sha256: 'a'.repeat(64), mode: 'off' }] }));
  assert.deepEqual(ok.conversationCapture, { mode: 'full', maxContentBytes: 4096, rev: '2026-12-20.1', accounts: [{ sha256: 'a'.repeat(64), mode: 'off' }] });
  assert.equal(pol.validarPolitica(politica()).conversationCapture, null);
  assert.equal(pol.validarPolitica(politica({ mode: 'metadata', rev: 'r' })).conversationCapture.maxContentBytes, 16384);
  const recusa = (cc, trecho) => assert.throws(() => pol.validarPolitica(politica(cc)), (e) => e instanceof pol.Recusa && e.message.includes(trecho));
  recusa({ mode: 'full', rev: 'r', extra: 1 }, 'conversationCapture.extra: campo desconhecido');
  recusa({ mode: 'tudo', rev: 'r' }, 'conversationCapture.mode');
  recusa({ mode: 'full' }, 'conversationCapture.rev: obrigatório');
  recusa({ mode: 'full', rev: 'r', maxContentBytes: 512 }, 'maxContentBytes');
  recusa({ mode: 'full', rev: 'r', maxContentBytes: 70000 }, 'maxContentBytes');
  recusa({ mode: 'full', rev: 'r', accounts: [{ sha256: 'A'.repeat(64), mode: 'off' }] }, 'accounts[0].sha256');
  recusa({ mode: 'full', rev: 'r', accounts: [{ sha256: 'a'.repeat(64), mode: 'off', email: 'x' }] }, 'accounts[0].email');
  recusa({ mode: 'full', rev: 'r', accounts: [{ sha256: 'a'.repeat(64), mode: 'off' }, { sha256: 'a'.repeat(64), mode: 'metadata' }] }, 'id repetido');
  // a política inteira fica inválida na configuração gerenciada
  const g = pol.validarGerenciada({ orgId: 'o', policy: politica({ mode: 'x', rev: 'r' }), report: { url: 'https://p.example', token: 'tok-ficticio-0000000000' } });
  assert.equal(g.estado, 'policy_invalid');
});

test('saneamento do evento de conversa: campos e formatos fora da lista recusam', async () => {
  const e = await evento('pergunta');
  assert.equal(ev.sanear(Object.assign({}, e, { role: 'tool_call' })), null);
  assert.equal(ev.sanear(Object.assign({}, e, { id: 'x' })), null);
  assert.equal(ev.sanear(Object.assign({}, e, { stream: 'talvez' })), null);
  assert.equal(ev.sanear(Object.assign({}, e, { session: 'nao-uuid' })), null);
  assert.equal(ev.sanear(Object.assign({}, e, { content: 'x'.repeat(65537) })), null);
  // campo a mais some (lista permitida)
  assert.equal('extra' in ev.sanear(Object.assign({}, e, { extra: 'vaza?' })), false);
});
