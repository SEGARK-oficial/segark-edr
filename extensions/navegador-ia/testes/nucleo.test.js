// Testes dos módulos puros da extensão (`node --test testes/`). Dados fictícios.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const cls = require('../src/nucleo/classificadores.js');
const { mascarar } = require('../src/nucleo/mascara.js');
const pol = require('../src/nucleo/politica.js');
const dec = require('../src/nucleo/decisor.js');
const ev = require('../src/nucleo/evento.js');
const ficticios = require('../prova/ficticios.js');

const CPF = ficticios.cpf(1); // formatado
const CNPJ = ficticios.cnpj(1);

function politicaBase(extra) {
  return Object.assign(
    {
      schema: 'openedr.browser-data-policy/v1',
      rev: 't1',
      mode: 'enforce',
      corporateDomains: ['empresa.example'],
      classifiers: { builtin: cls.EMBUTIDOS.slice(), custom: [{ id: 'projeto_x', label: 'Projeto X', pattern: 'PROJ-X-[0-9]{4}', flags: 'i' }], keywords: [{ id: 'confidencial', terms: ['CONFIDENCIAL-FICTICIO'] }] },
      rules: [
        { id: 'corp-mascara', account: ['corporate'], direction: 'input', actions: ['paste', 'submit', 'attach'], classifiers: ['cpf', 'cnpj'], decision: 'mask' },
        { id: 'pessoal-recusa', account: ['personal'], direction: 'input', actions: ['paste', 'submit', 'attach'], classifiers: ['cpf', 'cnpj', 'email'], decision: 'block' },
        { id: 'segredo', account: ['corporate', 'personal', 'unknown'], direction: 'input', actions: ['paste', 'submit', 'attach'], classifiers: ['secret_key', 'private_key', 'jwt'], decision: 'block' },
        { id: 'saida-pessoal', account: ['personal'], direction: 'output', actions: ['response_stream'], classifiers: ['cpf'], decision: 'block' },
      ],
      defaults: { detected: 'report', clean: 'allow' },
      unsupported: { format: 'block', size: 'warn', language: 'report', stream: 'report' },
      limits: { maxTextBytes: 4096, maxFileBytes: 65536 },
    },
    extra || {},
  );
}

test('CPF e CNPJ só com dígitos verificadores válidos', () => {
  assert.ok(cls.cpfValido(CPF));
  assert.ok(cls.cnpjValido(CNPJ));
  assert.ok(!cls.cpfValido('111.111.111-11'));
  assert.ok(!cls.cpfValido('123.456.789-00'));
  assert.ok(!cls.cnpjValido('11.111.111/1111-11'));
  const c = cls.compilar({ builtin: ['cpf', 'cnpj'] });
  const t = cls.detectar(`cpf ${CPF} cnpj ${CNPJ} invalido 123.456.789-00`, c);
  assert.deepEqual(cls.contar(t), [
    { classifier: 'cnpj', count: 1 },
    { classifier: 'cpf', count: 1 },
  ]);
});

test('segredos, PEM, JWT, e-mail, padrão e palavra da política', () => {
  const c = cls.compilar(politicaBase().classifiers);
  const txt = [
    'chave AKIAFICTICIO00000000',
    'sk-FICTICIOabcdefghijklmnopqrst',
    'segredo=FICTICIO-123456',
    '-----BEGIN PRIVATE KEY-----\nFICTICIO\n-----END PRIVATE KEY-----',
    'eyJhbGciOiJub25lIn0.eyJzdWIiOiJmaWN0aWNpbyJ9.ZmljdGljaW8',
    'ana@empresa.example',
    'proj-x-1234',
    'CONFIDENCIAL-FICTICIO',
  ].join('\n');
  const ids = cls.contar(cls.detectar(txt, c)).map((x) => x.classifier);
  for (const id of ['secret_key', 'private_key', 'jwt', 'email', 'projeto_x', 'confidencial']) assert.ok(ids.includes(id), id);
});

test('mascaramento troca só os trechos detectados', () => {
  const c = cls.compilar({ builtin: ['cpf', 'cnpj'] });
  const original = `nome;cpf;obs\nAna;${CPF};ok\nBruno;${ficticios.cpf(2)};cnpj ${CNPJ}\n`;
  const t = cls.detectar(original, c);
  const { texto: m, trocados } = mascarar(original, t, ['cpf']);
  assert.equal(trocados, 2);
  assert.equal(m, `nome;cpf;obs\nAna;[CPF];ok\nBruno;[CPF];cnpj ${CNPJ}\n`);
  assert.equal(mascarar(original, t, null).texto, 'nome;cpf;obs\nAna;[CPF];ok\nBruno;[CPF];cnpj [CNPJ]\n');
});

test('política válida e recusa inteira por campo, enumeração, regex ou limite', () => {
  const g = { orgId: 'org-ficticia', policy: politicaBase(), report: { url: 'https://plataforma.example', token: 'tok-ficticio-0000000000' } };
  assert.equal(pol.validarGerenciada(g).estado, 'ok');
  assert.equal(pol.validarGerenciada({}).estado, 'unmanaged_profile');
  const casos = [
    (p) => (p.extra = 1),
    (p) => (p.mode = 'bloquear'),
    (p) => (p.rules[0].decision = 'quarentena'),
    (p) => (p.rules[0].campo = 1),
    (p) => (p.classifiers.custom[0].pattern = '(a+)+$'),
    (p) => (p.classifiers.custom[0].pattern = '(['),
    (p) => (p.limits.maxTextBytes = 10),
    (p) => delete p.defaults,
    (p) => delete p.unsupported.stream,
    (p) => (p.rules[1].id = 'corp-mascara'),
    (p) => (p.rules[0].classifiers = ['inexistente']),
    (p) => (p.corporateDomains = ['HTTPS://Empresa']),
  ];
  for (const mut of casos) {
    const p = politicaBase();
    mut(p);
    const r = pol.validarGerenciada({ orgId: 'o', policy: p, report: g.report });
    assert.equal(r.estado, 'policy_invalid', String(mut));
    assert.ok(r.report, 'o relatório continua possível para dizer que a política é inválida');
  }
  assert.equal(pol.validarGerenciada({ orgId: 'o', policy: politicaBase(), report: { url: 'http://plataforma.example', token: 'tok-ficticio-0000000000' } }).estado, 'policy_invalid');
});

test('conta: domínio só da corporativa; pessoal e desconhecida só o tipo', () => {
  assert.deepEqual(dec.contaDoTexto('Conectado como ana.lima@empresa.example', ['empresa.example']), { kind: 'corporate', domain: 'empresa.example' });
  assert.deepEqual(dec.contaDoTexto('fulano@pessoal.example', ['empresa.example']), { kind: 'personal' });
  assert.deepEqual(dec.contaDoTexto('', ['empresa.example']), { kind: 'unknown' });
  assert.deepEqual(dec.contaDoTexto('sem e-mail', ['empresa.example']), { kind: 'unknown' });
});

test('app pelo host: política, catálogo e desconhecido', () => {
  const cat = { apps: [{ id: 'perplexity_web', category: 'ai_chat', hosts: ['perplexity.ai'] }] };
  assert.equal(dec.appDoHost('www.perplexity.ai', cat, []).id, 'perplexity_web');
  assert.equal(dec.appDoHost('127.0.0.1', cat, [{ id: 'chat_lab', hosts: ['127.0.0.1'] }]).id, 'chat_lab');
  assert.equal(dec.appDoHost('exemplo.example', cat, []).id, 'unknown');
});

function ctx(o) {
  return Object.assign({ app: 'chat_lab', account: 'corporate', direction: 'input', action: 'submit', classifiers: [], unsupported: null, maskable: true }, o);
}

test('matriz do decisor: conta × direção × ação', () => {
  const p = pol.validarPolitica(politicaBase());
  const d = (o) => dec.decidir(p, ctx(o));
  assert.equal(d({ classifiers: ['cpf'] }).effective, 'mask');
  assert.equal(d({ account: 'personal', classifiers: ['cpf'] }).effective, 'block');
  assert.equal(d({ account: 'unknown', classifiers: ['cpf'] }).effective, 'report'); // sem regra: defaults.detected
  assert.equal(d({ classifiers: [] }).effective, 'allow');
  // segredo junto de CPF na corporativa: empate de especificidade, vence a mais restritiva
  const s = d({ classifiers: ['cpf', 'secret_key'] });
  assert.equal(s.decision, 'block');
  assert.equal(s.ruleId, 'segredo');
  // saída: recusar vira relatório (stream)
  const o = d({ account: 'personal', direction: 'output', action: 'response_stream', classifiers: ['cpf'] });
  assert.deepEqual([o.decision, dec.efetivaDoEvento(o.effective), o.unsupported, o.reason], ['block', 'report', 'stream', 'stream_report_only']);
  // digitar: aviso, o envio decide
  assert.equal(dec.efetivaDoEvento(d({ account: 'personal', action: 'type', classifiers: ['cpf'] }).effective), 'report');
  // anexo não mascarável: unsupported.format
  const a = d({ action: 'attach', classifiers: ['cpf'], maskable: false, unsupported: 'format' });
  assert.deepEqual([a.decision, a.unsupported], ['block', 'format']);
  // tamanho: a mais restritiva entre a regra e unsupported.size
  assert.deepEqual([d({ unsupported: 'size' }).decision, d({ unsupported: 'size' }).reason], ['warn', 'unsupported']);
  assert.equal(d({ unsupported: 'language' }).decision, 'report');
  assert.equal(d({ account: 'personal', classifiers: ['cpf'], unsupported: 'size' }).decision, 'block');
});

test('audit vira would_* e off não intercepta', () => {
  const p = pol.validarPolitica(politicaBase({ mode: 'audit' }));
  assert.equal(dec.decidir(p, ctx({ account: 'personal', classifiers: ['cpf'] })).effective, 'would_block');
  assert.equal(dec.decidir(p, ctx({ classifiers: ['cpf'] })).effective, 'would_mask');
  assert.equal(dec.decidir(pol.validarPolitica(politicaBase({ mode: 'off' })), ctx({ classifiers: ['cpf'] })), null);
});

test('casos sem suporte: tamanho, idioma e formato', () => {
  const lim = { maxTextBytes: 1024, maxFileBytes: 2048 };
  assert.equal(dec.suporteTexto('a'.repeat(1025), lim), 'size');
  assert.equal(dec.suporteTexto('Привет, это вымышленный текст для проверки языка', lim), 'language');
  assert.equal(dec.suporteTexto('Olá, texto em português com acentuação.', lim), null);
  assert.equal(dec.suporteArquivo('planilha.csv', 10, lim), null);
  assert.equal(dec.suporteArquivo('dados.bin', 10, lim), 'format');
  assert.equal(dec.suporteArquivo('grande.txt', 4096, lim), 'size');
});

test('o evento só leva os campos permitidos', () => {
  const bruto = {
    kind: 'decision',
    id: '00000000-0000-4000-8000-000000000000',
    at: 1,
    app: { id: 'chat_lab', category: 'ai_chat', name: 'vazaria' },
    host: '127.0.0.1',
    account: { kind: 'personal', domain: 'pessoal.example', email: 'fulano@pessoal.example' },
    direction: 'input',
    action: 'submit',
    decision: 'block',
    effective: 'block',
    ruleId: 'pessoal-recusa',
    reason: 'rule',
    detections: [{ classifier: 'cpf', count: 1, trecho: CPF }],
    bytes: 10,
    file: null,
    unsupported: null,
    texto: CPF,
    url: 'http://127.0.0.1/chat?q=' + CPF,
  };
  const s = ev.sanear(bruto);
  const json = JSON.stringify(s);
  assert.ok(!json.includes(CPF.slice(0, 7)) && !json.includes('fulano') && !json.includes('pessoal.example') && !json.includes('vazaria'));
  assert.equal(ev.sanear(Object.assign({}, bruto, { effective: 'apagar' })), null);
  assert.equal(ev.sanear(Object.assign({}, bruto, { host: 'http://x/y' })), null);
});
