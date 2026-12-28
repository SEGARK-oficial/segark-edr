// Detecção: formatos de segredo, CPF/CNPJ/cartão com variações, tempo no pior caso e falso positivo num corpus
// sintético. Todos os valores são fictícios e montados por partes, para nenhum parecer um segredo no repositório.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const cls = require('../src/nucleo/classificadores.js');
const cv = require('../src/nucleo/conversa.js');
const { mascarar } = require('../src/nucleo/mascara.js');
const { corpus, sorteio, cpfDe, cnpjDe } = require('./corpus.js');

const ids = (texto, builtin) => cls.contar(cls.detectar(texto, cls.compilar({ builtin }))).map((d) => `${d.classifier}:${d.count}`);
const F = (n) => 'Fic71c10'.repeat(8).slice(0, n);

const SEGREDOS = {
  aws_key: ['ASIA' + 'FICTICIO00000000', 'AKIA' + 'FICTICIO00000000'],
  github_token: ['github_pat_' + F(22) + '_' + F(59), 'gho_' + F(36), 'ghs_' + F(36)],
  google_api_key: ['AIza' + F(35), 'GOCSPX-' + F(28)],
  password_url: ['postgres://app:' + 'Fict1cia@db.empresa.example/app', 'redis://:' + 'Fict1cia@cache.empresa.example:6379'],
  stripe_key: ['sk_' + 'live_' + F(24), 'rk_' + 'test_' + F(24)],
  huggingface_token: ['hf_' + F(34)],
  gitlab_token: ['glpat-' + F(20)],
  azure_key: ['AccountKey=' + F(64) + '=='],
  slack_token: ['xoxe-' + F(24)],
  slack_webhook: ['https://hooks.slack.com/' + 'services/T0FICTICIO/B0FICTICIO/' + F(24)],
  npm_token: ['npm_' + F(36)],
  auth_header: ['Authorization: Bearer ' + F(32)],
  password_assignment: ['DB_PASSWORD=' + 'Fict1cia', '"senha": "' + 'fict1cia-9"', "client_secret => '" + F(12) + "'"],
};

test('um só conjunto de segredos: o que a captura mascara, a decisão detecta', () => {
  for (const [kind, exemplos] of Object.entries(SEGREDOS)) {
    for (const s of exemplos) {
      const texto = `use ${s} aqui`;
      assert.deepEqual(ids(texto, ['secret_key']), ['secret_key:1'], `decisão: ${kind}`);
      const m = cv.mascararSegredos(texto);
      assert.deepEqual(m.redactions, [{ kind, count: 1 }], `captura: ${kind}`);
      assert.equal(cv.mascararSegredos(m.texto).texto, m.texto, `idempotente: ${kind}`);
    }
  }
});

test('CPF com separadores variados, largura inteira e caractere invisível', () => {
  const d = cpfDe(sorteio(3)); // 11 dígitos
  const g = [d.slice(0, 3), d.slice(3, 6), d.slice(6, 9), d.slice(9)];
  const inteira = (s) => s.replace(/\d/g, (c) => String.fromCharCode(0xff10 + Number(c)));
  const formas = [d, g.join('.'), `${g[0]}.${g[1]}.${g[2]}-${g[3]}`, g.join(' '), g.join('-'), g.join('/'), `${g[0]} ${g[1]} ${g[2]} - ${g[3]}`, g.join('\u00a0'), `${g[0]}.${g[1]}.${g[2]}\u2013${g[3]}`, inteira(d), inteira(g.join('.')), d.split('').join('\u200b'), d.split('').join(' '), `${g[0]}\u00ad.${g[1]}.\ufeff${g[2]}-${g[3]}`];
  for (const f of formas) {
    const texto = `cpf ${f}, por favor`;
    assert.deepEqual(ids(texto, ['cpf']), ['cpf:1'], JSON.stringify(f));
    const t = cls.detectar(texto, cls.compilar({ builtin: ['cpf'] }));
    assert.equal(mascarar(texto, t, null).texto, 'cpf [CPF], por favor', JSON.stringify(f));
  }
  assert.deepEqual(ids(`pedido 9${d}`, ['cpf']), []); // pedaço de um número maior
  assert.deepEqual(ids('11 98765-4321 e 123.456.789-00', ['cpf']), []);
});

test('CNPJ numérico e alfanumérico, com os dígitos verificadores', () => {
  assert.ok(cls.cnpjValido('12.ABC.345/01DE-35')); // exemplo público da documentação do formato novo
  assert.ok(!cls.cnpjValido('12.ABC.345/01DE-36'));
  assert.deepEqual(ids('CNPJ 12.ABC.345/01DE-35', ['cnpj']), ['cnpj:1']);
  assert.deepEqual(ids('cnpj: 12abc34501de35', ['cnpj']), ['cnpj:1']);
  assert.deepEqual(ids('lote 12ABC34501DE35', ['cnpj']), []); // código solto, sem a palavra nem a pontuação
  const n = cnpjDe(sorteio(5));
  assert.deepEqual(ids(`${n.slice(0, 2)} ${n.slice(2, 5)} ${n.slice(5, 8)} ${n.slice(8, 12)} ${n.slice(12)}`, ['cnpj']), ['cnpj:1']);
});

test('cartão: bandeira, tamanho e Luhn', () => {
  const visa = '4' + '111'.repeat(5);
  assert.deepEqual(ids(`cartão ${visa}, ${visa.match(/.{4}/g).join(' ')} e ${visa.match(/.{4}/g).join('-')} 12/28`, ['card']), ['card:3']);
  assert.deepEqual(ids('3782 822463 10005', ['card']), ['card:1']);
  assert.deepEqual(ids(`${visa.slice(0, 15)}2`, ['card']), []); // Luhn errado
  assert.deepEqual(ids('1234 5678 1234 5670', ['card']), []); // Luhn certo, bandeira nenhuma
  assert.deepEqual(ids(`${visa.match(/.{4}/g).join(' ')} 1111 2222 3333`, ['card']), []); // sequência maior
});

test('trecho que cruza a borda do bloco sai inteiro e uma vez só', () => {
  const cpf = cpfDe(sorteio(9));
  const jwt = 'eyJ' + 'a'.repeat(6000) + '.' + 'b'.repeat(6000) + '.' + 'c'.repeat(9000);
  const pem = '-----BEGIN PRIVATE' + ' KEY-----\n' + 'F\n'.repeat(60000) + '-----END PRIVATE' + ' KEY-----';
  for (const desvio of [65520, 65530, 65536, 65540, 69000]) {
    const texto = 'x '.repeat(desvio / 2) + cpf + ' ' + jwt + ' ' + pem + ' ' + cpf + ' fim';
    const t = cls.detectar(texto, cls.compilar({ builtin: ['cpf', 'jwt', 'private_key'] }));
    assert.deepEqual(cls.contar(t), [{ classifier: 'cpf', count: 2 }, { classifier: 'jwt', count: 1 }, { classifier: 'private_key', count: 1 }]);
    assert.equal(mascarar(texto, t, null).texto, 'x '.repeat(desvio / 2) + '[CPF] [TOKEN] [CHAVE-PRIVADA] [CPF] fim');
  }
  const c = cls.compilar({ builtin: [], custom: [{ id: 'p', pattern: 'PROJ-[a-z]+' }] });
  const longo = 'y '.repeat(2040) + 'PROJ-' + 'z'.repeat(20000) + ' fim';
  assert.deepEqual(cls.detectar(longo, c).map((t) => [t.inicio, t.fim]), [[4080, 24085]]);
});

test('pior caso medido: embutidos em 64 KiB e padrão da política dentro do orçamento', () => {
  const tempo = (f) => {
    const t0 = performance.now();
    f();
    return performance.now() - t0;
  };
  const embutidos = cls.compilar({ builtin: cls.EMBUTIDOS });
  const n = 65536;
  const hostis = { 'letras com @ no fim': 'a'.repeat(n - 1) + '@', 'a@a@': 'a@'.repeat(n / 2), 'a.a.a': '@' + 'a.'.repeat(n / 2), dígitos: '1'.repeat(n), 'dígitos com ponto': '123.'.repeat(n / 4), 'dígitos com espaço': '1 '.repeat(n / 2), Host: 'Host=;'.repeat(n / 6), url: 'a://'.repeat(n / 4), eyJ: '-eyJaaaaa.'.repeat(n / 10), senha: 'senha '.repeat(n / 6), BEGIN: '-----BEGIN '.repeat(n / 11), invisível: '1\u200b'.repeat(n / 2) };
  for (const [nome, texto] of Object.entries(hostis)) {
    const ms = tempo(() => cls.detectar(texto, embutidos));
    if (process.env.MEDIR) console.log(`  ${nome}: ${ms.toFixed(1)} ms`);
    assert.ok(ms < 1500, `${nome}: ${ms.toFixed(0)} ms`); // antes, o e-mail sozinho levava ~7 s
  }
  // o padrão mais caro que a análise ainda aceita, no texto que mais o castiga
  const caro = cls.compilar({ builtin: ['cpf'], custom: [{ id: 'caro', pattern: '(?:x{0,95}|a)x{0,50}y' }] });
  const texto = cpfDe(sorteio(2)) + ' ' + 'x'.repeat(4 * n);
  let r;
  const ms = tempo(() => (r = cls.detectar(texto, caro, { prazoMs: 200 })));
  if (process.env.MEDIR) console.log(`  padrão caro com prazo de 200 ms: ${ms.toFixed(1)} ms`);
  assert.equal(r.incompleto, true);
  assert.deepEqual(cls.contar(r), [{ classifier: 'cpf', count: 1 }]); // o que já tinha saído vale
  assert.ok(ms < 1500, `${ms.toFixed(0)} ms`);
});

test('em fatias: o mesmo resultado, cedendo a vez', async () => {
  const texto = corpus(sorteio(11), 4000).map((l) => l.texto).join('\n');
  const c = cls.compilar({ builtin: cls.EMBUTIDOS });
  let pausas = 0;
  const r = await cls.detectarEmFatias(texto, c, { fatiaMs: 1, pausa: async () => void pausas++ });
  assert.deepEqual(r, cls.detectar(texto, c));
  assert.ok(pausas > 3);
});

test('falso positivo e recall num corpus sintético', () => {
  const linhas = corpus(sorteio(42), 20000);
  const c = cls.compilar({ builtin: cls.EMBUTIDOS });
  const fp = {};
  let limpas = 0;
  let com = 0;
  let perdidos = 0;
  for (const { texto, espera } of linhas) {
    const achou = new Set(cls.detectar(texto, c).map((t) => t.classifier));
    if (espera) {
      com++;
      if (!achou.has(espera)) perdidos++;
      continue;
    }
    limpas++;
    for (const id of achou) (fp[id] = fp[id] || []).push(texto);
  }
  const taxa = Object.fromEntries(Object.entries(fp).map(([id, l]) => [id, `${l.length} (${((100 * l.length) / limpas).toFixed(3)}%)`]));
  if (process.env.MEDIR) console.log(`  limpas ${limpas}, com dado ${com}, perdidas ${perdidos}, falsos positivos`, taxa, Object.values(fp).map((l) => l.slice(0, 2)));
  assert.equal(perdidos, 0);
  for (const [id, l] of Object.entries(fp)) assert.ok(l.length / limpas < 0.005, `${id}: ${l.length} em ${limpas}: ${l[0]}`);
});
