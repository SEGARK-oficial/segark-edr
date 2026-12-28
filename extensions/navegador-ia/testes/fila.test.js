// Fila de envio (nucleo/fila.js): persistência, um envio por vez, lote recusado e espera entre tentativas.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { criar, FILA_MAX, ESPERA_INICIAL } = require('../src/nucleo/fila.js');

function caixa() {
  let v = null;
  return { ler: async () => structuredClone(v), gravar: async (x) => void (v = structuredClone(x)), ver: () => v };
}
const decisao = (i, extra) => Object.assign({ kind: 'decision', id: `d${i}` }, extra);
const batida = (allow, state = 'covered') => ({ kind: 'heartbeat', state, counts: { allow } });
const conversa = (i, tam = 10) => ({ kind: 'conversation', id: `c${i}`, content: 'MARCADOR' + 'x'.repeat(tam), droppedBefore: 0 });

async function montar(enviar, extra) {
  const relogio = { t: 1000 };
  const disco = (extra && extra.disco) || caixa();
  const memoria = (extra && extra.memoria) || caixa();
  const fila = criar({ disco, memoria, enviar, agora: () => relogio.t });
  await fila.carregar('org-1');
  return { fila, disco, memoria, relogio };
}

test('evento que chega durante o envio não se perde, e só há um envio por vez', async () => {
  const lotes = [];
  let soltar;
  let juntos = 0;
  let pico = 0;
  const { fila } = await montar(async (ev) => {
    pico = Math.max(pico, ++juntos);
    lotes.push(ev.map((e) => e.id));
    if (lotes.length === 1) await new Promise((r) => (soltar = r));
    juntos--;
    return { status: 202 };
  });
  await fila.acrescentar(decisao(1));
  const p = fila.drenar();
  await new Promise((r) => setImmediate(r));
  await fila.acrescentar(decisao(2));
  fila.drenar();
  fila.drenar();
  soltar();
  await p;
  assert.deepEqual(lotes, [['d1'], ['d2']]);
  assert.equal(pico, 1);
  assert.equal(fila.estado().eventos, 0);
});

test('a fila sobrevive ao service worker; conversa nunca vai para o disco', async () => {
  const a = await montar(async () => ({ status: 0 }));
  await a.fila.acrescentar(decisao(1));
  await a.fila.acrescentar(conversa(1));
  await a.fila.permitido();
  await a.fila.gravado();
  assert.ok(!JSON.stringify(a.disco.ver()).includes('MARCADOR'));
  assert.ok(!JSON.stringify(a.disco.ver()).includes('conversation'));
  const lotes = [];
  const b = await montar(async (ev) => (lotes.push(ev.map((e) => e.id)), { status: 202 }), a);
  assert.equal(b.fila.tomarPermitidos(), 1);
  await b.fila.drenar();
  assert.deepEqual(lotes, [['d1', 'c1']]);
  await b.fila.gravado();
  assert.deepEqual(b.disco.ver().eventos, []);
  assert.deepEqual(b.memoria.ver().eventos, []);
  // outra organização: nada do que ficou vai para ela
  const c = await montar(async () => ({ status: 0 }));
  await c.fila.acrescentar(decisao(1));
  await c.fila.carregar('org-2');
  assert.equal((await c.fila.gravado(), c.disco.ver().org), 'org-2');
});

test('evento recusado sai sozinho, contado, e os outros seguem', async () => {
  const aceitos = [];
  const levados = [];
  const { fila } = await montar(async (ev, dropped) => {
    if (ev.some((e) => e.ruim)) return { status: 400 };
    aceitos.push(...ev.map((e) => e.id));
    levados.push(dropped);
    return { status: 202 };
  });
  for (let i = 0; i < 100; i++) await fila.acrescentar(decisao(i, i === 37 ? { ruim: true } : {}));
  await fila.drenar();
  assert.equal(aceitos.length, 99);
  assert.ok(!aceitos.includes('d37'));
  assert.equal(levados.reduce((a, b) => a + b, 0), 1); // o descarte chega à plataforma uma vez
  assert.deepEqual([fila.estado().eventos, fila.estado().descartados], [0, 0]);
});

test('lote sempre recusado não trava nem repete sem fim', async () => {
  let n = 0;
  const { fila } = await montar(async () => (n++, { status: 422 }));
  for (let i = 0; i < 400; i++) await fila.acrescentar(decisao(i));
  await fila.drenar();
  assert.equal(fila.estado().eventos, 0);
  assert.equal(fila.estado().descartados, 400);
  assert.ok(n < 40, `${n} pedidos`);
});

test('sem rede ou com o token recusado: guarda tudo e espera mais a cada falha', async () => {
  const respostas = [{ status: 0 }, { status: 401 }, { status: 429, esperaMs: 600000 }, { status: 503 }];
  let n = 0;
  const { fila, relogio } = await montar(async () => respostas[n++] || { status: 202 });
  await fila.acrescentar(decisao(1));
  await fila.drenar();
  await fila.drenar();
  assert.equal(n, 1); // dentro da espera, nem tenta
  relogio.t += ESPERA_INICIAL;
  await fila.drenar();
  assert.equal(n, 2);
  relogio.t += ESPERA_INICIAL;
  await fila.drenar();
  assert.equal(n, 2);
  relogio.t += ESPERA_INICIAL;
  await fila.drenar();
  assert.equal(n, 3);
  relogio.t += 599999;
  await fila.drenar();
  assert.equal(n, 3); // Retry-After da plataforma
  await fila.drenar(true); // a política mudou: tenta já
  await fila.drenar(true);
  assert.equal(n, 5);
  assert.deepEqual([fila.estado().eventos, fila.estado().descartados], [0, 0]);
});

test('limites: a fila descarta o mais antigo e conta; conversa perdida aparece na próxima', async () => {
  const { fila } = await montar(async () => ({ status: 0 }));
  for (let i = 0; i < FILA_MAX + 20; i++) await fila.acrescentar(decisao(i));
  assert.deepEqual([fila.estado().eventos, fila.estado().descartados], [FILA_MAX, 20]);
  const b = await montar(async () => ({ status: 0 }));
  for (let i = 0; i < 90; i++) await b.fila.acrescentar(conversa(i, 60000));
  await b.fila.gravado();
  const g = b.memoria.ver().eventos.map(([, e]) => e);
  assert.ok(JSON.stringify(g).length < 4.2 * 1024 * 1024);
  assert.ok(g.length < 90);
  assert.equal(g.length + b.fila.estado().descartados, 90);
  await b.fila.acrescentar(conversa(90));
  await b.fila.gravado();
  const ultima = b.memoria.ver().eventos.at(-1)[1];
  assert.ok(ultima.droppedBefore > 0);
});

test('batimentos sem rede: um por estado, com as contagens somadas', async () => {
  const lotes = [];
  const { fila } = await montar(async (ev) => (lotes.push(ev), { status: 202 }));
  await fila.acrescentar(batida(2));
  await fila.acrescentar(decisao(1));
  await fila.acrescentar(batida(3));
  await fila.acrescentar(batida(1, 'policy_stale'));
  await fila.drenar();
  assert.deepEqual(lotes[0].map((e) => [e.kind, e.state, e.counts && e.counts.allow]), [['decision', undefined, undefined], ['heartbeat', 'covered', 5], ['heartbeat', 'policy_stale', 1]]);
});
