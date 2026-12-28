// Os vetores compartilhados com a plataforma (backend/tests/test_browser_policy_parity.py lê os mesmos arquivos).
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const pol = require('../src/nucleo/politica.js');
const regex = require('../src/nucleo/regex.js');
const politica = require('./vetores/politica.json');
const padroes = require('./vetores/regex.json');

function montar(caso) {
  const doc = structuredClone(politica.base);
  const alvo = (caminho) => caminho.slice(0, -1).reduce((o, k) => o[k], doc);
  for (const [caminho, valor] of caso.troca) alvo(caminho)[caminho.at(-1)] = valor;
  for (const caminho of caso.remove) delete alvo(caminho)[caminho.at(-1)];
  return doc;
}

test('política: os vetores compartilhados aceitam e recusam o mesmo campo', () => {
  assert.ok(politica.casos.length > 80);
  for (const caso of politica.casos) {
    let campo = null;
    try {
      pol.validarPolitica(montar(caso));
    } catch (e) {
      if (!(e instanceof pol.Recusa)) throw e;
      campo = e.campo.replace(/^policy\./, '');
    }
    assert.equal(campo, caso.campo, caso.nome);
  }
});

test('padrões: mesmos passos ou mesmo motivo, e o que passa compila no navegador', () => {
  assert.ok(padroes.casos.length > 100);
  for (const { padrao, flags, passos, motivo } of padroes.casos) {
    const recusa = regex.motivoInseguro(padrao, flags);
    assert.equal(recusa, motivo === undefined ? null : motivo, padrao);
    if (recusa) continue;
    const a = regex.analisar(padrao, flags);
    assert.equal(a.passos, passos, padrao);
    for (const f of ['g', 'gu']) assert.doesNotThrow(() => new RegExp(a.fonte, f + flags), padrao);
  }
});
