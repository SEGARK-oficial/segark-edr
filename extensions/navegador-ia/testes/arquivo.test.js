// Leitura do anexo: a codificação descoberta e a volta na mesma codificação.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const A = require('../src/nucleo/arquivo.js');

const TEXTO = 'Ação; não\r\ncliente José';
const utf16 = (s, be) => {
  const b = Buffer.from(s, 'utf16le');
  return new Uint8Array(be ? b.swap16() : b);
};

test('UTF-8, UTF-16 (com e sem BOM) e windows-1252: lê o texto e regrava os mesmos bytes', () => {
  const ascii = 'nome;cpf\nAna;1\n'.repeat(20);
  const casos = {
    'utf-8': [new TextEncoder().encode(TEXTO), TEXTO],
    'utf-8 com BOM': [new TextEncoder().encode('\ufeff' + TEXTO), TEXTO],
    'utf-16le com BOM': [utf16('\ufeff' + TEXTO), TEXTO],
    'utf-16be com BOM': [utf16('\ufeff' + TEXTO, true), TEXTO],
    'utf-16le sem BOM': [utf16(ascii), ascii],
    'utf-16be sem BOM': [utf16(ascii, true), ascii],
    'windows-1252': [new Uint8Array(Buffer.from(TEXTO + ' é', 'latin1')), TEXTO + ' é'],
    vazio: [new Uint8Array(0), ''],
  };
  for (const [nome, [bytes, texto]] of Object.entries(casos)) {
    const r = A.decodificar(bytes, false);
    assert.equal(r.texto, texto, nome);
    assert.deepEqual([...A.codificar(r.texto, r.codificacao)], [...bytes], nome);
  }
});

test('binário com extensão de texto não é texto; UTF-8 cortado no meio de um caractere continua UTF-8', () => {
  assert.equal(A.decodificar(Uint8Array.from({ length: 512 }, (_, i) => (i % 3 ? i % 251 : 0)), false), null);
  const b = new TextEncoder().encode('abcé');
  assert.deepEqual(A.decodificar(b.subarray(0, b.length - 1), true), { texto: 'abc', codificacao: { nome: 'utf-8', bom: 0 } });
});
