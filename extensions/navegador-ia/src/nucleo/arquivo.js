// Leitura de anexo de texto: descobre a codificação, para o classificador ver o texto que o site verá, e escreve de
// volta na mesma. Puro, sem E/S além do próprio arquivo.
(function (raiz, fabrica) {
  const m = fabrica();
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.arquivo = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Zeros em posições alternadas sem BOM: UTF-16 de texto ocidental. Zeros fora disso: binário.
  function descobrir(b) {
    if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return { nome: 'utf-8', bom: 3 };
    if (b[0] === 0xff && b[1] === 0xfe) return { nome: 'utf-16le', bom: 2 };
    if (b[0] === 0xfe && b[1] === 0xff) return { nome: 'utf-16be', bom: 2 };
    const n = Math.min(b.length, 4096);
    let pares = 0;
    let impares = 0;
    for (let i = 0; i < n; i++) if (b[i] === 0) i % 2 ? impares++ : pares++;
    if (pares + impares === 0) return { nome: 'utf-8', bom: 0 };
    const metade = n / 2;
    if (impares > metade * 0.6 && pares < metade * 0.1) return { nome: 'utf-16le', bom: 0 };
    if (pares > metade * 0.6 && impares < metade * 0.1) return { nome: 'utf-16be', bom: 0 };
    return null;
  }

  // {texto, codificacao} ou null (binário). `cortado`: o último caractere pode ter ficado pela metade.
  function decodificar(bytes, cortado) {
    const c = descobrir(bytes);
    if (!c) return null;
    const corpo = bytes.subarray(c.bom);
    if (c.nome !== 'utf-8') return { texto: new TextDecoder(c.nome, { ignoreBOM: true }).decode(corpo), codificacao: c };
    try {
      return { texto: new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(corpo, { stream: cortado }), codificacao: c };
    } catch (e) {
      // planilha exportada no Windows
      return { texto: new TextDecoder('windows-1252').decode(corpo), codificacao: { nome: 'windows-1252', bom: 0 } };
    }
  }

  async function ler(arquivo, max) {
    const bytes = new Uint8Array(await arquivo.slice(0, max).arrayBuffer());
    return decodificar(bytes, arquivo.size > max);
  }

  let volta1252 = null;
  function codificar(texto, codificacao) {
    if (codificacao.nome === 'utf-8') return new TextEncoder().encode((codificacao.bom ? '\ufeff' : '') + texto);
    if (codificacao.nome === 'windows-1252') {
      if (!volta1252) {
        const todos = new TextDecoder('windows-1252').decode(Uint8Array.from({ length: 256 }, (_, i) => i));
        volta1252 = new Map([...todos].map((ch, i) => [ch, i]));
      }
      return Uint8Array.from(texto, (ch) => volta1252.get(ch) ?? 63);
    }
    const s = (codificacao.bom ? '\ufeff' : '') + texto;
    const dv = new DataView(new ArrayBuffer(s.length * 2));
    for (let i = 0; i < s.length; i++) dv.setUint16(i * 2, s.charCodeAt(i), codificacao.nome === 'utf-16le');
    return new Uint8Array(dv.buffer);
  }

  return { decodificar, ler, codificar };
});
