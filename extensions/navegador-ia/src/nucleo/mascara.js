// Mascaramento (contrato navegador-rede-dados §3): troca SÓ os trechos detectados por `[<RÓTULO>]`. Todo o resto do
// texto (espaços, quebras, separadores de CSV) fica byte a byte igual. Puro.
(function (raiz, fabrica) {
  const m = fabrica();
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.mascara = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // `alvo`: classificadores da regra (null = todos os detectados). Trechos sobrepostos viram um só (o rótulo do
  // primeiro, o de início mais cedo e maior).
  function mascarar(texto, trechos, alvo) {
    const usados = trechos.filter((t) => !alvo || alvo.includes(t.classifier)).sort((a, b) => a.inicio - b.inicio || b.fim - a.fim);
    const fundidos = [];
    for (const t of usados) {
      const ult = fundidos[fundidos.length - 1];
      if (ult && t.inicio < ult.fim) {
        ult.fim = Math.max(ult.fim, t.fim);
      } else {
        fundidos.push({ inicio: t.inicio, fim: t.fim, rotulo: t.rotulo });
      }
    }
    let saida = '';
    let pos = 0;
    for (const t of fundidos) {
      saida += texto.slice(pos, t.inicio) + '[' + t.rotulo + ']';
      pos = t.fim;
    }
    return { texto: saida + texto.slice(pos), trocados: fundidos.length };
  }

  return { mascarar };
});
