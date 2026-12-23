// Classificadores locais de dados sensíveis (contrato navegador-rede-dados §4.4). Puro, sem E/S: roda no content
// script, no service worker e no `node --test`. O conteúdo classificado nunca sai do navegador: daqui saem só
// trechos (início e fim) para o mascaramento local e a contagem por classificador para o relatório.
(function (raiz, fabrica) {
  const m = fabrica();
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.classificadores = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const EMBUTIDOS = ['cpf', 'cnpj', 'secret_key', 'private_key', 'jwt', 'email'];

  // Rótulo do mascaramento: `[<RÓTULO>]` (§3).
  const ROTULOS = {
    cpf: 'CPF',
    cnpj: 'CNPJ',
    secret_key: 'SEGREDO',
    private_key: 'CHAVE-PRIVADA',
    jwt: 'TOKEN',
    email: 'EMAIL',
  };

  function soDigitos(s) {
    return s.replace(/\D/g, '');
  }

  function cpfValido(s) {
    const d = soDigitos(s);
    if (d.length !== 11 || /^(\d)\1{10}$/.test(d)) return false;
    for (let t = 9; t < 11; t++) {
      let soma = 0;
      for (let i = 0; i < t; i++) soma += Number(d[i]) * (t + 1 - i);
      const dv = ((soma * 10) % 11) % 10;
      if (dv !== Number(d[t])) return false;
    }
    return true;
  }

  function cnpjValido(s) {
    const d = soDigitos(s);
    if (d.length !== 14 || /^(\d)\1{13}$/.test(d)) return false;
    const pesos = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    for (let t = 12; t < 14; t++) {
      let soma = 0;
      const p = pesos.slice(13 - t);
      for (let i = 0; i < t; i++) soma += Number(d[i]) * p[i];
      const r = soma % 11;
      const dv = r < 2 ? 0 : 11 - r;
      if (dv !== Number(d[t])) return false;
    }
    return true;
  }

  // Padrões embutidos. Todos com `g`; a validação extra (dígitos verificadores) filtra os candidatos.
  const PADROES = {
    cpf: { re: /(?<![\d.\/-])(\d{3}\.\d{3}\.\d{3}-\d{2}|\d{11})(?![\d\/-])/g, valida: cpfValido },
    cnpj: { re: /(?<![\d.\/-])(\d{2}\.\d{3}\.\d{3}\/\d{4}-\d{2}|\d{14})(?![\d\/-])/g, valida: cnpjValido },
    secret_key: {
      re: /\b(?:AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{36}|xox[bp]-[A-Za-z0-9-]{10,})|\b(?:segredo|senha|password|secret)\s*[=:]\s*[^\s,;]{6,}/gi,
    },
    private_key: {
      re: /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|$)/g,
    },
    jwt: { re: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}/g },
    email: { re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/g },
  };

  // Quantificador dentro de grupo seguido de outro quantificador, como `(a+)+` ou `(\d*){2,}`: recusa (retrocesso
  // catastrófico). Heurística conservadora: pode recusar um padrão inofensivo, nunca aceita o caso clássico.
  function quantificadorAninhado(padrao) {
    return /\((?:[^()\\]|\\.)*[+*}](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d)/.test(padrao);
  }

  // Compila os classificadores ativos da política (já validada). Nunca usa eval: `RegExp` com flags conferidas.
  function compilar(cls) {
    const lista = [];
    const builtin = cls && Array.isArray(cls.builtin) ? cls.builtin : EMBUTIDOS;
    for (const id of builtin) {
      const p = PADROES[id];
      if (p) lista.push({ id, rotulo: ROTULOS[id], re: p.re, valida: p.valida || null });
    }
    for (const c of (cls && cls.custom) || []) {
      lista.push({ id: c.id, rotulo: rotuloDe(c.label || c.id), re: new RegExp(c.pattern, 'g' + (c.flags || '')), valida: null });
    }
    for (const k of (cls && cls.keywords) || []) {
      const alternativas = k.terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
      lista.push({ id: k.id, rotulo: rotuloDe(k.id), re: new RegExp(alternativas.join('|'), 'gi'), valida: null });
    }
    return lista;
  }

  function rotuloDe(s) {
    return String(s)
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .toUpperCase()
      .replace(/[^A-Z0-9 _-]/g, '')
      .trim()
      .slice(0, 32) || 'DADO';
  }

  // Trechos detectados: [{classifier, rotulo, inicio, fim}], ordenados.
  function detectar(texto, compilados) {
    const trechos = [];
    if (!texto) return trechos;
    for (const c of compilados) {
      c.re.lastIndex = 0;
      let m;
      let guarda = 0;
      while ((m = c.re.exec(texto)) !== null) {
        if (m[0].length === 0) {
          c.re.lastIndex++;
          continue;
        }
        if (!c.valida || c.valida(m[0])) {
          trechos.push({ classifier: c.id, rotulo: c.rotulo, inicio: m.index, fim: m.index + m[0].length });
        }
        if (++guarda > 10000) break;
      }
    }
    trechos.sort((a, b) => a.inicio - b.inicio || b.fim - a.fim);
    return trechos;
  }

  // Contagem por classificador, o único resultado que sai no relatório.
  function contar(trechos) {
    const por = new Map();
    for (const t of trechos) por.set(t.classifier, (por.get(t.classifier) || 0) + 1);
    return [...por.entries()].map(([classifier, count]) => ({ classifier, count })).sort((a, b) => (a.classifier < b.classifier ? -1 : 1));
  }

  return { EMBUTIDOS, ROTULOS, cpfValido, cnpjValido, quantificadorAninhado, compilar, detectar, contar, rotuloDe };
});
