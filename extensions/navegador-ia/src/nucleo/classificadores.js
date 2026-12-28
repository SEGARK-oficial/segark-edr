// Classificadores locais de dados sensíveis (contrato navegador-rede-dados §4.4). Puro, sem E/S: roda no content
// script, no service worker e no `node --test`. O conteúdo classificado nunca sai do navegador: daqui saem só
// trechos (início e fim) para o mascaramento local e a contagem por classificador para o relatório.
//
// A lista `SEGREDOS` é uma só: a decisão (`secret_key`, `private_key`, `jwt`) e a máscara da captura de conversa
// (nucleo/conversa.js) usam as mesmas expressões. Antes de classificar, o texto é normalizado (`normalizar`): dígito e
// letra de largura inteira, traço, barra e espaço tipográficos viram ASCII e caractere invisível some; os trechos
// voltam para as posições do texto original.
(function (raiz, fabrica) {
  const dep = typeof require === 'function' ? require('./regex.js') : raiz.OEDR.regex;
  const m = fabrica(dep);
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.classificadores = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (R) {
  'use strict';

  const EMBUTIDOS = ['cpf', 'cnpj', 'card', 'secret_key', 'private_key', 'jwt', 'email'];

  // Rótulo do mascaramento: `[<RÓTULO>]` (§3).
  const ROTULOS = {
    cpf: 'CPF',
    cnpj: 'CNPJ',
    card: 'CARTAO',
    secret_key: 'SEGREDO',
    private_key: 'CHAVE-PRIVADA',
    jwt: 'TOKEN',
    email: 'EMAIL',
  };

  // ---------------------------------------------------------------- normalização

  const INVISIVEL = '\\u00ad\\u034f\\u061c\\u180e\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2064\\u2066-\\u206f\\ufe00-\\ufe0f\\ufeff';
  const TROCAVEL = '\\u00a0\\u2000-\\u200a\\u2010-\\u2015\\u2024\\u202f\\u2044\\u205f\\u2212\\u2215\\u3000\\uff01-\\uff5e';
  const RE_NORMALIZA = new RegExp(`[${INVISIVEL}]+|[${TROCAVEL}]`, 'g');

  function ascii(c) {
    if (c >= 0xff01 && c <= 0xff5e) return String.fromCharCode(c - 0xfee0);
    if (c === 0x2024) return '.';
    if (c === 0x2044 || c === 0x2215) return '/';
    if (c === 0x2212 || (c >= 0x2010 && c <= 0x2015)) return '-';
    return ' ';
  }

  // {texto, original(i)}: `original` leva uma posição do texto normalizado à do original.
  function normalizar(texto) {
    const saltos = []; // [posição no normalizado, quantos caracteres sumiram até ali]
    let sumiram = 0;
    const novo = texto.replace(RE_NORMALIZA, (m, pos) => {
      const c = m.charCodeAt(0);
      const troca = m.length === 1 && ((c >= 0x2000 && c <= 0x200a) || (c >= 0x2010 && c <= 0x2015) || [0xa0, 0x2024, 0x202f, 0x2044, 0x205f, 0x2212, 0x2215, 0x3000].includes(c) || (c >= 0xff01 && c <= 0xff5e));
      if (troca) return ascii(c);
      sumiram += m.length;
      saltos.push([pos + m.length - sumiram, sumiram]);
      return '';
    });
    const original = (i) => {
      let a = 0;
      let b = saltos.length;
      while (a < b) {
        const meio = (a + b) >> 1;
        if (saltos[meio][0] <= i) a = meio + 1;
        else b = meio;
      }
      return i + (a ? saltos[a - 1][1] : 0);
    };
    return { texto: novo, original };
  }

  // ---------------------------------------------------------------- dígitos verificadores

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

  // Numérico e alfanumérico: 12 posições [0-9A-Z] (valor = código ASCII − 48) e dois dígitos verificadores.
  function cnpjValido(s) {
    const d = s.replace(/[^0-9A-Za-z]/g, '').toUpperCase();
    if (!/^[0-9A-Z]{12}\d{2}$/.test(d) || /^(.)\1{13}$/.test(d)) return false;
    const pesos = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
    for (let t = 12; t < 14; t++) {
      let soma = 0;
      const p = pesos.slice(13 - t);
      for (let i = 0; i < t; i++) soma += (d.charCodeAt(i) - 48) * p[i];
      const r = soma % 11;
      const dv = r < 2 ? 0 : 11 - r;
      if (dv !== Number(d[t])) return false;
    }
    return true;
  }

  // Um CNPJ com letra só conta com a pontuação do documento ou com a palavra "CNPJ" logo antes: 14 caracteres
  // soltos são código de produto, de pedido ou de voo com mais frequência do que CNPJ.
  function cnpjAceito(s, texto, inicio) {
    if (!cnpjValido(s)) return false;
    if (/^[\d\s.\/_-]+$/.test(s)) return true;
    if (s.includes('/') && /[.-]/.test(s)) return true;
    return /cnpj/i.test(texto.slice(Math.max(0, inicio - 40), inicio));
  }

  function luhnValido(d) {
    let soma = 0;
    for (let i = 0; i < d.length; i++) {
      let n = Number(d[d.length - 1 - i]);
      if (i % 2 === 1) n = n > 4 ? n * 2 - 9 : n * 2;
      soma += n;
    }
    return soma % 10 === 0;
  }

  // Bandeira pelo prefixo e pelo tamanho, mais o Luhn: o Luhn sozinho aceita um em cada dez números.
  function cartaoValido(s) {
    const d = soDigitos(s);
    if (/^(\d)\1+$/.test(d) || !luhnValido(d)) return false;
    const n = d.length;
    const p2 = Number(d.slice(0, 2));
    const p4 = Number(d.slice(0, 4));
    if (d[0] === '4') return n === 13 || n === 16 || n === 19;
    if (p2 === 34 || p2 === 37) return n === 15;
    if (n === 14) return (p2 === 36 || p2 === 38 || p2 === 39 || (p4 >= 3000 && p4 <= 3059)) && !cnpjValido(d);
    if (n !== 16) return false;
    return (p2 >= 50 && p2 <= 58) || (p4 >= 2221 && p4 <= 2720) || p2 === 60 || (p2 >= 62 && p2 <= 65) || p4 === 6362 || p4 === 6363 || p2 === 35;
  }

  // ---------------------------------------------------------------- segredos (decisão e captura)

  const NAO_E_SENHA =
    /^(?:\[(?:segredo|redacted)|[<$%{*]|x{4,}|process\.|os\.|(?:get)?env\b|config\.|settings\.|self\.|this\.|props\.|req(?:uest)?\.|your[_-]|seu[_-]|sua[_-]|change[_-]?me|placeholder|exemplo|example|(?:string|str|number|int(?:eger)?|bool(?:ean)?|object|any|null|none|undefined|true|false)\b|obrigat|inv[aá]lid|incorret|expirad|esquecid|vazi[ao]|tempor[aá]ri|alterad|redefini|required|optional|invalid|incorrect|expired|missing|forgotten|disabled|enabled|varchar)/i;

  function valorDeSenha(trecho) {
    const m = /^([a-z_ -]+)["']?\s*(?:=>|[=:])\s*["']?([\s\S]+)$/i.exec(trecho);
    if (!m) return false;
    const v = m[2];
    if (NAO_E_SENHA.test(v)) return false;
    if (/^[A-Za-z_][\w.]*\(/.test(v) || /^[a-z_]+(?:\.[a-z_]+)+$/i.test(v)) return false; // chamada ou caminho no código
    // "token: contagem" é prosa; "senha: umapalavra" pode ser a senha
    return /^(?:senha|password|passwd|passphrase|pwd)$/i.test(m[1]) || !/^\p{L}+[.!?)]*$/u.test(v);
  }

  const temLetraEDigito = (s) => /\d/.test(s) && /[A-Za-z]/.test(s);

  // A ordem importa nos empates: o trecho que começa antes e é maior vence (os sobrepostos viram um só). Repetição
  // sempre com teto quando ainda há padrão depois: o custo por posição inicial é fixo.
  const SEGREDOS = [
    { kind: 'connection_string', re: /\b(?:Server|Data Source|Host|Endpoint|DefaultEndpointsProtocol|AccountName)=[^;\r\n]{0,256};(?:[^;=\r\n]{1,40}=[^;\r\n]{0,256};){0,12}?\s{0,4}(?:Password|Pwd|AccountKey|SharedAccessKey)=[^;\r\n]{1,512};?/gi, exige: ';', alcance: 8192 },
    { kind: 'password_url', re: /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{0,128}:[^\s@/]{1,256}@/gi, exige: '://' },
    { kind: 'aws_key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, exige: 'IA' },
    { kind: 'aws_secret', re: /\baws_secret_access_key["']?\s{0,8}[=:]\s{0,8}["']?[A-Za-z0-9/+=]{40}/gi },
    { kind: 'azure_key', re: /\b(?:AccountKey|SharedAccessKey|SharedAccessSignature)=[A-Za-z0-9+/%&=._-]{20,}/gi, exige: '=' },
    { kind: 'google_api_key', re: /\b(?:AIza[0-9A-Za-z_-]{35}|GOCSPX-[0-9A-Za-z_-]{28})/g },
    { kind: 'github_token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/g, exige: '_' },
    { kind: 'gitlab_token', re: /\bgl(?:pat|dt|rt|ptt|cbt)-[A-Za-z0-9_-]{20,}/g, exige: '-' },
    { kind: 'slack_token', re: /\bxox[abeprs]-[A-Za-z0-9-]{10,}/g, exige: 'xox' },
    { kind: 'slack_webhook', re: /\bhooks\.slack\.com\/(?:services|workflows)\/[A-Za-z0-9/]{20,}/g, exige: 'hooks.slack' },
    { kind: 'stripe_key', re: /\b[rs]k_(?:live|test)_[A-Za-z0-9]{10,}/g, exige: 'k_' },
    { kind: 'huggingface_token', re: /\bhf_[A-Za-z0-9]{30,}/g, exige: 'hf_' },
    { kind: 'npm_token', re: /\bnpm_[A-Za-z0-9]{36}/g, exige: 'npm_' },
    { kind: 'api_key', re: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}/g, exige: 'sk-', valida: (s) => /[0-9A-Z]/.test(s) },
    { kind: 'auth_header', re: /\bBearer {1,4}[A-Za-z0-9._~+/-]{20,}=*/gi, valida: temLetraEDigito },
    {
      kind: 'password_assignment',
      re: /(?<![A-Za-z0-9])(?:senha|password|passwd|passphrase|pwd|secret|segredo|token|api[_-]?key|access[_-]?key|client[_-]?secret|secret[_-]?key)["']?\s{0,8}(?:=>|[=:])\s{0,8}["']?[^\s"',;]{6,}/gi,
      valida: valorDeSenha,
    },
  ];

  // A chave PEM pode ser mais comprida que um bloco: é procurada no texto inteiro, sem expressão com volta. Sem o
  // fim, vale até o fim do texto.
  const PEM_INICIO = /-----BEGIN (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----/g;
  const PEM_FIM = /-----END (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----/g;
  function acharPem(texto) {
    const achados = [];
    PEM_INICIO.lastIndex = 0;
    for (let m = PEM_INICIO.exec(texto); m; m = PEM_INICIO.exec(texto)) {
      PEM_FIM.lastIndex = m.index + m[0].length;
      const f = PEM_FIM.exec(texto);
      const fim = f ? f.index + f[0].length : texto.length;
      achados.push([m.index, fim]);
      PEM_INICIO.lastIndex = fim;
    }
    return achados;
  }

  const SEP = '[ \\t./_\\-·•]{0,3}';
  const CPF = `\\d{3}${SEP}\\d{3}${SEP}\\d{3}${SEP}\\d{2}`;
  const CNPJ = `[0-9A-Z]{2}${SEP}[0-9A-Z]{3}${SEP}[0-9A-Z]{3}${SEP}[0-9A-Z]{4}${SEP}\\d{2}`;

  // Padrões embutidos; a validação extra (dígitos verificadores) filtra os candidatos.
  const PADROES = {
    cpf: [
      { re: new RegExp(`(?<!\\d|\\d[./-])${CPF}(?!\\d|[/-]\\d)`, 'g'), valida: cpfValido },
      { re: /(?<!\d|\d[ .-])\d([ .-])\d(?:\1\d){9}(?!\d|[ .-]\d)/g, valida: cpfValido },
    ],
    cnpj: [{ re: new RegExp(`(?<![0-9A-Z]|[0-9A-Z][./-])${CNPJ}(?![0-9A-Z]|[/-]\\d)`, 'gi'), valida: cnpjAceito }],
    card: [{ re: /(?<!\d|\d[.]|\d{4}[ -])(?:\d{4}([ -]?)\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?|3\d{3}[ -]?\d{6}[ -]?\d{4,5}|4\d{12})(?!\d|[ -]\d{4}|[.]\d)/g, valida: cartaoValido }],
    secret_key: SEGREDOS,
    private_key: [{ achar: acharPem }],
    jwt: [{ re: /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,8192}\.[A-Za-z0-9_-]{5,8192}\.[A-Za-z0-9_-]{5,}/g, exige: 'eyJ', alcance: 16400 }],
    email: [{ re: /[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,63}/g, exige: '@' }],
  };

  const BLOCO = 65536;
  const BLOCO_POLITICA = 4096; // padrão da política: cada passagem custa no máximo BLOCO_POLITICA × R.PASSOS_MAX
  const ALCANCE = 4096;

  function preparar(id, rotulo, p, extra) {
    if (p.achar) return Object.assign({ id, rotulo, achar: p.achar }, extra);
    return Object.assign(
      { id, rotulo, re: p.re, fixa: new RegExp(p.re.source, p.re.flags.replace('g', '') + 'y'), valida: p.valida || null, exige: p.exige || null, bloco: p.bloco || BLOCO, alcance: p.alcance || ALCANCE },
      extra,
    );
  }

  // Todos os segredos com o tipo de cada um, para a máscara da captura de conversa.
  const COMPILADOS_SEGREDO = ['private_key', 'jwt', 'secret_key'].flatMap((id) => PADROES[id].map((p) => preparar(id, ROTULOS[id], p, { kind: p.kind || id })));

  // Compila os classificadores ativos da política (já validada). Nunca usa eval: `RegExp` com flags conferidas e a
  // fonte que a análise devolve (repetição sem limite com teto).
  function compilar(cls) {
    const lista = [];
    const builtin = cls && Array.isArray(cls.builtin) ? cls.builtin : EMBUTIDOS;
    for (const id of builtin) for (const p of PADROES[id] || []) lista.push(preparar(id, ROTULOS[id], p));
    for (const c of (cls && cls.custom) || []) {
      const flags = c.flags || '';
      const a = R.analisar(c.pattern, flags);
      // eslint-disable-next-line no-control-regex
      const cru = /[^\x00-\x7f]|\\[ux]/.test(c.pattern); // padrão que procura caractere fora do ASCII: texto como veio
      lista.push(preparar(c.id, rotuloDe(c.label || c.id), { re: new RegExp(a.fonte, 'g' + flags), bloco: BLOCO_POLITICA, alcance: a.alcance }, { cru }));
    }
    for (const k of (cls && cls.keywords) || []) {
      const termos = k.terms.map((t) => normalizar(t).texto || t);
      const alternativas = termos.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
      lista.push(preparar(k.id, rotuloDe(k.id), { re: new RegExp(alternativas.join('|'), 'gi'), bloco: BLOCO_POLITICA, alcance: 256 }));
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

  // ---------------------------------------------------------------- varredura

  const TRECHOS_MAX = 100000;

  // Percorre o texto em blocos com sobreposição e cede (`yield`) entre eles: quem chama controla o tempo. Um
  // casamento que toca a sobreposição é relido no texto inteiro a partir do mesmo início, para não sair cortado.
  function* passos(texto, c, achados) {
    if (c.achar) {
      for (const [a, b] of c.achar(texto)) achados.push([a, b]);
      return;
    }
    if (c.exige && !texto.includes(c.exige)) return;
    const n = texto.length;
    let ini = 0;
    while (ini < n) {
      const corte = Math.min(n, ini + c.bloco);
      const fimJanela = Math.min(n, corte + c.alcance);
      const base = Math.max(0, ini - 8); // contexto para o olhar para trás e a fronteira de palavra
      const janela = base === 0 && fimJanela === n ? texto : texto.slice(base, fimJanela);
      let proximo = corte;
      c.re.lastIndex = ini - base;
      for (let m = c.re.exec(janela); m; m = c.re.exec(janela)) {
        const a = base + m.index;
        if (a >= corte) break;
        let b = a + m[0].length;
        if (fimJanela < n && b >= corte) {
          c.fixa.lastIndex = a;
          const r = c.fixa.exec(texto);
          b = r ? a + r[0].length : a;
        }
        if (b > a && (!c.valida || c.valida(texto.slice(a, b), texto, a))) {
          achados.push([a, b]);
          proximo = Math.max(proximo, b);
          if (b >= fimJanela) break;
          c.re.lastIndex = b - base;
        } else {
          c.re.lastIndex = a + 1 - base;
        }
      }
      ini = proximo;
      yield;
    }
  }

  // Varredura inteira. `coleta` (id → trechos) é preenchida aos poucos: se o prazo acaba, o que já saiu vale.
  function* varrer(texto, compilados, coleta) {
    if (!texto) return;
    const limpo = normalizar(texto);
    yield;
    for (const c of compilados) {
      const achados = [];
      const guardar = () => {
        if (!coleta.has(c.id)) coleta.set(c.id, []);
        const doId = coleta.get(c.id);
        for (const [a, b] of achados.splice(0)) {
          const t = { classifier: c.id, rotulo: c.rotulo, inicio: c.cru ? a : limpo.original(a), fim: c.cru ? b : limpo.original(b - 1) + 1 };
          if (c.kind) t.kind = c.kind;
          doId.push(t);
        }
        return doId.length;
      };
      for (const p of passos(c.cru ? texto : limpo.texto, c, achados)) {
        if (guardar() > TRECHOS_MAX) {
          coleta.incompleto = true;
          break;
        }
        yield p;
      }
      guardar();
    }
  }

  // Trechos [{classifier, rotulo, kind?, inicio, fim}] ordenados e sem sobreposição dentro do mesmo classificador.
  // `incompleto`: parte do texto não foi classificada; quem chama trata como `size`, nunca como limpo.
  function fechar(coleta, incompleto) {
    const trechos = [];
    for (const doId of coleta.values()) {
      doId.sort((a, b) => a.inicio - b.inicio || b.fim - a.fim);
      let ult = null;
      for (const t of doId) {
        if (ult && t.inicio < ult.fim) ult.fim = Math.max(ult.fim, t.fim);
        else {
          trechos.push(t);
          ult = t;
        }
      }
    }
    trechos.sort((a, b) => a.inicio - b.inicio || b.fim - a.fim);
    if (incompleto || coleta.incompleto) trechos.incompleto = true;
    return trechos;
  }

  const agora = () => (typeof performance !== 'undefined' ? performance.now() : Date.now());

  // De uma vez, com orçamento de tempo opcional (`prazoMs`).
  function detectar(texto, compilados, opcoes) {
    const ate = opcoes && opcoes.prazoMs ? agora() + opcoes.prazoMs : Infinity;
    const coleta = new Map();
    for (const _ of varrer(texto, compilados, coleta)) if (ate !== Infinity && agora() > ate) return fechar(coleta, true);
    return fechar(coleta, false);
  }

  // O mesmo, cedendo a vez à página a cada `fatiaMs` (arquivo grande).
  async function detectarEmFatias(texto, compilados, opcoes) {
    const { fatiaMs = 12, prazoMs = 20000, pausa = () => new Promise((r) => setTimeout(r, 0)) } = opcoes || {};
    const ate = agora() + prazoMs;
    const coleta = new Map();
    let inicio = agora();
    for (const _ of varrer(texto, compilados, coleta)) {
      if (agora() > ate) return fechar(coleta, true);
      if (agora() - inicio > fatiaMs) {
        await pausa();
        inicio = agora();
      }
    }
    return fechar(coleta, false);
  }

  // Contagem por classificador, o único resultado que sai no relatório.
  function contar(trechos) {
    const por = new Map();
    for (const t of trechos) por.set(t.classifier, (por.get(t.classifier) || 0) + 1);
    return [...por.entries()].map(([classifier, count]) => ({ classifier, count })).sort((a, b) => (a.classifier < b.classifier ? -1 : 1));
  }

  return { EMBUTIDOS, ROTULOS, SEGREDOS, COMPILADOS_SEGREDO, cpfValido, cnpjValido, cartaoValido, normalizar, compilar, detectar, detectarEmFatias, contar, rotuloDe };
});
