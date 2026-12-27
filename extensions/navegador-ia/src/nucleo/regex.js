// Subconjunto seguro de expressões regulares dos classificadores da política (contrato navegador-rede-dados §4.4).
//
// A RegExp do navegador retrocede e não é interrompível. Em vez de procurar formas ruins conhecidas, o padrão é lido
// por uma gramática pequena e o PIOR CASO de passos por posição inicial é calculado sobre a árvore; acima de
// `PASSOS_MAX`, a política é recusada. Repetição sem limite no meio do padrão roda com teto (`REPETICAO`; para grupo,
// o maior de `TETOS_GRUPO` que cabe na conta), e a conta usa esse teto. Fora do subconjunto (referência a grupo, grupo nomeado, olhar em volta com mais de um
// caractere, `\p{}`) também recusa: o que não dá para calcular não entra.
//
// `backend/openedr/browser_regex.py` é o mesmo algoritmo; os vetores de `testes/vetores/regex.json` valem nos dois
// lados. Puro, sem E/S.
(function (raiz, fabrica) {
  const m = fabrica();
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.regex = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const PASSOS_MAX = 10000; // passos por posição inicial
  const REPETICAO = 256; // teto de `*`, `+` e `{n,}` quando ainda há padrão depois
  const TETOS_GRUPO = [256, 64, 16]; // o mesmo, para grupo repetido
  const REPETICAO_MAX = 1000; // maior número aceito em `{n,m}`
  const TRABALHO_MAX = 20000; // nós visitados pela análise
  const PROFUNDIDADE_MAX = 16;

  class Inseguro extends Error {}
  const recusa = (motivo) => {
    throw new Inseguro(motivo);
  };

  // Conjunto de caracteres: 128 posições ASCII e uma (a 128) para "qualquer outro". Bits num BigInt.
  const OUTROS = 1n << 128n;
  const TUDO = (1n << 129n) - 1n;
  const bit = (c) => (c < 128 ? 1n << BigInt(c) : OUTROS);
  function faixa(a, b) {
    let s = b > 127 ? OUTROS : 0n;
    for (let c = a; c <= Math.min(b, 127); c++) s |= 1n << BigInt(c);
    return s;
  }
  const DIGITO = faixa(48, 57);
  const PALAVRA = DIGITO | faixa(65, 90) | faixa(97, 122) | bit(95);
  const ESPACO = faixa(9, 13) | bit(32) | OUTROS;
  const CLASSES = { d: DIGITO, w: PALAVRA, s: ESPACO, D: TUDO & ~DIGITO, W: TUDO & ~PALAVRA, S: TUDO & ~(faixa(9, 13) | bit(32)) };
  const PONTO = TUDO & ~(bit(10) | bit(13));
  const CONTROLE = { n: 10, r: 13, t: 9, f: 12, v: 11 };
  const SINTAXE = '^$\\.*+?()[]{}|/';

  function semCaixa(s) {
    let r = s;
    for (let i = 65; i <= 90; i++) {
      const par = (1n << BigInt(i)) | (1n << BigInt(i + 32));
      if (s & par) r |= par | OUTROS;
    }
    return r;
  }

  // Leitura do padrão. Devolve a árvore: {t: 'car', s} | {t: 'zero'} | {t: 'seq', itens} | {t: 'ou', ramos} |
  // {t: 'rep', no, min, max (-1 = sem limite), ini, fim, preguicosa}.
  function ler(padrao, flags) {
    const caixa = flags.includes('i');
    const tudo = flags.includes('s');
    let i = 0;
    let prof = 0;
    const conj = (s) => ({ t: 'car', s: caixa ? semCaixa(s) : s });
    const fim = () => i >= padrao.length;
    const codigo = () => {
      const c = padrao.charCodeAt(i);
      if (c >= 0xd800 && c <= 0xdfff) recusa('caractere fora do plano básico');
      return c;
    };
    const hex = (n) => {
      const h = padrao.slice(i, i + n);
      if (h.length !== n || !/^[0-9A-Fa-f]+$/.test(h)) recusa('escape inválido');
      i += n;
      const c = parseInt(h, 16);
      if (c >= 0xd800 && c <= 0xdfff) recusa('caractere fora do plano básico');
      return c;
    };
    // depois da `\`: {s} para classe, {c} para um caractere
    const escape = (naClasse) => {
      if (fim()) recusa('barra no fim do padrão');
      codigo();
      const ch = padrao[i++];
      if (CLASSES[ch] !== undefined && Object.prototype.hasOwnProperty.call(CLASSES, ch)) return { s: CLASSES[ch] };
      if (Object.prototype.hasOwnProperty.call(CONTROLE, ch)) return { c: CONTROLE[ch] };
      if (ch === 'x') return { c: hex(2) };
      if (ch === 'u') return { c: hex(4) };
      if (SINTAXE.includes(ch) || (naClasse && ch === '-')) return { c: ch.charCodeAt(0) };
      return recusa(`escape fora do subconjunto: \\${ch}`);
    };
    const classe = () => {
      const nega = padrao[i] === '^';
      if (nega) i++;
      let s = 0n;
      let itens = 0;
      for (;;) {
        if (fim()) recusa('classe sem fechamento');
        if (padrao[i] === ']') break;
        itens++;
        if (padrao[i] === '-') {
          if (itens !== 1 && padrao[i + 1] !== ']') recusa('hífen no meio da classe: escreva \\-');
          i++;
          s |= bit(45);
          continue;
        }
        if (padrao[i] === '[') recusa('colchete dentro da classe: escreva \\[');
        if ('&~|'.includes(padrao[i]) && padrao[i + 1] === padrao[i]) recusa('operador de conjunto na classe');
        let ini;
        if (padrao[i] === '\\') {
          i++;
          ini = escape(true);
        } else {
          ini = { c: codigo() };
          i++;
        }
        if (padrao[i] === '-' && padrao[i + 1] !== ']') {
          if (ini.s !== undefined) recusa('faixa com classe');
          i++;
          if (fim() || padrao[i] === '-') recusa('faixa inválida');
          if (padrao[i] === '[') recusa('colchete dentro da classe: escreva \\[');
          let ate;
          if (padrao[i] === '\\') {
            i++;
            ate = escape(true);
          } else {
            ate = { c: codigo() };
            i++;
          }
          if (ate.s !== undefined || ate.c < ini.c) recusa('faixa inválida');
          s |= faixa(ini.c, ate.c);
        } else {
          s |= ini.s !== undefined ? ini.s : bit(ini.c);
        }
      }
      if (itens === 0) recusa('classe vazia');
      i++;
      if (caixa) s = semCaixa(s);
      return nega ? (TUDO & ~s) | OUTROS : s;
    };
    const quantificador = () => {
      const c = padrao[i];
      let min;
      let max;
      const ini = i;
      if (c === '*') [min, max] = [0, -1];
      else if (c === '+') [min, max] = [1, -1];
      else if (c === '?') [min, max] = [0, 1];
      else if (c === '{') {
        const m = /^\{([0-9]{1,4})(,([0-9]{0,4}))?\}/.exec(padrao.slice(i, i + 12));
        if (!m) recusa('chave fora de repetição: escreva \\{');
        min = Number(m[1]);
        max = m[2] === undefined ? min : m[3] === '' ? -1 : Number(m[3]);
        if (min > REPETICAO_MAX || max > REPETICAO_MAX) recusa(`repetição acima de ${REPETICAO_MAX}`);
        if (max !== -1 && max < min) recusa('repetição invertida');
        if (max === 0) recusa('repetição vazia');
        i += m[0].length - 1;
      } else return null;
      i++;
      const fimQ = i;
      const preguicosa = padrao[i] === '?';
      if (preguicosa) i++;
      if (!fim() && '*+?{'.includes(padrao[i])) recusa('quantificador sobre quantificador');
      return { min, max, ini, fim: fimQ, preguicosa };
    };
    const atomo = () => {
      const c = padrao[i];
      if (c === '(') {
        if (++prof > PROFUNDIDADE_MAX) recusa('grupos demais, um dentro do outro');
        i++;
        let olhar = false;
        if (padrao[i] === '?') {
          const ab = /^\?(?::|=|!|<=|<!)/.exec(padrao.slice(i, i + 3));
          if (!ab) recusa('grupo fora do subconjunto');
          olhar = ab[0] !== '?:';
          i += ab[0].length;
        }
        const no = alternativas();
        if (padrao[i] !== ')') recusa('grupo sem fechamento');
        i++;
        prof--;
        if (!olhar) return no;
        if (no.t !== 'car') recusa('olhar em volta com mais de um caractere');
        return { t: 'zero' };
      }
      if (c === '[') {
        i++;
        return { t: 'car', s: classe() };
      }
      if (c === '\\') {
        i++;
        if (padrao[i] === 'b' || padrao[i] === 'B') {
          i++;
          return { t: 'zero' };
        }
        const e = escape(false);
        return conj(e.s !== undefined ? e.s : bit(e.c));
      }
      if (c === '.') {
        i++;
        return { t: 'car', s: tudo ? TUDO : PONTO };
      }
      if (c === '^' || c === '$') {
        i++;
        return { t: 'zero' };
      }
      if ('*+?'.includes(c)) recusa('quantificador sem o que repetir');
      if ('{}]'.includes(c)) recusa(`caractere solto: escreva \\${c}`);
      const cod = codigo();
      i++;
      return conj(bit(cod));
    };
    function sequencia() {
      const itens = [];
      while (!fim() && padrao[i] !== '|' && padrao[i] !== ')') {
        const no = atomo();
        const q = fim() ? null : quantificador();
        if (q) {
          if (no.t === 'zero') recusa('quantificador sobre âncora');
          itens.push(Object.assign({ t: 'rep', no }, q));
        } else itens.push(no);
      }
      return itens.length === 1 ? itens[0] : { t: 'seq', itens };
    }
    function alternativas() {
      const ramos = [sequencia()];
      while (padrao[i] === '|') {
        i++;
        ramos.push(sequencia());
      }
      return ramos.length === 1 ? ramos[0] : { t: 'ou', ramos };
    }
    const arvore = alternativas();
    if (!fim()) recusa('parêntese sobrando');
    return arvore;
  }

  // Pode casar com o texto vazio?
  function vazio(no) {
    if (no.t === 'car') return false;
    if (no.t === 'zero') return true;
    if (no.t === 'seq') return no.itens.every(vazio);
    if (no.t === 'ou') return no.ramos.some(vazio);
    return no.min === 0 || vazio(no.no);
  }

  // Pior caso de `no` seguido da continuação `k`, da direita para a esquerda. Estado {f, s, q, p, n}:
  //   f: passos até falhar; s: passos perdidos até casar (o texto consumido por um casamento conta uma vez só, porque
  //   a busca continua depois dele); q: passos para falhar quando o próximo caractere não serve; p: conjunto dos
  //   primeiros caracteres; n: sempre casa (o fim do padrão ou só partes opcionais até ele).
  // Uma repetição cujo conjunto não cruza com o que vem depois não tem ambiguidade: cada caractere devolvido falha em
  // `q`. Cruzando, cada devolução repete a continuação inteira, e a conta multiplica.
  const FIM = { f: 0, s: 0, q: 0, p: 0n, n: true };

  function analisar(padrao, flags) {
    const arvore = ler(padrao, flags || '');
    if (vazio(arvore)) recusa('casa com texto vazio');
    let erro = null;
    for (const teto of TETOS_GRUPO) {
      try {
        return calcular(padrao, arvore, teto);
      } catch (e) {
        if (!(e instanceof Inseguro)) throw e;
        erro = e;
      }
    }
    throw erro;
  }

  function calcular(padrao, arvore, tetoGrupo) {
    const tetos = new Map(); // posição do quantificador sem limite -> substituto com teto
    let trabalho = 0;
    const conferir = (e) => {
      if (e.f > PASSOS_MAX || e.s > PASSOS_MAX) recusa('retrocesso demais: o padrão pode travar a página');
      return e;
    };
    // `a` e, se falhar, `b`
    const ou = (a, b) => ({
      f: a.n || b.n ? 0 : (a.p & b.p) === 0n ? Math.max(a.f + b.q, a.q + b.f) : a.f + b.f,
      s: a.n ? a.s : Math.max(a.s, a.f + b.s),
      q: a.n || b.n ? 0 : a.q + b.q,
      p: a.p | b.p,
      n: a.n || b.n,
    });
    function custo(no, k) {
      if (++trabalho > TRABALHO_MAX) recusa('padrão complexo demais');
      return conferir(passo(no, k));
    }
    function passo(no, k) {
      if (no.t === 'car') return { f: 1 + k.f, s: 1 + k.s, q: 1, p: no.s, n: false };
      if (no.t === 'zero') return { f: 1 + k.f, s: 1 + k.s, q: 1 + k.q, p: k.p, n: false };
      if (no.t === 'seq') return no.itens.reduceRight((r, x) => custo(x, r), k);
      if (no.t === 'ou') return no.ramos.map((r) => custo(r, k)).reduceRight((dir, esq) => ou(esq, dir));
      const { min, max } = no;
      if (no.no.t === 'car') {
        const p = min === 0 ? no.no.s | k.p : no.no.s;
        const q = 1 + (min === 0 ? k.q : 0);
        if (k.n) return { f: min === 0 ? 0 : min, s: 1 + k.s, q: min === 0 ? 0 : q, p, n: min === 0 };
        const teto = max === -1 ? Math.max(min, REPETICAO) : max;
        if (max === -1) limitar(no, teto);
        const voltas = teto - min + 1;
        if ((no.no.s & k.p) === 0n) return { f: teto + voltas * k.q + k.f, s: teto + voltas * k.q + k.s, q, p, n: false };
        return { f: teto + voltas * k.f, s: teto + (voltas - 1) * k.f + k.s, q, p, n: false };
      }
      if (vazio(no.no)) recusa('repetição de um grupo que pode ser vazio');
      if (max === -1 && k.n) {
        // depois do mínimo a repetição só pode terminar em casamento: uma volta basta para a conta
        let r = { f: 0, s: 1 + k.s, q: 0, p: k.p, n: true };
        const volta = custo(no.no, r);
        r = { f: 0, s: Math.max(volta.s, volta.f + k.s), q: 0, p: volta.p | k.p, n: true };
        for (let v = 0; v < min; v++) r = custo(no.no, r);
        return r;
      }
      const teto = max === -1 ? Math.max(min, tetoGrupo) : max;
      if (max === -1) limitar(no, teto);
      let r = k;
      for (let v = teto; v > 0; v--) {
        const volta = custo(no.no, r);
        r = v > min ? conferir(no.preguicosa ? ou(k, volta) : ou(volta, k)) : volta;
      }
      return r;
    }
    function limitar(no, teto) {
      tetos.set(no.ini, { fim: no.fim, teto: `{${no.min},${teto}}` });
    }
    const total = custo(arvore, FIM);
    let fonte = '';
    let pos = 0;
    for (const [ini, t] of [...tetos.entries()].sort((a, b) => a[0] - b[0])) {
      fonte += padrao.slice(pos, ini) + t.teto;
      pos = t.fim;
    }
    return { passos: Math.max(total.f, total.s), fonte: fonte + padrao.slice(pos), alcance: Math.min(alcance(arvore, tetoGrupo), 65536) };
  }

  // Maior texto que as partes com limite cobrem (a cauda sem limite é relida no texto inteiro).
  function alcance(no, tetoGrupo) {
    if (no.t === 'car' || no.t === 'zero') return 1;
    if (no.t === 'seq') return no.itens.reduce((n, x) => n + alcance(x, tetoGrupo), 0);
    if (no.t === 'ou') return Math.max(...no.ramos.map((x) => alcance(x, tetoGrupo)));
    const teto = no.no.t === 'car' ? REPETICAO : tetoGrupo;
    return alcance(no.no, tetoGrupo) * (no.max === -1 ? Math.max(no.min, teto) : no.max);
  }

  // null quando o padrão é aceito; senão, o motivo.
  function motivoInseguro(padrao, flags) {
    try {
      analisar(padrao, flags);
      return null;
    } catch (e) {
      if (e instanceof Inseguro) return e.message;
      throw e;
    }
  }

  return { PASSOS_MAX, REPETICAO, Inseguro, analisar, motivoInseguro };
});
