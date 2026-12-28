// Captura de conteúdo das conversas com IA (contrato da plataforma docs/features/investigacao-conversas-ia.md §1.2 e
// §5). Puro, sem E/S. Duas metades:
//
// - `preparar` (síncrona, no content script): mascara SEMPRE os segredos (chaves de nuvem, tokens de API, JWT, chave
//   privada PEM, senha em URL e em atribuição, string de conexão) e conta o que mascarou. O texto com o segredo nunca
//   sai do content script: ao service worker vai só o texto já mascarado.
// - `montarEvento` (assíncrona, no service worker): decide o modo efetivo da conta, corta em `maxContentBytes` bytes
//   UTF-8 sem quebrar caractere, calcula `contentSha256` (do texto mascarado ANTES do corte) e o `id` determinístico
//   `sha256("extension|<session>|<turn>|<seq>|<role>")`, e monta o evento `kind: "conversation"`. No modo
//   `metadata`, o evento vai sem `content`; no `off`, não há evento.
(function (raiz, fabrica) {
  const dep = typeof require === 'function' ? require('./classificadores.js') : raiz.OEDR.classificadores;
  const m = fabrica(dep);
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.conversa = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (cls) {
  'use strict';

  const MODOS = ['off', 'metadata', 'full'];
  const rankModo = (m) => MODOS.indexOf(m);
  const TETO_BYTES = 65536;
  const PADRAO_BYTES = 16384;
  const HEX64 = /^[0-9a-f]{64}$/;

  // Segredos mascarados sempre, qualquer que seja a política de dados da 4A: a mesma lista da decisão
  // (classificadores.js), aqui com o tipo de cada um. A ordem importa nos empates: o trecho que começa antes e é maior
  // vence (os sobrepostos viram um só).
  // Troca cada segredo por `[SEGREDO-<tipo>]` (idempotente: o rótulo não casa com nenhum padrão). Devolve o texto mascarado e as contagens por tipo (ordenadas).
  function mascararSegredos(texto) {
    const s = String(texto == null ? '' : texto);
    const fundidos = [];
    for (const t of cls.detectar(s, cls.COMPILADOS_SEGREDO)) {
      const ult = fundidos[fundidos.length - 1];
      if (ult && t.inicio < ult.fim) ult.fim = Math.max(ult.fim, t.fim);
      else fundidos.push({ kind: t.kind, inicio: t.inicio, fim: t.fim });
    }
    let saida = '';
    let pos = 0;
    const por = new Map();
    for (const t of fundidos) {
      saida += s.slice(pos, t.inicio) + '[SEGREDO-' + t.kind + ']';
      pos = t.fim;
      por.set(t.kind, (por.get(t.kind) || 0) + 1);
    }
    const redactions = [...por.entries()].map(([kind, count]) => ({ kind, count })).sort((a, b) => (a.kind < b.kind ? -1 : 1));
    return { texto: saida + s.slice(pos), redactions };
  }

  function bytesUtf8(s) {
    let n = 0;
    for (const ch of String(s)) {
      const c = ch.codePointAt(0);
      n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    }
    return n;
  }

  // Corta em `max` bytes UTF-8 sem partir um caractere (nem um par substituto).
  function cortarUtf8(texto, max) {
    let n = 0;
    let i = 0;
    for (const ch of texto) {
      const c = ch.codePointAt(0);
      const b = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
      if (n + b > max) return { texto: texto.slice(0, i), truncated: true };
      n += b;
      i += ch.length;
    }
    return { texto, truncated: false };
  }

  async function sha256Hex(texto) {
    const dados = new TextEncoder().encode(String(texto));
    const h = await globalThis.crypto.subtle.digest('SHA-256', dados);
    return [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  // Modo efetivo: sem a seção, nada (política da 4A); senão o mais restritivo entre o modo e a entrada da conta
  // (sha256 do e-mail corporativo em minúsculas). Há exclusão por usuário e a extensão não sabe de quem é a conta: só
  // metadado, porque pode ser a de alguém excluído (mesma regra de `for_extension`, na plataforma).
  function modoEfetivo(captura, emailSha256) {
    if (!captura) return 'off';
    let modo = captura.mode;
    if (!Array.isArray(captura.accounts) || captura.accounts.length === 0) return modo;
    const e = emailSha256 ? captura.accounts.find((a) => a.sha256 === emailSha256) : { mode: 'metadata' };
    if (e && rankModo(e.mode) < rankModo(modo)) modo = e.mode;
    return modo;
  }

  // O que a plataforma recusa num texto: caractere de controle (menos tabulação e quebras) e metade solta de um par.
  function limpar(texto) {
    // eslint-disable-next-line no-control-regex
    const s = String(texto == null ? '' : texto).replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '');
    return s.toWellFormed ? s.toWellFormed() : s.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, '\ufffd');
  }

  // Síncrona (content script): o que sai do content script para o service worker.
  function preparar(texto) {
    const original = String(texto == null ? '' : texto);
    const m = mascararSegredos(limpar(original));
    return { mascarado: m.texto, redactions: m.redactions, contentLenOriginal: bytesUtf8(original) };
  }

  // Assíncrona (service worker). `p`: {captura, emailSha256, session, turn, seq, role, at, app, host, account,
  // mascarado, redactions, contentLenOriginal, stream, droppedBefore}. Devolve o evento ou null (modo `off`).
  async function montarEvento(p) {
    const modo = modoEfetivo(p.captura, p.emailSha256 || null);
    if (modo === 'off') return null;
    // segunda passada: o que chegar aqui sem máscara é mascarado de novo (o hash é do texto final)
    const segunda = mascararSegredos(limpar(p.mascarado));
    const mascarado = segunda.texto;
    const por = new Map((p.redactions || []).map((r) => [r.kind, r.count]));
    for (const r of segunda.redactions) por.set(r.kind, (por.get(r.kind) || 0) + r.count);
    const redactions = [...por.entries()].map(([kind, count]) => ({ kind, count })).sort((a, b) => (a.kind < b.kind ? -1 : 1));
    const max = Math.min(TETO_BYTES, (p.captura && p.captura.maxContentBytes) || PADRAO_BYTES);
    const corte = cortarUtf8(mascarado, max);
    const evento = {
      kind: 'conversation',
      id: await sha256Hex(`extension|${p.session}|${p.turn}|${p.seq}|${p.role}`),
      at: p.at,
      app: { id: p.app.id, category: p.app.category || null },
      host: p.host,
      account: p.account,
      session: p.session,
      turn: p.turn,
      seq: p.seq,
      role: p.role,
      capture: modo,
    };
    if (modo === 'full') evento.content = corte.texto;
    evento.contentLenOriginal = p.contentLenOriginal;
    evento.contentSha256 = await sha256Hex(mascarado);
    evento.truncated = corte.truncated;
    evento.redactions = redactions;
    evento.stream = p.stream || 'complete';
    evento.captureRev = p.captura.rev;
    evento.droppedBefore = p.droppedBefore | 0;
    return evento;
  }

  return { MODOS, TETO_BYTES, PADRAO_BYTES, HEX64, mascararSegredos, bytesUtf8, cortarUtf8, sha256Hex, modoEfetivo, preparar, montarEvento };
});
