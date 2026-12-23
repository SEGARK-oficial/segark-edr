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

  // Segredos mascarados sempre, qualquer que seja a política de dados da 4A. A ordem importa nos empates: o trecho que
  // começa antes e é maior vence (os sobrepostos viram um só). Os da 4A (`private_key`, `jwt`) vêm de
  // classificadores.js; os demais são mais específicos que o `secret_key` da 4A, para o tipo sair certo.
  const PROPRIOS = [
    { kind: 'connection_string', re: /\b(?:Server|Data Source|Host|Endpoint|DefaultEndpointsProtocol|AccountName)=[^;\r\n]*;(?:[^;\r\n]*;)*?\s*(?:Password|Pwd|AccountKey|SharedAccessKey)=[^;\r\n]+;?/gi },
    { kind: 'password_url', re: /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{1,128}:[^\s@/]{1,256}@/gi },
    { kind: 'aws_key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
    { kind: 'aws_secret', re: /\baws_secret_access_key\s*[=:]\s*["']?[A-Za-z0-9/+=]{40}\b/gi },
    { kind: 'google_api_key', re: /\bAIza[0-9A-Za-z_-]{35}/g },
    { kind: 'github_token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})/g },
    { kind: 'slack_token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g },
    { kind: 'api_key', re: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}/g },
    { kind: 'password_assignment', re: /\b(?:senha|password|passwd|pwd|secret|segredo|token|api[_-]?key|client[_-]?secret)\s*[=:]\s*["']?[^\s"',;]{6,}/gi },
  ];
  const DA_4A = cls.compilar({ builtin: ['private_key', 'jwt'] }).map((c) => ({ kind: c.id, re: c.re, valida: c.valida }));
  const SEGREDOS = DA_4A.concat(PROPRIOS);

  function trechosDeSegredo(texto) {
    const trechos = [];
    if (!texto) return trechos;
    for (const s of SEGREDOS) {
      s.re.lastIndex = 0;
      let m;
      let guarda = 0;
      while ((m = s.re.exec(texto)) !== null) {
        if (m[0].length === 0) {
          s.re.lastIndex++;
          continue;
        }
        if (!s.valida || s.valida(m[0])) trechos.push({ kind: s.kind, inicio: m.index, fim: m.index + m[0].length });
        if (++guarda > 10000) break;
      }
    }
    trechos.sort((a, b) => a.inicio - b.inicio || b.fim - a.fim);
    return trechos;
  }

  // Troca cada segredo por `[SEGREDO-<tipo>]` (idempotente: o rótulo não casa com nenhum padrão). Devolve o texto mascarado e as contagens por tipo (ordenadas).
  function mascararSegredos(texto) {
    const s = String(texto == null ? '' : texto);
    const fundidos = [];
    for (const t of trechosDeSegredo(s)) {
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
  // (sha256 do e-mail corporativo em minúsculas), quando a extensão conhece o e-mail.
  function modoEfetivo(captura, emailSha256) {
    if (!captura) return 'off';
    let modo = captura.mode;
    if (emailSha256 && Array.isArray(captura.accounts)) {
      const e = captura.accounts.find((a) => a.sha256 === emailSha256);
      if (e && rankModo(e.mode) < rankModo(modo)) modo = e.mode;
    }
    return modo;
  }

  // Síncrona (content script): o que sai do content script para o service worker.
  function preparar(texto) {
    const original = String(texto == null ? '' : texto);
    const m = mascararSegredos(original);
    return { mascarado: m.texto, redactions: m.redactions, contentLenOriginal: bytesUtf8(original) };
  }

  // Assíncrona (service worker). `p`: {captura, emailSha256, session, turn, seq, role, at, app, host, account,
  // mascarado, redactions, contentLenOriginal, stream, droppedBefore}. Devolve o evento ou null (modo `off`).
  async function montarEvento(p) {
    const modo = modoEfetivo(p.captura, p.emailSha256 || null);
    if (modo === 'off') return null;
    // segunda passada: o que chegar aqui sem máscara é mascarado de novo (o hash é do texto final)
    const segunda = mascararSegredos(p.mascarado);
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

  return { MODOS, TETO_BYTES, PADRAO_BYTES, HEX64, SEGREDOS, mascararSegredos, bytesUtf8, cortarUtf8, sha256Hex, modoEfetivo, preparar, montarEvento };
});
