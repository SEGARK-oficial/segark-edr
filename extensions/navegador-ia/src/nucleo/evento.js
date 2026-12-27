// Evento à plataforma (contrato navegador-rede-dados §7): lista permitida de campos e valores. O service worker
// passa TODO evento vindo do content script por aqui; campo fora da lista some, valor fora da enumeração recusa o
// evento. Medida de arquivo fora da faixa é ajustada, não recusa: perder o evento seria pior. Nas decisões, texto livre (conteúdo, nome de arquivo, caminho da URL, e-mail) não tem onde entrar. O único
// texto que sai é o `content` do evento `conversation` (contrato da plataforma investigacao-conversas-ia §1.2), só no
// modo `full` da política, já com os segredos mascarados e cortado no limite. Puro.
(function (raiz, fabrica) {
  const m = fabrica();
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.evento = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const SCHEMA = 'openedr.browser-data-event/v1';
  const DECISOES = ['allow', 'report', 'warn', 'mask', 'block'];
  const EFETIVAS = ['allow', 'report', 'warn_confirmed', 'warn_cancelled', 'mask', 'block', 'would_warn', 'would_mask', 'would_block'];
  const MOTIVOS = ['rule', 'default_detected', 'default_clean', 'unsupported', 'app_blocked', 'stream_report_only'];
  const ACOES = ['type', 'paste', 'submit', 'attach', 'response_stream', 'navigate'];
  const SEM_SUPORTE = ['format', 'size', 'language', 'stream'];
  const ESTADOS = ['covered', 'audit_only', 'mode_off', 'unmanaged_profile', 'policy_stale', 'policy_invalid', 'unsupported_browser'];
  const TOKEN = /^[A-Za-z0-9_.:-]{1,64}$/;
  const HOST = /^[a-z0-9.-]{1,253}$/;
  const CATEGORIA = /^ai_[a-z0-9_]{1,60}$/;
  const MIME = /^[a-z]{1,32}\/[a-z0-9.+-]{1,64}$/;
  const DETECCOES_MAX = 100000;
  const BYTES_MAX = Number.MAX_SAFE_INTEGER;

  function inteiroNaoNeg(v, max) {
    return Number.isInteger(v) && v >= 0 && v <= max;
  }

  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  const HEX64 = /^[0-9a-f]{64}$/;

  function bytesUtf8(s) {
    let n = 0;
    for (const ch of String(s)) {
      const c = ch.codePointAt(0);
      n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    }
    return n;
  }

  function appHostConta(e) {
    const app = e.app || {};
    if (typeof app.id !== 'string' || !TOKEN.test(app.id)) return null;
    if (app.category !== null && app.category !== undefined && (typeof app.category !== 'string' || !CATEGORIA.test(app.category))) return null;
    if (typeof e.host !== 'string' || !HOST.test(e.host)) return null;
    const conta = e.account || {};
    if (!['corporate', 'personal', 'unknown'].includes(conta.kind)) return null;
    const account = { kind: conta.kind };
    if (conta.kind === 'corporate') {
      if (typeof conta.domain !== 'string' || !HOST.test(conta.domain)) return null;
      account.domain = conta.domain;
    }
    return { app: { id: app.id, category: app.category || null }, host: e.host, account };
  }

  // Evento de conversa (contrato da plataforma investigacao-conversas-ia §1.2). O conteúdo só existe no modo
  // `content`, já mascarado e cortado (nucleo/conversa.js); no `metadata`, um `content` presente recusa o evento.
  function sanearConversa(e) {
    if (typeof e.id !== 'string' || !HEX64.test(e.id)) return null;
    if (!inteiroNaoNeg(e.at, 8.64e15)) return null;
    const base = appHostConta(e);
    if (!base) return null;
    if (typeof e.session !== 'string' || !UUID.test(e.session)) return null;
    if (typeof e.turn !== 'string' || !UUID.test(e.turn)) return null;
    if (!inteiroNaoNeg(e.seq, 1e9)) return null;
    if (!['user', 'assistant'].includes(e.role)) return null;
    if (!['full', 'metadata'].includes(e.capture)) return null;
    if (e.capture === 'full') {
      if (typeof e.content !== 'string' || bytesUtf8(e.content) > 65536) return null;
    } else if (e.content !== undefined) {
      return null;
    }
    if (!inteiroNaoNeg(e.contentLenOriginal, 1 << 30)) return null;
    if (typeof e.contentSha256 !== 'string' || !HEX64.test(e.contentSha256)) return null;
    if (typeof e.truncated !== 'boolean') return null;
    const redactions = [];
    if (!Array.isArray(e.redactions) || e.redactions.length > 32) return null;
    for (const r of e.redactions) {
      if (!r || typeof r.kind !== 'string' || !TOKEN.test(r.kind) || !inteiroNaoNeg(r.count, 1e6)) return null;
      redactions.push({ kind: r.kind, count: r.count });
    }
    if (!['complete', 'partial', 'unobserved'].includes(e.stream)) return null;
    if (typeof e.captureRev !== 'string' || !TOKEN.test(e.captureRev)) return null;
    if (!inteiroNaoNeg(e.droppedBefore, 1e9)) return null;
    const saida = { kind: 'conversation', id: e.id, at: e.at, app: base.app, host: base.host, account: base.account, session: e.session, turn: e.turn, seq: e.seq, role: e.role, capture: e.capture };
    if (e.capture === 'full') saida.content = e.content;
    return Object.assign(saida, {
      contentLenOriginal: e.contentLenOriginal,
      contentSha256: e.contentSha256,
      truncated: e.truncated,
      redactions,
      stream: e.stream,
      captureRev: e.captureRev,
      droppedBefore: e.droppedBefore,
    });
  }

  // Devolve o evento limpo ou null (recusado).
  function sanear(e) {
    if (!e || typeof e !== 'object') return null;
    if (e.kind === 'conversation') return sanearConversa(e);
    if (e.kind !== 'decision') return null;
    if (!inteiroNaoNeg(e.at, 8.64e15)) return null;
    if (typeof e.id !== 'string' || !/^[0-9a-f-]{36}$/.test(e.id)) return null;
    const base = appHostConta(e);
    if (!base) return null;
    if (!['input', 'output'].includes(e.direction)) return null;
    if (!ACOES.includes(e.action)) return null;
    if (!DECISOES.includes(e.decision) || !EFETIVAS.includes(e.effective) || !MOTIVOS.includes(e.reason)) return null;
    if (e.ruleId !== null && (typeof e.ruleId !== 'string' || !TOKEN.test(e.ruleId))) return null;
    const detections = [];
    for (const d of Array.isArray(e.detections) ? e.detections.slice(0, 64) : []) {
      if (!d || typeof d.classifier !== 'string' || !TOKEN.test(d.classifier) || !inteiroNaoNeg(d.count, BYTES_MAX)) return null;
      detections.push({ classifier: d.classifier, count: Math.min(d.count, DETECCOES_MAX) });
    }
    if (!inteiroNaoNeg(e.bytes, BYTES_MAX)) return null;
    let file = null;
    if (e.file) {
      const f = e.file;
      if (!inteiroNaoNeg(f.bytes, BYTES_MAX)) return null;
      const mime = String(f.mime || '').toLowerCase().split(';')[0].trim();
      file = { ext: /^[a-z0-9]{1,16}$/.test(f.ext) ? f.ext : '', mime: MIME.test(mime) ? mime : '', bytes: f.bytes };
    }
    if (e.unsupported !== null && !SEM_SUPORTE.includes(e.unsupported)) return null;
    return {
      kind: 'decision',
      id: e.id,
      at: e.at,
      app: base.app,
      host: base.host,
      account: base.account,
      direction: e.direction,
      action: e.action,
      decision: e.decision,
      effective: e.effective,
      ruleId: e.ruleId,
      reason: e.reason,
      detections,
      bytes: e.bytes,
      file,
      unsupported: e.unsupported,
    };
  }

  // `extra`: {motivo, intervaloS, desde}. `motivo` é só o caminho do campo recusado; `desde` é quando a última
  // política válida entrou em vigor (só em `policy_stale`).
  function batimento(at, estado, catalogRev, permitidos, extra) {
    const b = { kind: 'heartbeat', at, state: ESTADOS.includes(estado) ? estado : 'policy_invalid', catalogRev, counts: { allow: permitidos | 0 } };
    const x = extra || {};
    if (x.motivo) b.reason = String(x.motivo).slice(0, 128);
    if (x.intervaloS) b.heartbeatS = x.intervaloS;
    if (estado === 'policy_stale' && x.desde) b.policySince = x.desde;
    return b;
  }

  function lote(meta, eventos) {
    return {
      schema: SCHEMA,
      orgId: meta.orgId,
      deviceRef: meta.deviceRef || null,
      installId: meta.installId,
      extension: { id: meta.extensionId, version: meta.extensionVersion },
      browser: { name: meta.browserName, version: meta.browserVersion, managed: !!meta.managed },
      policyRev: meta.policyRev || null,
      mode: meta.mode || null,
      dropped: meta.dropped | 0,
      events: eventos,
    };
  }

  return { SCHEMA, EFETIVAS, ESTADOS, sanear, sanearConversa, batimento, lote };
});
