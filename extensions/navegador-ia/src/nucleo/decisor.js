// Decisão (contrato navegador-rede-dados §3), identificação do app e da conta (§1) e casos sem suporte (§5). Puro.
(function (raiz, fabrica) {
  const m = fabrica();
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.decisor = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  // Ordem de restrição: allow < report < warn < mask < block.
  const ORDEM = ['allow', 'report', 'warn', 'mask', 'block'];
  const rank = (d) => ORDEM.indexOf(d);
  const maisRestritiva = (a, b) => (rank(a) >= rank(b) ? a : b);
  const PESOS = { classifiers: 8, apps: 4, account: 2, actions: 1, direction: 1 };
  const FORMATOS_TEXTO = ['txt', 'csv', 'json', 'md', 'log'];

  function casaHost(host, alvo) {
    return host === alvo || host.endsWith('.' + alvo);
  }

  // App do host: a política (`apps.custom`) primeiro, depois o catálogo. Fora dos dois: `unknown`.
  function appDoHost(host, catalogo, custom) {
    const h = String(host || '').toLowerCase();
    for (const a of custom || []) if (a.hosts.some((x) => casaHost(h, x))) return { id: a.id, category: a.category || 'ai_chat', app: a };
    for (const a of (catalogo && catalogo.apps) || []) if (a.hosts.some((x) => casaHost(h, x))) return { id: a.id, category: a.category, app: a };
    return { id: 'unknown', category: null, app: null };
  }

  const EMAIL = /[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})/;

  // Conta pelo texto do elemento do seletor. Só o domínio corporativo sai (§1); `personal` e `unknown`, só o tipo.
  function contaDoTexto(textoConta, corporateDomains) {
    if (!textoConta) return { kind: 'unknown' };
    const m = EMAIL.exec(String(textoConta));
    if (!m) return { kind: 'unknown' };
    const dom = m[1].toLowerCase();
    const corp = (corporateDomains || []).find((d) => casaHost(dom, d));
    return corp ? { kind: 'corporate', domain: corp } : { kind: 'personal' };
  }

  function bytesUtf8(s) {
    let n = 0;
    for (const ch of String(s)) {
      const c = ch.codePointAt(0);
      n += c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    }
    return n;
  }

  // Idioma sem suporte: mais de 30% das letras fora do alfabeto latino (com pelo menos 20 letras).
  function idiomaSemSuporte(texto) {
    const letras = String(texto).match(/\p{L}/gu) || [];
    if (letras.length < 20) return false;
    const latinas = String(texto).match(/\p{Script=Latin}/gu) || [];
    return (letras.length - latinas.length) / letras.length > 0.3;
  }

  // Caso sem suporte de um texto: `size` > `language` > null.
  function suporteTexto(texto, limits) {
    if (bytesUtf8(texto) > limits.maxTextBytes) return 'size';
    if (idiomaSemSuporte(texto)) return 'language';
    return null;
  }

  function extensaoDe(nome) {
    const m = /\.([A-Za-z0-9]{1,10})$/.exec(String(nome || ''));
    return m ? m[1].toLowerCase() : '';
  }

  // Caso sem suporte de um arquivo: `format` > `size` > null.
  function suporteArquivo(nome, tamanho, limits) {
    if (!FORMATOS_TEXTO.includes(extensaoDe(nome))) return 'format';
    if (tamanho > limits.maxFileBytes) return 'size';
    return null;
  }

  function especificidade(r) {
    let s = 0;
    for (const k of Object.keys(PESOS)) if (r[k] !== undefined) s += PESOS[k];
    return s;
  }

  function casa(r, ctx) {
    if (r.apps && !r.apps.includes(ctx.app)) return false;
    if (r.account && !r.account.includes(ctx.account)) return false;
    if (r.direction && r.direction !== ctx.direction) return false;
    if (r.actions && !r.actions.includes(ctx.action)) return false;
    if (r.classifiers && !ctx.classifiers.some((c) => r.classifiers.includes(c))) return false;
    return true;
  }

  // ctx: {app, account, direction, action, classifiers: [ids detectados], unsupported: null|format|size|language,
  //       maskable: bool (anexo de texto mascarável)}.
  // Devolve null com `mode = off` (nada interceptado) ou {decision, effective, ruleId, reason, unsupported, message, rule}.
  // `effective` aqui é o PLANO para a página: `warn` (reter e perguntar) é resolvido depois em
  // `warn_confirmed`/`warn_cancelled`.
  function decidir(politica, ctx) {
    if (!politica || politica.mode === 'off') return null;
    let melhor = null;
    let melhorSpec = -1;
    for (const r of politica.rules) {
      if (!casa(r, ctx)) continue;
      const s = especificidade(r);
      if (s > melhorSpec || (s === melhorSpec && rank(r.decision) > rank(melhor.decision))) {
        melhor = r;
        melhorSpec = s;
      }
    }
    let decision;
    let reason;
    let ruleId = null;
    let unsupported = ctx.unsupported || null;
    if (melhor) {
      decision = melhor.decision;
      reason = 'rule';
      ruleId = melhor.id;
    } else if (ctx.classifiers.length > 0) {
      decision = politica.defaults.detected;
      reason = 'default_detected';
    } else {
      decision = politica.defaults.clean;
      reason = 'default_clean';
    }
    if (unsupported) {
      const u = politica.unsupported[unsupported];
      if (rank(u) > rank(decision)) {
        decision = u;
        reason = 'unsupported';
      }
    }
    // anexo que não dá para mascarar (formato sem suporte): vale `unsupported.format`
    if (ctx.action === 'attach' && decision === 'mask' && !ctx.maskable) {
      unsupported = unsupported || 'format';
      decision = politica.unsupported.format;
      reason = 'unsupported';
    }
    let effective;
    if (ctx.direction === 'output') {
      // saída: no máximo aviso; mascarar e recusar são rebaixados a relatório (trecho já entregue não é bloqueado)
      if (decision === 'mask' || decision === 'block') {
        unsupported = 'stream';
        reason = 'stream_report_only';
        const s = politica.unsupported.stream;
        effective = politica.mode === 'enforce' && rank(s) >= rank('warn') ? 'report_warn' : 'report';
      } else {
        effective = decision === 'allow' ? 'allow' : politica.mode === 'enforce' && decision === 'warn' ? 'report_warn' : 'report';
      }
    } else if (politica.mode === 'audit') {
      effective = ['warn', 'mask', 'block'].includes(decision) ? 'would_' + decision : decision;
    } else if (ctx.action === 'type') {
      // digitar: aviso na página; o envio é decidido no `submit`
      effective = decision === 'allow' ? 'allow' : ['warn', 'mask', 'block'].includes(decision) ? 'report_warn' : 'report';
    } else if (ctx.action === 'paste' && decision === 'warn') {
      effective = 'report_warn'; // aviso; a colagem segue
    } else {
      effective = decision;
    }
    return { decision, effective, ruleId, reason, unsupported, message: melhor && melhor.message ? melhor.message : null, rule: melhor };
  }

  // `report_warn` é interno (aviso na página sem reter): no evento vira `report`.
  function efetivaDoEvento(e) {
    return e === 'report_warn' ? 'report' : e;
  }

  return {
    ORDEM,
    FORMATOS_TEXTO,
    maisRestritiva,
    appDoHost,
    contaDoTexto,
    bytesUtf8,
    idiomaSemSuporte,
    suporteTexto,
    suporteArquivo,
    extensaoDe,
    especificidade,
    decidir,
    efetivaDoEvento,
  };
});
