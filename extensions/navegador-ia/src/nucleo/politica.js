// Validação estrita da configuração gerenciada e da política do navegador (contrato navegador-rede-dados §2).
// Campo desconhecido, enumeração desconhecida, regex insegura ou limite fora da faixa recusam a política INTEIRA. O
// service worker segue então com a última política válida (`policy_stale`) ou, sem nenhuma, fica em `policy_invalid`.
//
// Aceita exatamente o que `backend/openedr/browser_data_policy.py` aceita: os casos de `testes/vetores/politica.json`
// rodam nos dois lados. Mudou um, muda o outro. Puro.
(function (raiz, fabrica) {
  const no = typeof require === 'function';
  const m = fabrica(no ? require('./classificadores.js') : raiz.OEDR.classificadores, no ? require('./regex.js') : raiz.OEDR.regex);
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.politica = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (cls, R) {
  'use strict';

  const SCHEMA = 'openedr.browser-data-policy/v1';
  const MODOS = ['off', 'audit', 'enforce'];
  const DECISOES = ['allow', 'report', 'warn', 'mask', 'block'];
  const CONTAS = ['corporate', 'personal', 'unknown'];
  const DIRECOES = ['input', 'output'];
  const ACOES = ['type', 'paste', 'submit', 'attach', 'response_stream'];
  const TOKEN = /^[A-Za-z0-9_.:-]{1,64}$/;
  const CATEGORIA = /^ai_[a-z0-9_]{1,60}$/;
  const ROTULO_HOST = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const DOMINIO = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/;

  // Host sem esquema, caminho nem porta: domínio em minúsculas, IPv4 ou `localhost`.
  function hostValido(h) {
    if (typeof h !== 'string') return false;
    if (IPV4.test(h) || h === 'localhost') return true;
    const partes = h.split('.');
    return h.length <= 253 && partes.length >= 2 && partes.every((p) => ROTULO_HOST.test(p));
  }

  class Recusa extends Error {
    constructor(caminho, motivo) {
      super(caminho + ': ' + motivo);
      this.campo = caminho;
    }
  }

  function falha(caminho, motivo) {
    throw new Recusa(caminho, motivo);
  }

  function objeto(v, caminho, permitidas, obrigatorias) {
    if (v === null || typeof v !== 'object' || Array.isArray(v)) falha(caminho, 'precisa ser objeto');
    for (const k of Object.keys(v)) if (!permitidas.includes(k)) falha(caminho + '.' + k, 'campo desconhecido');
    for (const k of obrigatorias || []) if (!(k in v)) falha(caminho + '.' + k, 'obrigatório');
    return v;
  }

  // Tamanho em caracteres (não em unidades UTF-16), como a plataforma conta.
  function texto(v, caminho, max, min) {
    if (typeof v !== 'string') falha(caminho, 'precisa ser texto');
    const n = v.length > max * 2 ? v.length : [...v].length;
    if (n > max) falha(caminho, `mais de ${max} caracteres`);
    if (n < (min === undefined ? 1 : min)) falha(caminho, 'vazio');
    for (let i = 0; i < v.length; i++) if (v.charCodeAt(i) < 32) falha(caminho, 'caractere de controle');
    return v;
  }

  function token(v, caminho) {
    if (typeof v !== 'string' || !TOKEN.test(v)) falha(caminho, 'token inválido');
    return v;
  }

  function lista(v, caminho, max, min) {
    if (!Array.isArray(v)) falha(caminho, 'precisa ser lista');
    if (v.length > max) falha(caminho, `mais de ${max} itens`);
    if (v.length < (min || 0)) falha(caminho, 'vazio');
    return v;
  }

  function enumeracao(v, caminho, valores) {
    if (!valores.includes(v)) falha(caminho, `valor desconhecido (${valores.join(', ')})`);
    return v;
  }

  function inteiro(v, caminho, min, max) {
    if (!Number.isInteger(v) || v < min || v > max) falha(caminho, `inteiro entre ${min} e ${max}`);
    return v;
  }

  function semRepetir(ids, caminho) {
    const vistos = new Set();
    ids.forEach((id, i) => {
      if (vistos.has(id)) falha(`${caminho}[${i}]`, `id repetido: ${id}`);
      vistos.add(id);
    });
  }

  function validarPolitica(p) {
    objeto(p, 'policy', ['schema', 'rev', 'mode', 'corporateDomains', 'apps', 'classifiers', 'rules', 'defaults', 'unsupported', 'limits', 'conversationCapture'], ['schema', 'rev', 'mode', 'defaults', 'unsupported']);
    if (p.schema !== SCHEMA) falha('policy.schema', `esperado ${SCHEMA}`);
    token(p.rev, 'policy.rev');
    enumeracao(p.mode, 'policy.mode', MODOS);

    const corporateDomains = p.corporateDomains === undefined ? [] : lista(p.corporateDomains, 'policy.corporateDomains', 64);
    corporateDomains.forEach((d, i) => {
      if (typeof d !== 'string' || !DOMINIO.test(d)) falha(`policy.corporateDomains[${i}]`, 'domínio inválido (minúsculas, sem esquema)');
    });
    semRepetir(corporateDomains, 'policy.corporateDomains');

    const apps = p.apps === undefined ? {} : objeto(p.apps, 'policy.apps', ['custom', 'blocked']);
    const custom = apps.custom === undefined ? [] : lista(apps.custom, 'policy.apps.custom', 64);
    custom.forEach((a, i) => {
      const c = `policy.apps.custom[${i}]`;
      objeto(a, c, ['id', 'name', 'category', 'hosts', 'accountSelector', 'composerSelector', 'sendSelector', 'responseSelector'], ['id', 'name', 'hosts']);
      if (a.category !== undefined && (typeof a.category !== 'string' || !CATEGORIA.test(a.category))) falha(c + '.category', 'categoria de IA inválida');
      token(a.id, c + '.id');
      texto(a.name, c + '.name', 128);
      lista(a.hosts, c + '.hosts', 16, 1).forEach((h, j) => {
        if (!hostValido(h)) falha(`${c}.hosts[${j}]`, 'host inválido (sem esquema, porta ou caminho)');
      });
      semRepetir(a.hosts, c + '.hosts');
      for (const s of ['accountSelector', 'composerSelector', 'sendSelector', 'responseSelector']) if (a[s] !== undefined) texto(a[s], `${c}.${s}`, 256);
    });
    semRepetir(custom.map((a) => a.id), 'policy.apps.custom');
    const blocked = apps.blocked === undefined ? [] : lista(apps.blocked, 'policy.apps.blocked', 64);
    blocked.forEach((b, i) => token(b, `policy.apps.blocked[${i}]`));
    semRepetir(blocked, 'policy.apps.blocked');

    const c0 = p.classifiers === undefined ? { builtin: cls.EMBUTIDOS.slice() } : objeto(p.classifiers, 'policy.classifiers', ['builtin', 'custom', 'keywords']);
    const builtin = c0.builtin === undefined ? [] : lista(c0.builtin, 'policy.classifiers.builtin', cls.EMBUTIDOS.length);
    builtin.forEach((b, i) => enumeracao(b, `policy.classifiers.builtin[${i}]`, cls.EMBUTIDOS));
    const ccustom = c0.custom === undefined ? [] : lista(c0.custom, 'policy.classifiers.custom', 32);
    ccustom.forEach((x, i) => {
      const c = `policy.classifiers.custom[${i}]`;
      objeto(x, c, ['id', 'label', 'pattern', 'flags'], ['id', 'label', 'pattern']);
      token(x.id, c + '.id');
      texto(x.label, c + '.label', 64);
      if (x.flags !== undefined && (typeof x.flags !== 'string' || !/^(?!.*(.).*\1)[imsu]*$/.test(x.flags))) falha(c + '.flags', 'só i, m, s e u, sem repetir');
      texto(x.pattern, c + '.pattern', 256);
      const motivo = R.motivoInseguro(x.pattern, x.flags || '');
      if (motivo) falha(c + '.pattern', motivo);
    });
    const keywords = c0.keywords === undefined ? [] : lista(c0.keywords, 'policy.classifiers.keywords', 32);
    keywords.forEach((k, i) => {
      const c = `policy.classifiers.keywords[${i}]`;
      objeto(k, c, ['id', 'terms'], ['id', 'terms']);
      token(k.id, c + '.id');
      lista(k.terms, c + '.terms', 64, 1).forEach((t, j) => texto(t, `${c}.terms[${j}]`, 128));
    });
    const idsCls = [...builtin, ...ccustom.map((x) => x.id), ...keywords.map((k) => k.id)];
    semRepetir(idsCls, 'policy.classifiers');

    const regras = p.rules === undefined ? [] : lista(p.rules, 'policy.rules', 256);
    regras.forEach((r, i) => {
      const c = `policy.rules[${i}]`;
      objeto(r, c, ['id', 'decision', 'apps', 'account', 'direction', 'actions', 'classifiers', 'message'], ['id', 'decision']);
      token(r.id, c + '.id');
      enumeracao(r.decision, c + '.decision', DECISOES);
      const seletor = (nome, max, conferir) => {
        if (r[nome] === undefined) return;
        lista(r[nome], `${c}.${nome}`, max, 1).forEach((a, j) => conferir(a, `${c}.${nome}[${j}]`));
        semRepetir(r[nome], `${c}.${nome}`);
      };
      seletor('apps', 320, token);
      seletor('account', CONTAS.length, (a, onde) => enumeracao(a, onde, CONTAS));
      if (r.direction !== undefined) enumeracao(r.direction, c + '.direction', DIRECOES);
      seletor('actions', ACOES.length, (a, onde) => enumeracao(a, onde, ACOES));
      seletor('classifiers', idsCls.length || 1, (a, onde) => enumeracao(a, onde, idsCls));
      if (r.message !== undefined) texto(r.message, c + '.message', 512);
    });
    semRepetir(regras.map((r) => r.id), 'policy.rules');

    objeto(p.defaults, 'policy.defaults', ['detected', 'clean'], ['detected', 'clean']);
    enumeracao(p.defaults.detected, 'policy.defaults.detected', DECISOES);
    enumeracao(p.defaults.clean, 'policy.defaults.clean', DECISOES);
    objeto(p.unsupported, 'policy.unsupported', ['format', 'size', 'language', 'stream'], ['format', 'size', 'language', 'stream']);
    for (const k of ['format', 'size', 'language', 'stream']) enumeracao(p.unsupported[k], 'policy.unsupported.' + k, DECISOES);

    const lim = p.limits === undefined ? {} : objeto(p.limits, 'policy.limits', ['maxTextBytes', 'maxFileBytes']);
    const limits = {
      maxTextBytes: lim.maxTextBytes === undefined ? 65536 : inteiro(lim.maxTextBytes, 'policy.limits.maxTextBytes', 1024, 1048576),
      maxFileBytes: lim.maxFileBytes === undefined ? 1048576 : inteiro(lim.maxFileBytes, 'policy.limits.maxFileBytes', 1024, 16777216),
    };

    const conversationCapture = p.conversationCapture === undefined ? null : validarCaptura(p.conversationCapture);

    return {
      schema: p.schema,
      rev: p.rev,
      mode: p.mode,
      corporateDomains,
      apps: { custom, blocked },
      classifiers: { builtin, custom: ccustom, keywords },
      rules: regras,
      defaults: p.defaults,
      unsupported: p.unsupported,
      limits,
      conversationCapture,
    };
  }

  // Seção `conversationCapture` (contrato da plataforma investigacao-conversas-ia §5), já resolvida para o grupo pela
  // plataforma. Ausente = a extensão não captura conteúdo (política da 4A). Estrita como o resto.
  const MODOS_CAPTURA = ['off', 'metadata', 'full'];
  function validarCaptura(v) {
    const c = 'policy.conversationCapture';
    objeto(v, c, ['mode', 'maxContentBytes', 'rev', 'accounts'], ['mode', 'rev']);
    enumeracao(v.mode, c + '.mode', MODOS_CAPTURA);
    const maxContentBytes = v.maxContentBytes === undefined ? 16384 : inteiro(v.maxContentBytes, c + '.maxContentBytes', 1024, 65536);
    if (typeof v.rev !== 'string' || !TOKEN.test(v.rev)) falha(c + '.rev', 'token inválido');
    const accounts = v.accounts === undefined ? [] : lista(v.accounts, c + '.accounts', 256);
    accounts.forEach((a, i) => {
      const ca = `${c}.accounts[${i}]`;
      objeto(a, ca, ['sha256', 'mode'], ['sha256', 'mode']);
      if (typeof a.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(a.sha256)) falha(ca + '.sha256', 'SHA-256 em hexadecimal minúsculo');
      enumeracao(a.mode, ca + '.mode', MODOS_CAPTURA);
    });
    semRepetir(accounts.map((a) => a.sha256), c + '.accounts');
    return { mode: v.mode, maxContentBytes, rev: v.rev, accounts: accounts.map((a) => ({ sha256: a.sha256, mode: a.mode })) };
  }

  function validarReport(r) {
    objeto(r, 'report', ['url', 'token', 'heartbeatS'], ['url', 'token']);
    texto(r.url, 'report.url', 512);
    let u;
    try {
      u = new URL(r.url);
    } catch (e) {
      falha('report.url', 'URL inválida');
    }
    const local = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
    if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local)) falha('report.url', 'precisa ser HTTPS (http só em 127.0.0.1/localhost)');
    if (u.username || u.password || u.search || u.hash) falha('report.url', 'sem usuário, consulta ou fragmento');
    texto(r.token, 'report.token', 512, 16);
    const heartbeatS = r.heartbeatS === undefined ? 300 : inteiro(r.heartbeatS, 'report.heartbeatS', 60, 3600);
    return { url: r.url.replace(/\/+$/, ''), token: r.token, heartbeatS };
  }

  // Configuração gerenciada inteira (`storage.managed`). `{}` = perfil não gerenciado.
  // Devolve {estado: 'unmanaged_profile'} | {estado: 'policy_invalid', motivo, report?} | {estado: 'ok', config}.
  function validarGerenciada(g) {
    if (!g || typeof g !== 'object' || Object.keys(g).length === 0) return { estado: 'unmanaged_profile' };
    let report = null;
    try {
      if (g.report !== undefined) report = validarReport(g.report);
    } catch (e) {
      report = null;
    }
    try {
      objeto(g, 'managed', ['orgId', 'deviceRef', 'policy', 'report'], ['orgId', 'policy', 'report']);
      texto(g.orgId, 'orgId', 64);
      if (g.deviceRef !== undefined) texto(g.deviceRef, 'deviceRef', 128);
      const rep = validarReport(g.report);
      const policy = validarPolitica(g.policy);
      return { estado: 'ok', config: { orgId: g.orgId, deviceRef: g.deviceRef || null, report: rep, policy } };
    } catch (e) {
      if (!(e instanceof Recusa)) throw e;
      return { estado: 'policy_invalid', motivo: e.message.slice(0, 256), campo: e.campo.replace(/^policy\./, '').slice(0, 128), report, orgId: typeof g.orgId === 'string' ? g.orgId.slice(0, 64) : null };
    }
  }

  return { SCHEMA, MODOS, DECISOES, CONTAS, DIRECOES, ACOES, hostValido, validarPolitica, validarGerenciada, Recusa };
});
