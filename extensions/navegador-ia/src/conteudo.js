// Content script da extensão gerenciada (contrato navegador-rede-dados §1, §3, §4 e §5).
//
// Intercepta em fase de captura, na `window`, em `document_start` (antes dos listeners da página): colar, digitar,
// enviar, anexar e a resposta em fluxo. Classifica localmente, decide pela política e age na página. Nas decisões, ao
// service worker vão SÓ metadados (app, host, conta, direção, ação, decisão, contagem por classificador, tamanho).
// Captura de conversa (contrato da plataforma investigacao-conversas-ia §1.2, só com `conversationCapture` na
// política): o prompt que de fato foi enviado e a resposta observada no `responseSelector` vão ao service worker com
// os segredos JÁ mascarados aqui (nucleo/conversa.js); o texto com o segredo não sai deste script. Sem eval, sem
// `innerHTML`: a interface fica num Shadow DOM fechado e usa `textContent`.
(() => {
  'use strict';
  if (globalThis.__oedrNavegadorIa) return;
  globalThis.__oedrNavegadorIa = true;

  const { classificadores: C, mascara: M, decisor: D, conversa: Cv, arquivo: Aq } = globalThis.OEDR;

  // Quadro sem endereço próprio (about:blank, srcdoc, blob): vale a origem de quem o criou.
  function hostDoQuadro() {
    if (location.hostname) return location.hostname;
    for (const o of [globalThis.origin, location.ancestorOrigins && location.ancestorOrigins[0]]) {
      try {
        const h = new URL(o).hostname;
        if (h) return h;
      } catch (e) {
        /* origem opaca */
      }
    }
    return '';
  }
  const host = hostDoQuadro();
  const PRAZO_TEXTO_MS = 250; // classificação de uma vez (digitar, colar, enviar)

  let politica = null;
  let catalogo = null;
  let app = null;
  let compilados = null;
  let carregando = true;
  const meus = new WeakSet(); // eventos que este script criou para devolver à página o que já foi decidido
  let reenviando = false; // durante a chamada síncrona que refaz o envio decidido
  let passe = null; // {texto, etapa, ate}: o envio já decidido que ainda vai disparar os eventos seguintes
  let perguntando = false; // aviso aberto: nenhum outro envio passa nem pergunta
  // conversa desta aba (uma por carregamento da página), turno da pergunta corrente e ordem dos eventos
  let sessaoConversa = null;
  let turnoConversa = null;
  let seqConversa = 0;

  const pronto = chrome.runtime
    .sendMessage({ tipo: 'contexto' })
    .then((r) => {
      if (!r || !r.ativo) return; // sem cobertura: não intercepta (nunca vira bloqueio)
      const a = D.appDoHost(host, r.catalogo, r.politica.apps.custom);
      if (a.id === 'unknown') return; // host fora do catálogo: lacuna, não permissão
      politica = r.politica;
      catalogo = r.catalogo;
      app = a;
      compilados = C.compilar(politica.classifiers);
      sessaoConversa = uuid();
      observarResposta();
    })
    .catch(() => {})
    .finally(() => {
      carregando = false;
    });

  const ativo = () => politica !== null && app !== null;

  // ---------------------------------------------------------------- utilidades

  function parar(e) {
    e.preventDefault();
    e.stopImmediatePropagation();
    e.stopPropagation();
  }

  // O alvo de verdade: dentro de Shadow DOM, `e.target` na `window` é só o elemento hospedeiro. A raiz fechada não
  // aparece no caminho do evento, mas a extensão pode abri-la.
  function raizDe(el) {
    try {
      return el.shadowRoot || (globalThis.chrome && chrome.dom && chrome.dom.openOrClosedShadowRoot ? chrome.dom.openOrClosedShadowRoot(el) : null);
    } catch (e) {
      return null;
    }
  }

  function alvoDe(e) {
    let el = (e.composedPath && e.composedPath()[0]) || e.target;
    for (let n = 0; n < 10 && el instanceof HTMLElement; n++) {
      const raiz = raizDe(el);
      if (!raiz) break;
      vigiarRaiz(raiz);
      if (!raiz.activeElement) break;
      el = raiz.activeElement;
    }
    return el;
  }

  function focoAtual() {
    let el = document.activeElement;
    for (let n = 0; n < 10 && el; n++) {
      const raiz = raizDe(el);
      if (!raiz || !raiz.activeElement) break;
      el = raiz.activeElement;
    }
    return el;
  }

  // `closest` que atravessa Shadow DOM.
  function subir(el, sel) {
    for (let x = el; x instanceof Element; ) {
      const achado = x.closest(sel);
      if (achado) return achado;
      const raiz = x.getRootNode();
      x = raiz instanceof ShadowRoot ? raiz.host : null;
    }
    return null;
  }

  // `submit` e `change` não saem do Shadow DOM: cada raiz em que o usuário mexe ganha os mesmos ouvintes.
  const vigiadas = new WeakSet();
  function vigiarRaiz(raiz) {
    if (!raiz || vigiadas.has(raiz)) return;
    vigiadas.add(raiz);
    raiz.addEventListener('submit', aoSubmeter, true);
    raiz.addEventListener('change', aoEscolherArquivo, true);
  }
  function vigiarCaminho(e) {
    for (const n of e.composedPath()) if (n instanceof ShadowRoot) vigiarRaiz(n);
    alvoDe(e);
  }

  function uuid() {
    if (crypto.randomUUID) return crypto.randomUUID();
    const b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  }

  function textoDaConta() {
    const sel = seletorApp('accountSelector');
    if (!sel) return '';
    try {
      const el = document.querySelector(sel);
      return el ? el.textContent || '' : '';
    } catch (e) {
      return '';
    }
  }

  const contaAtual = () => D.contaDoTexto(textoDaConta(), politica.corporateDomains);

  // ---------------------------------------------------------------- captura de conversa

  function capturaAtiva() {
    const cc = politica && politica.conversationCapture;
    return !!cc && cc.mode !== 'off'; // a conta só reduz: com o modo da política em `off`, nada
  }

  // SHA-256 do e-mail da conta corporativa, lido na hora de cada evento: a conta pode trocar sem recarregar a página.
  // Sem ele, com exclusão por usuário na política, o service worker só leva metadado (nucleo/conversa.js).
  async function emailDaConta() {
    const cc = politica.conversationCapture;
    if (!cc.accounts || cc.accounts.length === 0) return null;
    const m = /[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,63}/.exec(textoDaConta());
    if (!m || contaAtual().kind !== 'corporate') return null;
    return Cv.sha256Hex(m[0].toLowerCase()).catch(() => null);
  }

  // Um evento de conversa: o texto sai daqui já sem segredos; o service worker decide o modo efetivo, corta, calcula
  // o hash e o id e passa pela lista permitida. `user` abre um turno novo; a resposta fica no turno corrente.
  function capturar(papel, texto, stream) {
    if (!ativo() || !capturaAtiva() || !texto || !String(texto).trim()) return;
    if (papel === 'user' || !turnoConversa) turnoConversa = uuid();
    const prep = Cv.preparar(texto);
    const dados = {
      session: sessaoConversa,
      turn: turnoConversa,
      seq: seqConversa++,
      role: papel,
      at: Date.now(),
      app: { id: app.id, category: app.category || null },
      host,
      account: contaAtual(),
      mascarado: prep.mascarado,
      redactions: prep.redactions,
      contentLenOriginal: prep.contentLenOriginal,
      stream,
    };
    const mandar = (emailSha256) => chrome.runtime.sendMessage({ tipo: 'conversa', dados: Object.assign(dados, { emailSha256 }) }).catch(() => {});
    if (stream === 'partial') mandar(null); // a página está saindo: não dá tempo de esperar
    else emailDaConta().then(mandar);
  }

  function editavel(el) {
    return !!el && (el instanceof HTMLTextAreaElement || (el instanceof HTMLInputElement && /^(text|search)$/.test(el.type)) || el.isContentEditable);
  }

  function seletorApp(nome) {
    return app && app.app && app.app[nome] ? app.app[nome] : null;
  }

  const CAMPOS = 'textarea, [contenteditable=""], [contenteditable="true"], [contenteditable="plaintext-only"]';
  let ultimoEditado = null; // WeakRef do último campo em que o usuário escreveu, inclusive dentro de Shadow DOM

  // O campo da mensagem. `perto`: o formulário ou o botão do envio.
  function campoDeComposicao(perto) {
    const raiz = perto ? perto.getRootNode() : document;
    const form = perto instanceof HTMLFormElement ? perto : null;
    const sel = seletorApp('composerSelector');
    if (sel) {
      try {
        const el = (form && form.querySelector(sel)) || (raiz.querySelector && raiz.querySelector(sel)) || document.querySelector(sel);
        if (el) return el;
      } catch (e) {
        /* seletor inválido: genérico */
      }
    }
    const foco = focoAtual();
    const ultimo = ultimoEditado && ultimoEditado.deref();
    for (const el of [foco, ultimo]) if (el && el.isConnected && editavel(el) && (!form || form.contains(el))) return el;
    if (form) return form.querySelector(CAMPOS) || form.querySelector('input[type="text"], input:not([type])');
    if (raiz.querySelector && raiz !== document) {
      const el = raiz.querySelector(CAMPOS);
      if (el) return el;
    }
    return document.querySelector(CAMPOS);
  }

  function valorDe(el) {
    return 'value' in el && !el.isContentEditable ? el.value : el.innerText || el.textContent || '';
  }

  const semEspacos = (t) => String(t).replace(/\s+/g, ' ').trim();

  // Troca o texto do campo. Devolve false quando o editor não aceitou (o envio então não pode seguir).
  function definirValor(el, v) {
    if ('value' in el && !el.isContentEditable) {
      const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v);
      const e = new Event('input', { bubbles: true, composed: true });
      meus.add(e);
      el.dispatchEvent(e);
      return el.value === v;
    }
    // editor rico: seleciona tudo e insere, para o editor receber `beforeinput`/`input` como numa digitação
    el.focus();
    const s = document.getSelection();
    if (s) {
      const r = document.createRange();
      r.selectNodeContents(el);
      s.removeAllRanges();
      s.addRange(r);
    }
    if (!inserir(el, v) || semEspacos(valorDe(el)) !== semEspacos(v)) {
      el.textContent = v;
      const e = new Event('input', { bubbles: true, composed: true });
      meus.add(e);
      el.dispatchEvent(e);
    }
    return semEspacos(valorDe(el)) === semEspacos(v);
  }

  function inserir(el, t) {
    if (el && el.focus) el.focus();
    let ok = false;
    try {
      ok = document.execCommand('insertText', false, t);
    } catch (e) {
      ok = false;
    }
    if (!ok && el && 'value' in el && !el.isContentEditable) {
      const ini = el.selectionStart ?? el.value.length;
      const fim = el.selectionEnd ?? el.value.length;
      ok = definirValor(el, el.value.slice(0, ini) + t + el.value.slice(fim));
    }
    return ok;
  }

  // Executa o envio já decidido: os eventos que ele dispara na hora não são decididos de novo.
  function comPasse(fn) {
    reenviando = true;
    try {
      fn();
    } finally {
      reenviando = false;
    }
  }

  // ---------------------------------------------------------------- classificação, decisão e evento

  // `extra`: {unsupported, maskable, trechos (já classificados), bytes}. Sem `trechos`, classifica o texto inteiro; o
  // que não couber no prazo é `size`, nunca limpo.
  function avaliar(texto, acao, direcao, extra) {
    const x = extra || {};
    const trechos = x.trechos || C.detectar(texto, compilados, { prazoMs: PRAZO_TEXTO_MS });
    let unsupported = 'unsupported' in x ? x.unsupported : D.suporteTexto(texto, politica.limits);
    if (trechos.incompleto && !unsupported) unsupported = 'size';
    const conta = contaAtual();
    const ids = [...new Set(trechos.map((t) => t.classifier))];
    const r = D.decidir(politica, {
      app: app.id,
      account: conta.kind,
      direction: direcao,
      action: acao,
      classifiers: ids,
      unsupported,
      maskable: x.maskable !== false,
    });
    return { r, trechos, conta, bytes: x.bytes === undefined ? D.bytesUtf8(texto) : x.bytes, texto };
  }

  function limpoPermitido(av) {
    return av.r.decision === 'allow' && av.trechos.length === 0 && !av.r.unsupported;
  }

  function emitir(av, acao, direcao, efetiva, arquivo) {
    if (limpoPermitido(av)) {
      chrome.runtime.sendMessage({ tipo: 'permitido' }).catch(() => {});
      return;
    }
    const evento = {
      kind: 'decision',
      id: uuid(),
      at: Date.now(),
      app: { id: app.id, category: app.category || null },
      host,
      account: av.conta,
      direction: direcao,
      action: acao,
      decision: av.r.decision,
      effective: D.efetivaDoEvento(efetiva),
      ruleId: av.r.ruleId,
      reason: av.r.reason,
      detections: C.contar(av.trechos),
      bytes: av.bytes,
      file: arquivo || null,
      unsupported: av.r.unsupported || null,
    };
    chrome.runtime.sendMessage({ tipo: 'evento', evento }).catch(() => {});
  }

  function rotulos(av) {
    return [...new Set(av.trechos.map((t) => t.rotulo))].join(', ') || 'dados sensíveis';
  }

  function alvoMascara(av) {
    return av.r.rule && av.r.rule.classifiers ? av.r.rule.classifiers : null;
  }

  // ---------------------------------------------------------------- interface (Shadow DOM fechado, só texto)

  function caixa(tag) {
    const hostEl = document.createElement(tag);
    const raiz = hostEl.attachShadow({ mode: 'closed' });
    Object.assign(hostEl.style, { position: 'fixed', zIndex: '2147483647', left: '0', right: '0', bottom: '16px', display: 'flex', justifyContent: 'center', pointerEvents: 'none' });
    (document.body || document.documentElement).appendChild(hostEl);
    return { hostEl, raiz };
  }

  function painel(raiz, papel) {
    const p = document.createElement('div');
    p.setAttribute('role', papel);
    Object.assign(p.style, {
      pointerEvents: 'auto',
      maxWidth: '560px',
      margin: '0 16px',
      padding: '12px 16px',
      borderRadius: '8px',
      background: '#1d2939',
      color: '#ffffff',
      font: '14px/1.45 system-ui, sans-serif',
      boxShadow: '0 4px 16px rgba(0,0,0,.25)',
    });
    raiz.appendChild(p);
    return p;
  }

  function aviso(texto) {
    const { hostEl, raiz } = caixa('openedr-aviso');
    const p = painel(raiz, 'status');
    p.setAttribute('aria-live', 'polite');
    p.textContent = 'OpenEDR · ' + texto;
    setTimeout(() => hostEl.remove(), 6000);
  }

  // Orientar: o envio fica retido até o usuário escolher. Esc ou "Cancelar" = não envia (o foco começa em Cancelar).
  function orientar(texto) {
    perguntando = true;
    const voltar = focoAtual();
    return new Promise((resolver) => {
      const { hostEl, raiz } = caixa('openedr-orientacao');
      const p = painel(raiz, 'alertdialog');
      p.setAttribute('aria-modal', 'true');
      const msg = document.createElement('p');
      msg.id = 'm';
      msg.textContent = 'OpenEDR · ' + texto;
      Object.assign(msg.style, { margin: '0 0 10px' });
      p.setAttribute('aria-describedby', 'm');
      const botao = (rotulo, fn) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.textContent = rotulo;
        Object.assign(b.style, { marginRight: '8px', padding: '6px 12px', borderRadius: '6px', border: '1px solid #fff', background: 'transparent', color: '#fff', font: 'inherit', cursor: 'pointer' });
        b.addEventListener('click', (e) => e.isTrusted && fn()); // só gesto do usuário, nunca a página
        return b;
      };
      let feito = false;
      const fim = (ok) => {
        if (feito) return;
        feito = true;
        hostEl.remove();
        perguntando = false;
        if (voltar && voltar.isConnected && voltar.focus) voltar.focus();
        resolver(ok);
      };
      const enviar = botao('Enviar assim mesmo', () => fim(true));
      const cancelar = botao('Cancelar', () => fim(false));
      p.append(msg, enviar, cancelar);
      p.addEventListener('keydown', (e) => {
        e.stopPropagation(); // as teclas do aviso não são da página
        if (e.key === 'Escape' && e.isTrusted) fim(false);
      });
      cancelar.focus();
    });
  }

  // ---------------------------------------------------------------- enviar (submit, Enter, botão)
  //
  // Um envio dispara mais de um evento: Enter → (o site) requestSubmit → submit; Enter num campo de uma linha → click no
  // botão → submit. Decide no PRIMEIRO, porque o site pode enviar ali mesmo, e o `passe` deixa os SEGUINTES do mesmo
  // texto seguirem sem nova decisão, aviso nem evento. Um evento da mesma etapa é outro envio, mesmo com texto igual.
  const TECLA = 1;
  const CLIQUE = 2;
  const SUBMIT = 3;

  function temPasse(texto, etapa) {
    if (!passe || passe.texto !== texto || passe.etapa >= etapa || passe.ate < performance.now()) return false;
    passe.etapa = etapa;
    return true;
  }

  // `e`: o evento original, ou null quando já foi segurado. `reenviar`: refaz o envio. Devolve sem fazer nada quando o
  // envio original pode seguir.
  function decidirEnvio(e, el, reenviar, etapa) {
    const texto = valorDe(el);
    if (!texto.trim()) return void (e || comPasse(reenviar)); // nada a enviar no campo
    if (temPasse(texto, etapa)) return void (e || comPasse(reenviar));
    const av = avaliar(texto, 'submit', 'input');
    if (!av.r) return void (e || comPasse(reenviar));
    concluirEnvio(e, av, el, reenviar, etapa, false);
  }

  function concluirEnvio(e, av, el, reenviar, etapa, confirmado) {
    const ef = av.r.effective;
    if (ef === 'block') {
      if (e) parar(e);
      aviso(av.r.message || `Envio recusado pela política da empresa: o texto contém ${rotulos(av)}.`);
      emitir(av, 'submit', 'input', 'block');
      return;
    }
    if (ef === 'mask') {
      const m = M.mascarar(av.texto, av.trechos, alvoMascara(av));
      if (m.trocados > 0 && !definirValor(el, m.texto)) {
        // o editor não aceitou a troca: mandar assim enviaria o dado
        if (e) parar(e);
        aviso(`Envio recusado: não foi possível mascarar ${rotulos(av)} neste campo.`);
        emitir(av, 'submit', 'input', 'block');
        return;
      }
      if (m.trocados > 0) aviso(`${rotulos(av)} mascarado antes do envio.`);
      emitir(av, 'submit', 'input', 'mask');
      seguir(e, valorDe(el), reenviar, etapa);
      return;
    }
    if (ef === 'warn' && !confirmado) {
      if (e) parar(e);
      orientar(av.r.message || `O texto contém ${rotulos(av)}${av.r.unsupported ? ' (ou não pôde ser classificado por inteiro)' : ''}. Enviar assim mesmo?`).then((ok) => {
        if (!ok) return emitir(av, 'submit', 'input', 'warn_cancelled');
        // o campo pode ter mudado com o aviso aberto: o que foi confirmado é o texto que o usuário viu
        const agora = valorDe(el);
        if (agora === av.texto) return concluirEnvio(null, av, el, reenviar, etapa, true);
        const novo = avaliar(agora, 'submit', 'input');
        if (novo.r) concluirEnvio(null, novo, el, reenviar, etapa, false);
      });
      return;
    }
    emitir(av, 'submit', 'input', ef === 'warn' ? 'warn_confirmed' : ef);
    seguir(e, av.texto, reenviar, etapa);
  }

  // O envio segue: o original, se ainda está em curso, ou refeito.
  function seguir(e, texto, reenviar, etapa) {
    passe = { texto, etapa, ate: performance.now() + 2000 };
    capturar('user', texto, 'complete'); // o que de fato sai
    if (!e) comPasse(reenviar);
  }

  // Antes de a política chegar, o envio espera por ela. `achar()`: o campo, procurado só quando for decidir.
  function interceptarEnvio(e, etapa, achar, reenviar) {
    if (reenviando || meus.has(e)) return;
    if (perguntando) return parar(e);
    if (carregando) {
      parar(e);
      pronto.then(() => {
        const el = ativo() ? achar() : null;
        if (el) decidirEnvio(null, el, reenviar, etapa);
        else comPasse(reenviar);
      });
      return;
    }
    if (!ativo()) return;
    const el = achar();
    if (el) decidirEnvio(e, el, reenviar, etapa);
  }

  function aoSubmeter(e) {
    const form = e.target;
    if (!(form instanceof HTMLFormElement)) return;
    const submitter = e.submitter || undefined;
    interceptarEnvio(e, SUBMIT, () => campoDeComposicao(form), () => form.requestSubmit(submitter && submitter.isConnected ? submitter : undefined));
  }

  window.addEventListener('submit', aoSubmeter, true);

  window.addEventListener(
    'keydown',
    (e) => {
      vigiarCaminho(e);
      if (e.key !== 'Enter' || e.shiftKey || e.isComposing) return;
      const el = alvoDe(e);
      if (!editavel(el)) return;
      const { ctrlKey, metaKey, altKey } = e;
      interceptarEnvio(
        e,
        TECLA,
        () => el,
        () => {
          const outro = new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', keyCode: 13, which: 13, ctrlKey, metaKey, altKey, bubbles: true, cancelable: true, composed: true });
          meus.add(outro);
          const livre = el.dispatchEvent(outro);
          // o navegador não faz a ação padrão de uma tecla criada por script: no campo de uma linha, enviar o formulário
          if (livre && el instanceof HTMLInputElement && el.form) el.form.requestSubmit();
        },
      );
    },
    true,
  );

  const BOTAO_GENERICO = 'button[aria-label*="send" i], button[aria-label*="enviar" i], button[data-testid*="send" i], [role="button"][aria-label*="send" i], [role="button"][aria-label*="enviar" i]';

  window.addEventListener(
    'click',
    (e) => {
      vigiarCaminho(e);
      if (!ativo() && !carregando) return;
      const alvo = alvoDe(e);
      if (!(alvo instanceof Element)) return;
      // botão que submete um formulário com o campo da mensagem: o site pode enviar no próprio clique
      const submete = subir(alvo, 'button, input[type="submit"], input[type="image"]');
      let botao = submete && submete.form && /^(submit|image)$/.test(submete.type) && campoDeComposicao(submete.form) ? submete : null;
      let achar = botao ? () => campoDeComposicao(botao.form) : null;
      if (!botao) {
        try {
          botao = subir(alvo, seletorApp('sendSelector') || BOTAO_GENERICO);
        } catch (x) {
          botao = null;
        }
        achar = () => campoDeComposicao(botao);
      }
      if (botao) interceptarEnvio(e, CLIQUE, achar, () => botao.click());
    },
    true,
  );

  for (const tipo of ['focusin', 'pointerdown', 'dragenter']) window.addEventListener(tipo, vigiarCaminho, true);

  // ---------------------------------------------------------------- colar e soltar

  // O texto que a página receberia: puro ou, sem ele, o do HTML e o dos endereços.
  function textoDe(dt) {
    const puro = dt.getData('text/plain');
    if (puro) return puro;
    const html = dt.getData('text/html');
    if (html) return new DOMParser().parseFromString(html, 'text/html').body.textContent || '';
    return dt.getData('text/uri-list');
  }

  const campoDoAlvo = (alvo) => (alvo instanceof Element ? subir(alvo, `textarea, input, ${CAMPOS}`) || alvo : null);

  // Decide o texto colado ou solto. Devolve {segue: a página pode receber o original, texto: o que inserir no lugar}.
  function decidirTexto(texto, oQue) {
    const av = avaliar(texto, 'paste', 'input');
    if (!av.r) return { segue: true };
    const ef = av.r.effective;
    if (ef === 'block') {
      aviso(av.r.message || `${oQue} pela política da empresa: o texto contém ${rotulos(av)}.`);
      emitir(av, 'paste', 'input', 'block');
      return { segue: false, texto: '' };
    }
    if (ef === 'mask') {
      const m = M.mascarar(texto, av.trechos, alvoMascara(av));
      if (m.trocados > 0) aviso(`${rotulos(av)} mascarado antes de entrar no campo.`);
      emitir(av, 'paste', 'input', 'mask');
      return { segue: m.trocados === 0, texto: m.texto };
    }
    if (ef === 'report_warn') aviso(av.r.message || `Atenção: o texto contém ${rotulos(av)}.`);
    emitir(av, 'paste', 'input', ef);
    return { segue: true };
  }

  // Colar e soltar têm a mesma forma: texto, arquivos ou os dois (uma planilha copiada vem como texto e imagem).
  // `refazer(dados)`: entrega à página um DataTransfer novo com o que foi permitido.
  function interceptarEntrada(e, dt, oQue, refazer) {
    if (!dt || meus.has(e) || !e.isTrusted) return; // evento criado pela página não traz dado do usuário
    if (!ativo() && !carregando) return;
    const arquivos = [...dt.files];
    const texto = textoDe(dt);
    if (!texto && arquivos.length === 0) return;
    const html = dt.getData('text/html');
    const alvo = alvoDe(e);
    const entregar = (final, t, original) => {
      if (final.length === 0) {
        if (t) inserir(campoDoAlvo(alvo), t);
        return;
      }
      const novo = new DataTransfer();
      final.forEach((f) => novo.items.add(f));
      if (t) novo.setData('text/plain', t);
      if (t && original && html) novo.setData('text/html', html);
      refazer(alvo, novo);
    };
    if (carregando) {
      parar(e);
      pronto.then(async () => {
        if (!ativo()) return entregar(arquivos, texto, true);
        const d = texto ? decidirTexto(texto, oQue) : { segue: true };
        const t = d.segue ? texto : d.texto;
        entregar(arquivos.length ? await decidirArquivos(arquivos) : [], t, d.segue);
      });
      return;
    }
    const d = texto ? decidirTexto(texto, oQue) : { segue: true };
    const t = d.segue ? texto : d.texto;
    if (arquivos.length === 0) {
      if (d.segue) return;
      parar(e);
      entregar([], t, false);
      return;
    }
    const jaDecididos = decidirSemLer(arquivos);
    if (jaDecididos && d.segue) return; // nada muda: a página recebe o original
    parar(e);
    if (jaDecididos) entregar(arquivos, t, d.segue);
    else decidirArquivos(arquivos).then((final) => entregar(final, t, d.segue));
  }

  window.addEventListener(
    'paste',
    (e) =>
      interceptarEntrada(e, e.clipboardData, 'Colagem recusada', (alvo, dt) => {
        const outro = new ClipboardEvent('paste', { clipboardData: dt, bubbles: true, cancelable: true, composed: true });
        meus.add(outro);
        alvo.dispatchEvent(outro);
      }),
    true,
  );

  window.addEventListener(
    'drop',
    (e) => {
      const { clientX, clientY } = e;
      interceptarEntrada(e, e.dataTransfer, 'Texto recusado', (alvo, dt) => {
        const outro = new DragEvent('drop', { dataTransfer: dt, clientX, clientY, bubbles: true, cancelable: true, composed: true });
        meus.add(outro);
        alvo.dispatchEvent(outro);
      });
    },
    true,
  );

  // ---------------------------------------------------------------- digitar (aviso; o envio decide no submit)

  const esperaDigitar = new WeakMap();
  const assinaturaDigitar = new WeakMap();

  window.addEventListener(
    'input',
    (e) => {
      const el = alvoDe(e);
      if (el instanceof HTMLInputElement && el.type === 'file') return aoEscolherArquivo(e); // antes do `change`
      if (!editavel(el)) return;
      ultimoEditado = new WeakRef(el);
      if (!ativo() || !e.isTrusted) return;
      clearTimeout(esperaDigitar.get(el));
      esperaDigitar.set(
        el,
        setTimeout(() => {
          const av = avaliar(valorDe(el), 'type', 'input');
          if (!av.r) return;
          const assinatura = [...new Set(av.trechos.map((t) => t.classifier))].sort().join(',') + '|' + av.r.decision + '|' + (av.r.unsupported || '');
          if (assinatura === assinaturaDigitar.get(el)) return;
          assinaturaDigitar.set(el, assinatura);
          if (limpoPermitido(av)) return; // texto limpo enquanto digita: nem contador
          if (av.r.effective === 'report_warn') aviso(av.r.message || `Atenção: o texto contém ${rotulos(av)}; o envio pode ser recusado ou mascarado.`);
          emitir(av, 'type', 'input', av.r.effective);
        }, 400),
      );
    },
    true,
  );

  // ---------------------------------------------------------------- anexar

  const metaDe = (f) => ({ ext: D.extensaoDe(f.name), mime: f.type || '', bytes: f.size });

  // Arquivo que não é de texto não precisa ser lido: decide na hora. Se todos passam, relata e devolve true, e a página
  // recebe o evento original; senão devolve false e nada foi relatado.
  function decidirSemLer(arquivos) {
    const avs = [];
    for (const f of arquivos) {
      if (D.suporteArquivo(f.name, 0, politica.limits) !== 'format') return false;
      const av = avaliar('', 'attach', 'input', { unsupported: 'format', maskable: false, bytes: f.size });
      if (!['allow', 'report', 'would_warn', 'would_mask', 'would_block'].includes(av.r.effective)) return false;
      avs.push([av, metaDe(f)]);
    }
    for (const [av, meta] of avs) emitir(av, 'attach', 'input', av.r.effective, meta);
    lembrarArquivos(arquivos);
    return true;
  }

  // Lê e classifica o arquivo inteiro até `maxFileBytes`, cedendo a vez à página; o que passa disso é `size`.
  async function avaliarArquivo(f) {
    const lim = politica.limits;
    let unsupported = D.suporteArquivo(f.name, f.size, lim);
    let lido = null;
    let trechos = [];
    if (unsupported !== 'format') {
      lido = await Aq.ler(f, lim.maxFileBytes);
      if (!lido) unsupported = 'format'; // extensão de texto, conteúdo binário
      else {
        trechos = await C.detectarEmFatias(lido.texto, compilados);
        if (!unsupported && !trechos.incompleto && D.idiomaSemSuporte(lido.texto.slice(0, 65536))) unsupported = 'language';
      }
    }
    const inteiro = !!lido && f.size <= lim.maxFileBytes && !trechos.incompleto;
    return { f, lido, av: avaliar(lido ? lido.texto : '', 'attach', 'input', { unsupported, trechos, maskable: inteiro, bytes: f.size }) };
  }

  async function decidirArquivos(arquivos) {
    const lista = [];
    for (const f of arquivos) lista.push(await avaliarArquivo(f));
    const duvida = lista.find((s) => s.av.r.effective === 'warn');
    let confirmado = true;
    if (duvida) confirmado = await orientar(duvida.av.r.message || `O anexo contém ${rotulos(duvida.av)}${duvida.av.r.unsupported ? ' ou não pôde ser classificado' : ''}. Anexar assim mesmo?`);
    const final = [];
    for (const { f, lido, av } of lista) {
      let efetiva = av.r.effective;
      if (efetiva === 'block') {
        aviso(av.r.message || 'O anexo foi removido pela política da empresa.');
      } else if (efetiva === 'mask') {
        const m = M.mascarar(av.texto, av.trechos, alvoMascara(av));
        final.push(m.trocados > 0 ? new File([Aq.codificar(m.texto, lido.codificacao)], f.name, { type: f.type, lastModified: f.lastModified }) : f);
        if (m.trocados > 0) aviso(`${rotulos(av)} mascarado no anexo.`);
      } else if (efetiva === 'warn') {
        efetiva = confirmado ? 'warn_confirmed' : 'warn_cancelled';
        if (confirmado) final.push(f);
      } else {
        final.push(f);
      }
      emitir(av, 'attach', 'input', efetiva, metaDe(f));
    }
    lembrarArquivos(final);
    return final;
  }

  // A escolha de arquivo dispara `input` e depois `change`, e o site pode ler o campo em qualquer um: decide no
  // primeiro e o segundo tem o mesmo destino.
  const escolhas = new WeakMap(); // campo → 'segue' | 'retido', até o `change`

  // O site às vezes põe num campo o arquivo que recebeu colado ou solto e emite `change` ele mesmo: já foi decidido.
  let jaVistos = []; // [assinatura, até quando]
  const assinar = (f) => `${f.name}|${f.size}|${f.lastModified}|${f.type}`;
  function lembrarArquivos(lista) {
    const agora = performance.now();
    jaVistos = jaVistos.filter(([, ate]) => ate > agora).concat(lista.map((f) => [assinar(f), agora + 10000])).slice(-200);
  }
  const todosVistos = (lista) => lista.every((f) => jaVistos.some(([a, ate]) => a === assinar(f) && ate > performance.now()));

  function aoEscolherArquivo(e) {
    const campo = e.composedPath()[0];
    if (!(campo instanceof HTMLInputElement) || campo.type !== 'file' || meus.has(e)) return;
    const antes = escolhas.get(campo);
    if (antes && e.type === 'change') {
      escolhas.delete(campo);
      if (antes === 'retido') parar(e);
      return;
    }
    if (!campo.files || campo.files.length === 0 || (!ativo() && !carregando)) return;
    const arquivos = [...campo.files];
    if (!e.isTrusted && todosVistos(arquivos)) return;
    if (!carregando && decidirSemLer(arquivos)) {
      if (e.type === 'input') escolhas.set(campo, 'segue');
      return;
    }
    parar(e); // a página só vê o anexo depois da decisão
    if (e.type === 'input') escolhas.set(campo, 'retido');
    pronto
      .then(() => (ativo() ? decidirArquivos(arquivos) : arquivos))
      .then((final) => {
        if (final.length === 0) {
          campo.value = '';
          return;
        }
        const dt = new DataTransfer();
        final.forEach((f) => dt.items.add(f));
        campo.files = dt.files;
        for (const tipo of ['input', 'change']) {
          const outro = new Event(tipo, { bubbles: true, composed: tipo === 'input' });
          meus.add(outro);
          campo.dispatchEvent(outro);
        }
      });
  }

  window.addEventListener('change', aoEscolherArquivo, true);

  // Campo de arquivo que não está no documento (src/pagina.js o apresenta por um instante): os eventos dele só existem
  // nele mesmo. Na captura, no próprio alvo, estes ouvintes rodam antes dos do site.
  const soltos = new WeakSet();
  window.addEventListener(
    'openedr-campo-solto',
    (e) => {
      const campo = e.composedPath()[0];
      if (!(campo instanceof HTMLInputElement) || campo.type !== 'file' || soltos.has(campo)) return;
      soltos.add(campo);
      campo.addEventListener('input', aoEscolherArquivo, true);
      campo.addEventListener('change', aoEscolherArquivo, true);
    },
    true,
  );

  // ---------------------------------------------------------------- resposta em fluxo (saída: só relata)

  function observarResposta() {
    const sel = seletorApp('responseSelector');
    if (!sel) return; // sem seletor: a saída não é observada (limite, §4.3)
    const ligar = (alvo) => {
      let ultimoTamanho = 0;
      let espera = null;
      // captura de conversa: a resposta é o texto acrescentado desde a última captura, gravado quando o fluxo para
      // (sem mutação por 1,5 s) ou, se a página sair no meio, como `partial`
      const textoDe = () => alvo.innerText || alvo.textContent || '';
      let baseConversa = textoDe().length;
      let esperaConversa = null;
      const fecharResposta = (stream) => {
        esperaConversa = null;
        const texto = textoDe();
        if (texto.length < baseConversa) baseConversa = 0;
        const novo = texto.slice(baseConversa);
        baseConversa = texto.length;
        if (novo.trim()) capturar('assistant', novo, stream);
      };
      window.addEventListener('pagehide', () => {
        if (esperaConversa === null) return;
        clearTimeout(esperaConversa);
        fecharResposta('partial');
      });
      const verificar = () => {
        const texto = alvo.innerText || alvo.textContent || '';
        if (texto.length < ultimoTamanho) ultimoTamanho = 0;
        const novo = texto.slice(ultimoTamanho);
        ultimoTamanho = texto.length;
        if (!novo.trim()) return;
        const av = avaliar(novo, 'response_stream', 'output');
        if (!av.r || limpoPermitido(av)) return;
        if (av.r.effective === 'report_warn') aviso(av.r.message || `A resposta contém ${rotulos(av)}.`);
        emitir(av, 'response_stream', 'output', av.r.effective);
      };
      new MutationObserver(() => {
        clearTimeout(espera);
        espera = setTimeout(verificar, 800);
        if (capturaAtiva()) {
          clearTimeout(esperaConversa);
          esperaConversa = setTimeout(() => fecharResposta('complete'), 1500);
        }
      }).observe(alvo, { childList: true, subtree: true, characterData: true });
    };
    const procurar = () => {
      try {
        const el = document.querySelector(sel);
        if (el) {
          ligar(el);
          return true;
        }
      } catch (e) {
        return true;
      }
      return false;
    };
    if (procurar()) return;
    const obs = new MutationObserver(() => {
      if (procurar()) obs.disconnect();
    });
    obs.observe(document.documentElement, { childList: true, subtree: true });
    setTimeout(() => obs.disconnect(), 60000);
  }
})();
