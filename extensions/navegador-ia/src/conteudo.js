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

  const { classificadores: C, mascara: M, decisor: D, conversa: Cv } = globalThis.OEDR;
  const host = location.hostname;

  let politica = null;
  let catalogo = null;
  let app = null;
  let compilados = null;
  let carregando = true;
  const bypass = new Map(); // tipo -> instante limite (reenvio depois de "enviar assim mesmo")
  // conversa desta aba (uma por carregamento da página), turno da pergunta corrente e ordem dos eventos
  let sessaoConversa = null;
  let turnoConversa = null;
  let seqConversa = 0;
  let emailSha = null; // sha256 do e-mail da conta corporativa em minúsculas (só para `accounts` da política)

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
      atualizarEmailSha();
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

  function armarBypass(tipo) {
    bypass.set(tipo, performance.now() + 3000);
  }

  function consumirBypass(tipo) {
    const ate = bypass.get(tipo);
    if (ate && ate >= performance.now()) {
      bypass.delete(tipo);
      return true;
    }
    return false;
  }

  function uuid() {
    if (crypto.randomUUID) return crypto.randomUUID();
    const b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('');
    return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
  }

  function contaAtual() {
    const sel = app && app.app && app.app.accountSelector;
    let texto = '';
    if (sel) {
      try {
        const el = document.querySelector(sel);
        texto = el ? el.textContent || '' : '';
      } catch (e) {
        texto = '';
      }
    }
    return D.contaDoTexto(texto, politica.corporateDomains);
  }

  // ---------------------------------------------------------------- captura de conversa

  function capturaAtiva() {
    const cc = politica && politica.conversationCapture;
    return !!cc && cc.mode !== 'off'; // a conta só reduz: com o modo da política em `off`, nada
  }

  function atualizarEmailSha() {
    const cc = politica && politica.conversationCapture;
    if (!cc || !cc.accounts || cc.accounts.length === 0) return;
    const sel = app && app.app && app.app.accountSelector;
    let texto = '';
    try {
      const el = sel ? document.querySelector(sel) : null;
      texto = el ? el.textContent || '' : '';
    } catch (e) {
      texto = '';
    }
    const m = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}/.exec(texto);
    if (!m || contaAtual().kind !== 'corporate') {
      emailSha = null;
      return;
    }
    Cv.sha256Hex(m[0].toLowerCase())
      .then((h) => {
        emailSha = h;
      })
      .catch(() => {
        emailSha = null;
      });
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
      emailSha256: emailSha,
      mascarado: prep.mascarado,
      redactions: prep.redactions,
      contentLenOriginal: prep.contentLenOriginal,
      stream,
    };
    chrome.runtime.sendMessage({ tipo: 'conversa', dados }).catch(() => {});
    if (papel === 'user') atualizarEmailSha();
  }

  function editavel(el) {
    return !!el && (el instanceof HTMLTextAreaElement || (el instanceof HTMLInputElement && /^(text|search|)$/.test(el.type)) || el.isContentEditable);
  }

  function seletorApp(nome) {
    return app && app.app && app.app[nome] ? app.app[nome] : null;
  }

  function campoDeComposicao(perto) {
    const sel = seletorApp('composerSelector');
    if (sel) {
      try {
        const el = (perto && perto.querySelector && perto.querySelector(sel)) || document.querySelector(sel);
        if (el) return el;
      } catch (e) {
        /* seletor inválido: genérico */
      }
    }
    if (editavel(document.activeElement)) return document.activeElement;
    return (perto && perto.querySelector && perto.querySelector('textarea, [contenteditable="true"]')) || document.querySelector('textarea, [contenteditable="true"]');
  }

  function valorDe(el) {
    return 'value' in el && !el.isContentEditable ? el.value : el.innerText || el.textContent || '';
  }

  function definirValor(el, v) {
    if ('value' in el && !el.isContentEditable) {
      const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v);
    } else {
      el.textContent = v;
    }
    el.dispatchEvent(new Event('input', { bubbles: true }));
  }

  function inserir(el, t) {
    if (el && el.focus) el.focus();
    let ok = false;
    try {
      ok = document.execCommand('insertText', false, t);
    } catch (e) {
      ok = false;
    }
    if (!ok && el && 'value' in el) {
      const ini = el.selectionStart ?? el.value.length;
      const fim = el.selectionEnd ?? el.value.length;
      definirValor(el, el.value.slice(0, ini) + t + el.value.slice(fim));
    }
  }

  // ---------------------------------------------------------------- classificação, decisão e evento

  function avaliar(texto, acao, direcao, extra) {
    const lim = politica.limits;
    let unsupported = extra && 'unsupported' in extra ? extra.unsupported : D.suporteTexto(texto, lim);
    // acima do teto, classifica só o começo (§5): o resto fica sem classificação e o caso é `size`
    const alvo = texto.length > lim.maxTextBytes ? texto.slice(0, lim.maxTextBytes) : texto;
    const trechos = C.detectar(alvo, compilados);
    const conta = contaAtual();
    const ids = [...new Set(trechos.map((t) => t.classifier))];
    const r = D.decidir(politica, {
      app: app.id,
      account: conta.kind,
      direction: direcao,
      action: acao,
      classifiers: ids,
      unsupported,
      maskable: extra ? extra.maskable !== false : true,
    });
    return { r, trechos, conta, bytes: D.bytesUtf8(texto), texto };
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
        b.addEventListener('click', fn);
        return b;
      };
      let feito = false;
      const fim = (ok) => {
        if (feito) return;
        feito = true;
        hostEl.remove();
        resolver(ok);
      };
      const enviar = botao('Enviar assim mesmo', () => fim(true));
      const cancelar = botao('Cancelar', () => fim(false));
      p.append(msg, enviar, cancelar);
      p.addEventListener('keydown', (e) => {
        if (e.key === 'Escape') {
          e.stopPropagation();
          fim(false);
        }
      });
      cancelar.focus();
    });
  }

  // ---------------------------------------------------------------- enviar (submit, Enter, botão)

  // Devolve true quando o envio original segue (permitido, relatado ou mascarado).
  function aplicarEnvio(e, av, el, reenviar) {
    const ef = av.r.effective;
    if (ef === 'block') {
      parar(e);
      aviso(av.r.message || `Envio recusado pela política da empresa: o texto contém ${rotulos(av)}.`);
      emitir(av, 'submit', 'input', 'block');
      return false;
    }
    if (ef === 'mask') {
      const m = M.mascarar(av.texto, av.trechos, alvoMascara(av));
      if (m.trocados > 0) {
        definirValor(el, m.texto);
        aviso(`${rotulos(av)} mascarado antes do envio.`);
      }
      emitir(av, 'submit', 'input', 'mask');
      capturar('user', m.texto, 'complete'); // o que de fato foi enviado: o texto já mascarado pela política
      return true; // o envio segue com o texto mascarado
    }
    if (ef === 'warn') {
      parar(e);
      orientar(av.r.message || `O texto contém ${rotulos(av)}${av.r.unsupported ? ' (ou não pôde ser classificado por inteiro)' : ''}. Enviar assim mesmo?`).then((ok) => {
        emitir(av, 'submit', 'input', ok ? 'warn_confirmed' : 'warn_cancelled');
        if (ok) {
          capturar('user', av.texto, 'complete');
          reenviar();
        }
      });
      return false;
    }
    emitir(av, 'submit', 'input', ef);
    capturar('user', av.texto, 'complete');
    return true;
  }

  const EVENTO_SEGURADO = { preventDefault() {}, stopImmediatePropagation() {}, stopPropagation() {} };

  window.addEventListener(
    'submit',
    (e) => {
      if (consumirBypass('submit')) return;
      const form = e.target;
      if (!(form instanceof HTMLFormElement)) return;
      const submitter = e.submitter || undefined;
      const reenviar = () => {
        armarBypass('submit');
        form.requestSubmit(submitter);
      };
      // devolve true quando o envio original segue
      const fazer = (evento) => {
        if (!ativo()) return true;
        const el = campoDeComposicao(form);
        if (!el) return true;
        const av = avaliar(valorDe(el), 'submit', 'input');
        if (!av.r) return true;
        return aplicarEnvio(evento, av, el, reenviar);
      };
      if (carregando) {
        // envio antes da política chegar: segura e decide quando ela chegar
        parar(e);
        pronto.then(() => {
          if (fazer(EVENTO_SEGURADO)) reenviar();
        });
        return;
      }
      fazer(e);
    },
    true,
  );

  window.addEventListener(
    'keydown',
    (e) => {
      if (e.key !== 'Enter' || e.shiftKey || e.isComposing || !ativo()) return;
      const el = e.target;
      if (!editavel(el) || el.closest('form')) return; // dentro de formulário: decide o `submit`
      if (consumirBypass('enter')) return;
      const av = avaliar(valorDe(el), 'submit', 'input');
      if (!av.r) return;
      aplicarEnvio(e, av, el, () => {
        armarBypass('enter');
        el.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', code: 'Enter', bubbles: true, cancelable: true }));
      });
    },
    true,
  );

  const BOTAO_GENERICO = 'button[aria-label*="send" i], button[aria-label*="enviar" i], button[data-testid*="send" i]';

  window.addEventListener(
    'click',
    (e) => {
      if (!ativo() || !(e.target instanceof Element)) return;
      const sel = seletorApp('sendSelector') || BOTAO_GENERICO;
      let botao = null;
      try {
        botao = e.target.closest(sel);
      } catch (x) {
        botao = null;
      }
      if (!botao || (botao.form && botao.type === 'submit')) return; // botão de formulário: decide o `submit`
      if (consumirBypass('click')) return;
      const el = campoDeComposicao(null);
      if (!el) return;
      const av = avaliar(valorDe(el), 'submit', 'input');
      if (!av.r) return;
      aplicarEnvio(e, av, el, () => {
        armarBypass('click');
        botao.click();
      });
    },
    true,
  );

  // ---------------------------------------------------------------- colar

  window.addEventListener(
    'paste',
    (e) => {
      if (!e.clipboardData) return;
      const texto = e.clipboardData.getData('text/plain');
      if (!texto) return;
      const el = e.target instanceof Element ? e.target.closest('textarea, input, [contenteditable="true"]') || e.target : null;
      const fazer = (evento, segurado) => {
        if (!ativo()) {
          if (segurado) inserir(el, texto);
          return;
        }
        const av = avaliar(texto, 'paste', 'input');
        if (!av.r) {
          if (segurado) inserir(el, texto);
          return;
        }
        const ef = av.r.effective;
        if (ef === 'block') {
          parar(evento);
          aviso(av.r.message || `Colagem recusada pela política da empresa: o texto contém ${rotulos(av)}.`);
          emitir(av, 'paste', 'input', 'block');
          return;
        }
        if (ef === 'mask') {
          parar(evento);
          const m = M.mascarar(texto, av.trechos, alvoMascara(av));
          inserir(el, m.texto);
          if (m.trocados > 0) aviso(`${rotulos(av)} mascarado na colagem.`);
          emitir(av, 'paste', 'input', 'mask');
          return;
        }
        if (ef === 'report_warn') aviso(av.r.message || `Atenção: o texto colado contém ${rotulos(av)}.`);
        if (segurado) inserir(el, texto);
        emitir(av, 'paste', 'input', ef);
      };
      if (carregando) {
        parar(e);
        pronto.then(() => fazer(EVENTO_SEGURADO, true));
        return;
      }
      fazer(e, false);
    },
    true,
  );

  // ---------------------------------------------------------------- digitar (aviso; o envio decide no submit)

  const esperaDigitar = new WeakMap();
  const assinaturaDigitar = new WeakMap();

  window.addEventListener(
    'input',
    (e) => {
      if (!ativo()) return;
      const el = e.target;
      if (!editavel(el)) return;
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

  // ---------------------------------------------------------------- anexar (campo de arquivo e soltar)

  async function decidirArquivos(arquivos) {
    const lim = politica.limits;
    const saida = [];
    const avisos = [];
    for (const f of arquivos) {
      const ext = D.extensaoDe(f.name);
      const meta = { ext, mime: (f.type || '').toLowerCase().slice(0, 120), bytes: f.size };
      const unsupported = D.suporteArquivo(f.name, f.size, lim);
      const ehTexto = D.FORMATOS_TEXTO.includes(ext);
      const conteudo = ehTexto ? await f.slice(0, lim.maxFileBytes).text() : '';
      const av = avaliar(conteudo, 'attach', 'input', { unsupported, maskable: ehTexto && !unsupported });
      av.bytes = f.size;
      if (!av.r) {
        saida.push({ f, av, meta, ef: 'allow' });
        continue;
      }
      saida.push({ f, av, meta, ef: av.r.effective });
      if (av.r.effective === 'warn') avisos.push(av);
    }
    let confirmado = true;
    if (avisos.length) {
      confirmado = await orientar(avisos[0].r.message || `O anexo contém ${rotulos(avisos[0])}${avisos[0].r.unsupported ? ' ou não pôde ser classificado' : ''}. Anexar assim mesmo?`);
    }
    const final = [];
    for (const s of saida) {
      let efetiva = s.ef;
      if (s.ef === 'block') {
        aviso(s.av.r.message || 'O anexo foi removido pela política da empresa.');
      } else if (s.ef === 'mask') {
        const m = M.mascarar(s.av.texto, s.av.trechos, alvoMascara(s.av));
        final.push(new File([m.texto], s.f.name, { type: s.f.type, lastModified: s.f.lastModified }));
        if (m.trocados > 0) aviso(`${rotulos(s.av)} mascarado no anexo.`);
      } else if (s.ef === 'warn') {
        efetiva = confirmado ? 'warn_confirmed' : 'warn_cancelled';
        if (confirmado) final.push(s.f);
      } else {
        final.push(s.f);
      }
      if (s.av.r) emitir(s.av, 'attach', 'input', efetiva, s.meta);
    }
    return final;
  }

  window.addEventListener(
    'change',
    (e) => {
      const input = e.target;
      if (!(input instanceof HTMLInputElement) || input.type !== 'file' || !input.files || input.files.length === 0) return;
      if (consumirBypass('attach')) return;
      if (!ativo() && !carregando) return;
      parar(e); // a página só vê o anexo depois da decisão
      const arquivos = [...input.files];
      pronto
        .then(() => (ativo() ? decidirArquivos(arquivos) : arquivos))
        .then((final) => {
          if (final.length === 0) {
            input.value = '';
            return;
          }
          const dt = new DataTransfer();
          final.forEach((f) => dt.items.add(f));
          input.files = dt.files;
          armarBypass('attach');
          input.dispatchEvent(new Event('change', { bubbles: true }));
        });
    },
    true,
  );

  window.addEventListener(
    'drop',
    (e) => {
      if (!e.dataTransfer || !e.dataTransfer.files || e.dataTransfer.files.length === 0) return;
      if (consumirBypass('drop')) return;
      if (!ativo() && !carregando) return;
      parar(e);
      const alvo = e.target;
      const arquivos = [...e.dataTransfer.files];
      pronto
        .then(() => (ativo() ? decidirArquivos(arquivos) : arquivos))
        .then((final) => {
          if (final.length === 0) return;
          const dt = new DataTransfer();
          final.forEach((f) => dt.items.add(f));
          armarBypass('drop');
          alvo.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
        });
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
