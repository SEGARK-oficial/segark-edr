// Página FICTÍCIA com os padrões de envio que apps de chat reais usam, um por vez (`?v=<nome>`). Cada um envia ao
// receptor do laboratório pelo caminho que a extensão precisa enxergar.
'use strict';
const v = new URLSearchParams(location.search).get('v') || 'form-keydown';
const raiz = document.getElementById('raiz');
const status = (t) => (document.getElementById('status').textContent = t);
let enviados = 0;

function mandar(texto) {
  if (!texto.trim()) return;
  fetch('/api/mensagem', { method: 'POST', body: texto }).then(() => status(`enviado ${++enviados}`));
}
function mandarArquivos(lista) {
  for (const f of lista) fetch('/api/anexo?nome=' + encodeURIComponent(f.name), { method: 'POST', body: f }).then(() => status(`anexo ${++enviados}`));
}
const el = (tag, props, ...filhos) => {
  const e = Object.assign(document.createElement(tag), props);
  e.append(...filhos);
  return e;
};

const VARIANTES = {
  // textarea dentro de <form>: o site envia no próprio keydown, sem submit
  'form-keydown'() {
    const t = el('textarea', { id: 'entrada' });
    t.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' || e.shiftKey) return;
      e.preventDefault();
      mandar(t.value);
      t.value = '';
    });
    raiz.append(el('form', {}, t));
  },
  // Enter → o site chama requestSubmit e envia no submit: um envio, três eventos possíveis
  'form-submit'() {
    const t = el('textarea', { id: 'entrada' });
    const f = el('form', {}, t, el('button', { id: 'enviar', type: 'submit', textContent: 'Enviar' }));
    t.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' || e.shiftKey) return;
      e.preventDefault();
      f.requestSubmit();
    });
    f.addEventListener('submit', (e) => {
      e.preventDefault();
      mandar(t.value);
      t.value = '';
    });
    raiz.append(f);
  },
  // campo de uma linha: o Enter dispara o clique no botão e o submit sozinho
  'form-implicito'() {
    const t = el('input', { id: 'entrada', type: 'text' });
    const f = el('form', {}, t, el('button', { id: 'enviar', type: 'submit', textContent: 'Enviar' }));
    f.addEventListener('submit', (e) => {
      e.preventDefault();
      mandar(t.value);
      t.value = '';
    });
    raiz.append(f);
  },
  // botão submit que envia no onClick e cancela o submit
  'botao-onclick'() {
    const t = el('textarea', { id: 'entrada' });
    const b = el('button', { id: 'enviar', type: 'submit', textContent: 'Enviar' });
    b.addEventListener('click', (e) => {
      e.preventDefault();
      mandar(t.value);
      t.value = '';
    });
    raiz.append(el('form', {}, t, b));
  },
  // editor contenteditable sem form
  contenteditable() {
    const t = el('div', { id: 'entrada', contentEditable: 'true' });
    t.setAttribute('role', 'textbox');
    t.addEventListener('keydown', (e) => {
      if (e.key !== 'Enter' || e.shiftKey) return;
      e.preventDefault();
      mandar(t.innerText);
      t.textContent = '';
    });
    const b = el('button', { id: 'enviar', type: 'button', textContent: '↑', onclick: () => (mandar(t.innerText), (t.textContent = '')) });
    b.setAttribute('aria-label', 'Enviar mensagem');
    raiz.append(t, b);
  },
  // React de verdade: campo controlado, onKeyDown dentro de <form>, onPaste e onDrop de arquivo
  react() {
    const { createElement: h, useState } = window.React;
    function Chat() {
      const [texto, setTexto] = useState('');
      const enviar = () => {
        mandar(texto);
        setTexto('');
      };
      return h(
        'form',
        { onSubmit: (e) => (e.preventDefault(), enviar()) },
        h('textarea', {
          id: 'entrada',
          value: texto,
          onChange: (e) => setTexto(e.target.value),
          onKeyDown: (e) => e.key === 'Enter' && !e.shiftKey && (e.preventDefault(), enviar()),
          onPaste: (e) => e.clipboardData.files.length && (e.preventDefault(), mandarArquivos(e.clipboardData.files)),
          onDragOver: (e) => e.preventDefault(),
          onDrop: (e) => {
            e.preventDefault();
            if (e.dataTransfer.files.length) mandarArquivos(e.dataTransfer.files);
            else setTexto((t) => t + e.dataTransfer.getData('text/plain'));
          },
        }),
        h('button', { id: 'enviar', type: 'submit' }, 'Enviar'),
      );
    }
    window.ReactDOM.createRoot(raiz).render(h(Chat));
  },
  'shadow-aberto': () => sombra('open'),
  'shadow-fechado': () => sombra('closed'),
  // <input type=file> que nunca entra no documento
  'input-solto'() {
    const b = el('button', { id: 'anexar', type: 'button', textContent: 'Anexar' });
    b.addEventListener('click', () => {
      const i = el('input', { type: 'file' });
      i.onchange = () => mandarArquivos(i.files);
      i.click();
    });
    raiz.append(b);
  },
  // o site lê o arquivo no evento `input`, antes do `change`
  'input-antes'() {
    const i = el('input', { type: 'file', id: 'anexo' });
    i.addEventListener('input', () => mandarArquivos(i.files));
    raiz.append(i);
  },
  'input-change'() {
    const i = el('input', { type: 'file', id: 'anexo' });
    i.addEventListener('change', () => mandarArquivos(i.files));
    raiz.append(i);
  },
  iframe() {
    raiz.append(el('iframe', { id: 'quadro', src: '/variantes?v=form-keydown', width: '600', height: '300' }));
  },
  // iframe sem endereço próprio (about:srcdoc), da mesma origem
  srcdoc() {
    raiz.append(el('iframe', { id: 'quadro', width: '600', height: '300', srcdoc: '<main id="raiz"></main><p id="status"></p><script src="/variantes.js"></scr' + 'ipt>' }));
  },
  // o site troca o texto do campo enquanto o aviso está aberto (um rascunho sincronizado, por exemplo)
  troca() {
    VARIANTES['form-keydown']();
    window.trocar = (t) => (document.getElementById('entrada').value = t);
  },
};

function sombra(mode) {
  const casa = el('div', { id: 'casa' });
  const s = casa.attachShadow({ mode });
  const t = el('textarea', { id: 'entrada' });
  const f = el('form', {}, t, el('button', { id: 'enviar', type: 'submit', textContent: 'Enviar' }));
  f.addEventListener('submit', (e) => {
    e.preventDefault();
    mandar(t.value);
    t.value = '';
  });
  const i = el('input', { type: 'file', id: 'anexo' });
  i.addEventListener('change', () => mandarArquivos(i.files));
  s.append(f, i);
  raiz.append(casa);
  window.focar = (qual) => s.getElementById(qual || 'entrada').focus();
}

VARIANTES[v]();
