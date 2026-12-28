// Roda no mundo da PÁGINA (não no da extensão): só avisa que um <input type=file> que nunca entrou no documento vai
// abrir o seletor de arquivo. Os eventos desse campo não passam pela `window`; o content script passa a ouvi-los no
// próprio campo. Para o campo chegar até ele, entra no documento só durante um evento síncrono e sai em seguida.
// Não lê nada, não guarda nada e não fala com a extensão por outro caminho.
(() => {
  'use strict';
  const P = HTMLInputElement.prototype;
  const solto = (el) => el instanceof HTMLInputElement && el.type === 'file' && !el.isConnected && el.getRootNode() === el;
  function apresentar(el) {
    try {
      if (!solto(el) || !document.documentElement) return;
      document.documentElement.appendChild(el);
      try {
        el.dispatchEvent(new Event('openedr-campo-solto', { bubbles: true }));
      } finally {
        el.remove();
      }
    } catch (e) {
      /* a página segue como estava */
    }
  }
  for (const nome of ['click', 'showPicker']) {
    const original = P[nome];
    if (typeof original !== 'function') continue;
    P[nome] = {
      [nome](...args) {
        apresentar(this);
        return Reflect.apply(original, this, args);
      },
    }[nome];
  }
  const despachar = EventTarget.prototype.dispatchEvent;
  P.dispatchEvent = {
    dispatchEvent(ev) {
      if (ev && ev.type === 'click') apresentar(this);
      return Reflect.apply(despachar, this, [ev]);
    },
  }.dispatchEvent;
})();
