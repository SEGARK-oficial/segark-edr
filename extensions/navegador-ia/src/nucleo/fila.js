// Fila de eventos da extensão (contrato navegador-rede-dados §7). O service worker morre a cada ~30 s parado: a fila
// sobrevive a isso e à queda da rede.
//
// - Decisão e batimento (só metadado) vão para o disco (`storage.local`). Evento de conversa NUNCA vai para o disco:
//   fica em `storage.session` (memória do navegador, some quando ele fecha).
// - Um envio por vez; só sai da fila o que a plataforma confirmou, pelo número do evento.
// - Lote recusado por conteúdo (400, 413, 422) é dividido até achar o evento ruim, que é descartado e contado em
//   `dropped`: um evento que a plataforma não aceita não segura os outros. Rede, 401, 403, 429 e 5xx guardam tudo e
//   esperam mais a cada falha.
//
// Sem `chrome`: o armazenamento, o relógio e o envio são injetados.
(function (raiz, fabrica) {
  const m = fabrica();
  if (typeof module === 'object' && module.exports) module.exports = m;
  else {
    raiz.OEDR = raiz.OEDR || {};
    raiz.OEDR.fila = m;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const FILA_MAX = 500;
  const CONVERSA_BYTES_MAX = 4 * 1024 * 1024;
  const LOTE_MAX = 200;
  const LOTE_BYTES = 200 * 1024; // abaixo do teto de 256 KiB do corpo na plataforma
  const ESPERA_INICIAL = 30 * 1000;
  const ESPERA_MAX = 60 * 60 * 1000;
  const RECUSAS_SEGUIDAS = 5; // eventos soltos recusados em sequência: o problema é o lote, não o evento
  const DO_CONTEUDO = [400, 413, 422];

  const tamanho = (e) => new TextEncoder().encode(JSON.stringify(e)).length + 1;

  // `disco` e `memoria`: {ler() → objeto|null, gravar(objeto)}. `enviar(eventos, dropped)` → {status, esperaMs?};
  // status 0 = sem rede. `aoConfirmar(eventos)`: opcional.
  function criar({ disco, memoria, enviar, agora = Date.now, aoConfirmar = () => {} }) {
    let org = null;
    let proximo = 1;
    let eventos = []; // {n, e, b} em ordem
    let descartados = 0;
    let permitidos = 0;
    let perdidasConversa = 0; // conversas perdidas desde a última que entrou (vai em `droppedBefore`)
    let falhas = 0;
    let esperarAte = 0;
    let drenando = null;
    let denovo = false;
    let emVoo = new Set();
    let gravacao = Promise.resolve();

    const conversa = (x) => x.e.kind === 'conversation';

    function salvar() {
      const local = { org, proximo, eventos: eventos.filter((x) => !conversa(x)).map((x) => [x.n, x.e]), descartados, permitidos, falhas, esperarAte };
      const sessao = { org, eventos: eventos.filter(conversa).map((x) => [x.n, x.e]), perdidas: perdidasConversa };
      gravacao = gravacao.then(() => Promise.all([disco.gravar(local), memoria.gravar(sessao)])).catch(() => {});
      return gravacao;
    }

    // Carrega o que ficou. A fila é de uma organização: evento de outra (o navegador mudou de política) é descartado.
    async function carregar(orgId) {
      const [d, m] = [await disco.ler().catch(() => null), await memoria.ler().catch(() => null)];
      const novos = eventos;
      org = orgId;
      eventos = [];
      if (d && d.org === orgId) {
        eventos = (d.eventos || []).map(([n, e]) => ({ n, e, b: tamanho(e) }));
        proximo = d.proximo || 1;
        descartados += d.descartados || 0;
        permitidos += d.permitidos || 0;
        falhas = d.falhas || 0;
        esperarAte = d.esperarAte || 0;
      }
      if (m && m.org === orgId) {
        eventos = eventos.concat((m.eventos || []).map(([n, e]) => ({ n, e, b: tamanho(e) })));
        perdidasConversa += m.perdidas || 0;
      }
      eventos.sort((a, b) => a.n - b.n);
      if (eventos.length) proximo = Math.max(proximo, eventos[eventos.length - 1].n + 1);
      for (const x of novos) eventos.push({ n: proximo++, e: x.e, b: x.b });
      await salvar();
    }

    function descartar(x) {
      descartados++;
      if (conversa(x)) perdidasConversa++;
    }

    function podar() {
      while (eventos.length > FILA_MAX) descartar(eventos.shift());
      let bytes = eventos.reduce((n, x) => n + (conversa(x) ? x.b : 0), 0);
      while (bytes > CONVERSA_BYTES_MAX) {
        const i = eventos.findIndex(conversa);
        bytes -= eventos[i].b;
        descartar(eventos.splice(i, 1)[0]);
      }
    }

    function acrescentar(e) {
      if (e.kind === 'conversation') {
        e.droppedBefore = perdidasConversa;
        perdidasConversa = 0;
      }
      if (e.kind === 'heartbeat') {
        // sem rede, um batimento por estado basta: o novo leva a contagem do que substitui
        const i = eventos.findLastIndex((x) => x.e.kind === 'heartbeat');
        if (i >= 0 && !emVoo.has(eventos[i].n) && eventos[i].e.state === e.state) {
          e.counts.allow += eventos[i].e.counts.allow;
          eventos.splice(i, 1);
        }
      }
      eventos.push({ n: proximo++, e, b: tamanho(e) });
      podar();
      return salvar();
    }

    function permitido() {
      permitidos++;
      return salvar();
    }

    function tomarPermitidos() {
      const n = permitidos;
      permitidos = 0;
      return n;
    }

    function perdeuConversa() {
      perdidasConversa++;
      descartados++;
      return salvar();
    }

    function montar(max) {
      const lote = [];
      let bytes = 1024; // cabeçalho do lote
      for (const x of eventos) {
        if (lote.length >= max || (lote.length > 0 && bytes + x.b > LOTE_BYTES)) break;
        lote.push(x);
        bytes += x.b;
      }
      return lote;
    }

    const tirar = (lote) => {
      const ns = new Set(lote.map((x) => x.n));
      eventos = eventos.filter((x) => !ns.has(x.n));
    };

    async function rodada() {
      let max = LOTE_MAX;
      let recusas = 0;
      while (eventos.length > 0 && agora() >= esperarAte) {
        const lote = montar(max);
        const levados = descartados;
        emVoo = new Set(lote.map((x) => x.n));
        let r;
        try {
          r = await enviar(lote.map((x) => x.e), levados);
        } catch (e) {
          r = { status: 0 };
        }
        emVoo = new Set();
        if (r.status >= 200 && r.status < 300) {
          tirar(lote);
          descartados -= levados;
          falhas = 0;
          recusas = 0;
          max = Math.min(LOTE_MAX, max * 2);
          await salvar();
          await aoConfirmar(lote.map((x) => x.e));
        } else if (DO_CONTEUDO.includes(r.status)) {
          if (lote.length > 1 && recusas < RECUSAS_SEGUIDAS) {
            max = Math.ceil(lote.length / 2);
            continue;
          }
          const fora = recusas < RECUSAS_SEGUIDAS ? lote : montar(LOTE_MAX);
          tirar(fora);
          fora.forEach(descartar);
          recusas++;
          max = 1;
          await salvar();
        } else {
          falhas++;
          const espera = Math.min(ESPERA_MAX, ESPERA_INICIAL * 2 ** (falhas - 1));
          esperarAte = agora() + Math.min(ESPERA_MAX, Math.max(espera, r.esperaMs || 0));
          await salvar();
          break;
        }
      }
    }

    // Um envio por vez; quem chega no meio pede mais uma rodada. `forcar`: ignora a espera (a política mudou).
    function drenar(forcar) {
      if (forcar) esperarAte = 0;
      if (drenando) {
        denovo = true;
        return drenando;
      }
      drenando = (async () => {
        do {
          denovo = false;
          await rodada();
        } while (denovo && agora() >= esperarAte);
      })().finally(() => {
        drenando = null;
      });
      return drenando;
    }

    const estado = () => ({ eventos: eventos.length, descartados, permitidos, falhas, esperarAte });

    return { carregar, acrescentar, permitido, tomarPermitidos, perdeuConversa, drenar, estado, gravado: () => gravacao };
  }

  return { criar, FILA_MAX, LOTE_MAX, LOTE_BYTES, ESPERA_INICIAL };
});
