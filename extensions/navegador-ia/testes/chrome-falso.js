// `chrome` de mentira para rodar o service worker inteiro no `node --test`: armazenamento em memória que sobrevive
// ao "reinício" do service worker, regras de rede, alarmes e a plataforma (fetch).
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const SRC = path.join(__dirname, '..', 'src');

function evento() {
  const f = [];
  return { addListener: (x) => f.push(x), disparar: (...a) => f.map((x) => x(...a)) };
}

function area(dados) {
  return {
    dados,
    async get(k) {
      if (k === null || k === undefined) return structuredClone(dados);
      const ks = Array.isArray(k) ? k : [k];
      return structuredClone(Object.fromEntries(ks.filter((x) => x in dados).map((x) => [x, dados[x]])));
    },
    async set(v) {
      Object.assign(dados, structuredClone(v));
    },
    async remove(k) {
      for (const x of [].concat(k)) delete dados[x];
    },
  };
}

// O navegador: o que persiste entre reinícios do service worker.
function navegador(marca = 'Google Chrome', versao = '153.0.0.0') {
  const n = { local: {}, session: {}, managed: {}, dnr: [], alarmes: {}, alarmesCriados: 0, lotes: [], responder: () => ({ status: 202 }), badge: null, titulo: null };
  n.ligar = () => {
    const ev = { mensagem: evento(), alarme: evento(), mudanca: evento() };
    const chrome = {
      runtime: { id: 'mknglbhhkjgmpiimamcjljnhpdcjpgho', getURL: (p) => 'ext:/' + p, getManifest: () => JSON.parse(fs.readFileSync(path.join(SRC, '..', 'manifest.json'), 'utf8')), onMessage: ev.mensagem, onInstalled: evento(), onStartup: evento() },
      storage: { local: area(n.local), session: area(n.session), managed: area(n.managed), onChanged: ev.mudanca },
      declarativeNetRequest: {
        getDynamicRules: async () => n.dnr.slice(),
        updateDynamicRules: async ({ removeRuleIds, addRules }) => void (n.dnr = n.dnr.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules)),
      },
      action: { setBadgeText: async ({ text }) => void (n.badge = text), setBadgeBackgroundColor: async () => {}, setTitle: async ({ title }) => void (n.titulo = title) },
      alarms: {
        get: async (nome) => n.alarmes[nome],
        create: async (nome, o) => void (n.alarmesCriados++, (n.alarmes[nome] = { name: nome, periodInMinutes: o.periodInMinutes })),
        clear: async (nome) => delete n.alarmes[nome],
        onAlarm: ev.alarme,
      },
    };
    const fetchFalso = async (url, o) => {
      if (url.startsWith('ext:/')) return { ok: true, json: async () => JSON.parse(fs.readFileSync(path.join(SRC, '..', url.slice(5)), 'utf8')) };
      const corpo = JSON.parse(o.body);
      const r = n.responder(corpo, o);
      if (r.status === 0) throw new Error('sem rede');
      if (r.status < 300) n.lotes.push(corpo);
      return { ok: r.status < 300, status: r.status, headers: new Headers(r.headers || {}) };
    };
    const ctx = { chrome, crypto: globalThis.crypto, TextEncoder, URL, Headers, fetch: fetchFalso, setTimeout, clearTimeout, structuredClone, performance, console, navigator: { userAgentData: { brands: [{ brand: marca, version: versao }], getHighEntropyValues: async () => ({ fullVersionList: [{ brand: marca, version: versao }] }) } } };
    ctx.globalThis = ctx;
    ctx.self = ctx;
    vm.createContext(ctx);
    const rodar = (arq) => vm.runInContext(fs.readFileSync(path.join(SRC, arq), 'utf8'), ctx, { filename: arq });
    ctx.importScripts = (...a) => a.forEach(rodar);
    rodar('sw.js');
    const mandar = (msg) =>
      new Promise((ok) => {
        const [assincrona] = ev.mensagem.disparar(msg, { id: chrome.runtime.id }, ok);
        if (!assincrona) ok();
      });
    return { mandar, contexto: async () => structuredClone(await mandar({ tipo: 'contexto' })), alarme: () => ev.alarme.disparar({ name: Object.keys(n.alarmes)[0] }), mudou: () => ev.mudanca.disparar({}, 'managed') };
  };
  return n;
}

const assentar = (ms = 60) => new Promise((r) => setTimeout(r, ms));

module.exports = { navegador, assentar };
