// Service worker da extensão gerenciada (contrato navegador-rede-dados §2, §4.5, §6 e §7).
//
// - Lê `storage.managed` (a política corporativa) e valida estritamente; política recusada = `policy_invalid`.
// - Calcula o estado de cobertura e o mostra no ícone; guarda o estado em `storage.session` (lido pela prova local).
// - Aplica o bloqueio de app inteiro por regras dinâmicas do `declarativeNetRequest`.
// - Recebe do content script os eventos de decisão (metadados), passa cada um pela lista permitida e envia em lote
//   à plataforma com o token de ingestão. Batimento periódico por `chrome.alarms`.
// - Conversa (contrato da plataforma investigacao-conversas-ia §1.2 e §5): recebe o texto JÁ mascarado pelo content
//   script, decide o modo efetivo pela seção `conversationCapture` (sem ela, nada), corta, calcula o hash e o id,
//   passa pela lista permitida e põe na mesma fila. O lote respeita o teto do corpo da plataforma (256 KiB).
'use strict';

importScripts('ambiente.js', 'nucleo/classificadores.js', 'nucleo/politica.js', 'nucleo/decisor.js', 'nucleo/evento.js', 'nucleo/conversa.js');

const { politica: P, evento: E, conversa: Cv } = globalThis.OEDR;
const AMB = globalThis.OEDR_AMBIENTE;

const FILA_MAX = 500;
const LOTE_MAX = 200;
const LOTE_BYTES = 200 * 1024; // abaixo do teto de 256 KiB do corpo na plataforma
const ENVIADOS_GUARDADOS = 100;
const ALARME = 'oedr-batimento';
const DNR_BASE = 1000;

let estadoAtual = null; // {estado, motivo, config, report, orgId}
let catalogo = null;
let fila = [];
let dropped = 0;
let perdidasConversa = 0; // eventos de conversa perdidos desde o último enfileirado (vai em `droppedBefore`)
let contagem = { allow: 0 };
let carregando = null;
let envioAgendado = null;

const TITULOS = {
  covered: 'OpenEDR: coberto',
  audit_only: 'OpenEDR: só relata (modo auditoria)',
  mode_off: 'OpenEDR: sem cobertura (política desligada)',
  unmanaged_profile: 'OpenEDR: sem cobertura (perfil não gerenciado)',
  policy_invalid: 'OpenEDR: sem cobertura (política inválida)',
  unsupported_browser: 'OpenEDR: sem cobertura (navegador sem suporte)',
};

async function lerCatalogo() {
  if (!catalogo) {
    const r = await fetch(chrome.runtime.getURL('catalogo.json'));
    catalogo = await r.json();
  }
  return catalogo;
}

async function detectarNavegador() {
  const uad = self.navigator && self.navigator.userAgentData;
  let nome = 'other';
  let versao = '';
  if (uad) {
    let lista = uad.brands || [];
    try {
      const alta = await uad.getHighEntropyValues(['fullVersionList']);
      if (alta.fullVersionList) lista = alta.fullVersionList;
    } catch (e) {
      /* sem alta entropia: fica a versão maior */
    }
    const marca = (b) => lista.find((x) => x.brand === b);
    const achado = marca('Microsoft Edge') ? ['edge', marca('Microsoft Edge')] : marca('Google Chrome') ? ['chrome', marca('Google Chrome')] : marca('Chromium') ? ['chromium', marca('Chromium')] : null;
    if (achado) {
      nome = achado[0];
      versao = achado[1].version;
    }
  }
  const maior = parseInt(versao, 10) || 0;
  const aceitos = AMB.laboratorio ? AMB.navegadores.concat(['chromium']) : AMB.navegadores;
  return { nome, versao, suportado: aceitos.includes(nome) && maior >= AMB.versaoMinima };
}

async function idInstalacao() {
  const { installId } = await chrome.storage.local.get('installId');
  if (installId) return installId;
  const novo = crypto.randomUUID();
  await chrome.storage.local.set({ installId: novo });
  return novo;
}

async function aplicarDnr(config, estado) {
  const atuais = await chrome.declarativeNetRequest.getDynamicRules();
  const remover = atuais.map((r) => r.id);
  const adicionar = [];
  if (config && estado === 'covered') {
    const cat = await lerCatalogo();
    const todos = config.policy.apps.custom.concat(cat.apps);
    let id = DNR_BASE;
    for (const appId of config.policy.apps.blocked) {
      const app = todos.find((a) => a.id === appId);
      if (!app) continue;
      adicionar.push({
        id: id++,
        priority: 1,
        action: { type: 'block' },
        condition: { requestDomains: app.hosts, resourceTypes: ['main_frame', 'sub_frame', 'xmlhttprequest', 'websocket'] },
      });
    }
  }
  await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: remover, addRules: adicionar });
  return adicionar.length;
}

async function mostrar(estado) {
  const sem = !['covered', 'audit_only'].includes(estado);
  await chrome.action.setBadgeText({ text: sem ? '!' : estado === 'audit_only' ? 'AUD' : '' });
  if (sem) await chrome.action.setBadgeBackgroundColor({ color: '#b42318' });
  await chrome.action.setTitle({ title: TITULOS[estado] || 'OpenEDR' });
}

async function carregar() {
  let gerenciada = {};
  try {
    gerenciada = await chrome.storage.managed.get(null);
  } catch (e) {
    gerenciada = {};
  }
  const v = P.validarGerenciada(gerenciada);
  const navegador = await detectarNavegador();
  let estado;
  let motivo = null;
  if (v.estado !== 'ok') {
    estado = v.estado;
    motivo = v.motivo || null;
  } else if (!navegador.suportado) {
    estado = 'unsupported_browser';
    motivo = `${navegador.nome} ${navegador.versao}`;
  } else if (v.config.policy.mode === 'off') {
    estado = 'mode_off';
  } else if (v.config.policy.mode === 'audit') {
    estado = 'audit_only';
  } else {
    estado = 'covered';
  }
  const config = v.estado === 'ok' ? v.config : null;
  const report = config ? config.report : v.report || null;
  estadoAtual = { estado, motivo, config, report, orgId: config ? config.orgId : v.orgId || null, deviceRef: config ? config.deviceRef : null, navegador };
  const regrasDnr = await aplicarDnr(config, estado);
  await mostrar(estado);
  const sessao = await chrome.storage.session.get(['ultimoEstado']);
  await chrome.storage.session.set({
    estado,
    motivo,
    policyRev: config ? config.policy.rev : null,
    mode: config ? config.policy.mode : null,
    navegador,
    regrasDnr,
    gerenciada: Object.keys(gerenciada || {}).sort(),
  });
  if (report) {
    const periodo = Math.max(1, Math.round(report.heartbeatS / 60));
    await chrome.alarms.create(ALARME, { periodInMinutes: periodo });
    if (sessao.ultimoEstado !== estado) {
      await chrome.storage.session.set({ ultimoEstado: estado });
      enfileirar(E.batimento(Date.now(), estado, (await lerCatalogo()).rev, contagem, motivo), true);
    }
  } else {
    await chrome.alarms.clear(ALARME);
  }
  return estadoAtual;
}

function pronto() {
  if (!carregando) carregando = carregar().catch((e) => {
    carregando = null;
    throw e;
  });
  return carregando;
}

function recarregar() {
  carregando = null;
  return pronto();
}

function enfileirar(evento, imediato) {
  fila.push(evento);
  while (fila.length > FILA_MAX) {
    const fora = fila.shift();
    dropped++;
    if (fora && fora.kind === 'conversation') perdidasConversa++;
  }
  if (envioAgendado) clearTimeout(envioAgendado);
  envioAgendado = setTimeout(enviar, imediato ? 0 : 300);
}

async function enviar() {
  envioAgendado = null;
  const st = estadoAtual;
  if (!st || !st.report || fila.length === 0) return;
  const lote = [];
  let tamanho = 1024; // cabeçalho do lote
  for (const e of fila) {
    if (lote.length >= LOTE_MAX) break;
    const b = new TextEncoder().encode(JSON.stringify(e)).length + 1;
    if (lote.length > 0 && tamanho + b > LOTE_BYTES) break;
    lote.push(e);
    tamanho += b;
  }
  const corpo = E.lote(
    {
      orgId: st.orgId || 'desconhecida',
      deviceRef: st.deviceRef,
      installId: await idInstalacao(),
      extensionId: chrome.runtime.id,
      extensionVersion: chrome.runtime.getManifest().version,
      browserName: st.navegador.nome,
      browserVersion: st.navegador.versao,
      managed: st.estado !== 'unmanaged_profile',
      policyRev: st.config ? st.config.policy.rev : null,
      mode: st.config ? st.config.policy.mode : null,
      dropped,
    },
    lote,
  );
  try {
    const r = await fetch(st.report.url + '/api/ext/browser/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + st.report.token },
      body: JSON.stringify(corpo),
      credentials: 'omit',
      cache: 'no-store',
    });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    fila = fila.slice(lote.length);
    dropped = 0;
    const s = await chrome.storage.session.get(['enviados']);
    // o registro local (lido pela prova) não guarda o texto da conversa, só o tamanho
    const resumo = lote.map((e) => (e.kind === 'conversation' && 'content' in e ? Object.assign({}, e, { content: undefined, contentBytes: e.content.length }) : e));
    const enviados = (s.enviados || []).concat(resumo).slice(-ENVIADOS_GUARDADOS);
    await chrome.storage.session.set({ enviados, ultimoEnvio: Date.now(), ultimoErroEnvio: null });
    if (fila.length) enviar();
  } catch (e) {
    await chrome.storage.session.set({ ultimoErroEnvio: String(e && e.message).slice(0, 128) });
  }
}

chrome.runtime.onMessage.addListener((msg, remetente, responder) => {
  // só o próprio content script (mesma extensão) fala com o service worker
  if (!msg || remetente.id !== chrome.runtime.id) return false;
  if (msg.tipo === 'contexto') {
    pronto()
      .then(async (st) => {
        if (st.estado !== 'covered' && st.estado !== 'audit_only') return responder({ ativo: false, estado: st.estado });
        responder({ ativo: true, estado: st.estado, politica: st.config.policy, catalogo: await lerCatalogo() });
      })
      .catch(() => responder({ ativo: false, estado: 'erro' }));
    return true;
  }
  if (msg.tipo === 'evento') {
    pronto().then((st) => {
      if (st.estado !== 'covered' && st.estado !== 'audit_only') return;
      const e = E.sanear(msg.evento);
      if (e) enfileirar(e);
    });
    return false;
  }
  if (msg.tipo === 'conversa') {
    pronto().then(async (st) => {
      if (st.estado !== 'covered' && st.estado !== 'audit_only') return;
      const captura = st.config.policy.conversationCapture;
      if (!captura || captura.mode === 'off') return;
      const d = msg.dados || {};
      try {
        const ev = await Cv.montarEvento({
          captura,
          emailSha256: typeof d.emailSha256 === 'string' && /^[0-9a-f]{64}$/.test(d.emailSha256) ? d.emailSha256 : null,
          session: d.session,
          turn: d.turn,
          seq: d.seq,
          role: d.role,
          at: d.at,
          app: d.app || {},
          host: d.host,
          account: d.account,
          mascarado: typeof d.mascarado === 'string' ? d.mascarado : '',
          redactions: Array.isArray(d.redactions) ? d.redactions : [],
          contentLenOriginal: d.contentLenOriginal,
          stream: d.stream,
          droppedBefore: perdidasConversa,
        });
        if (!ev) return; // a conta está em `off`
        const e = E.sanear(ev);
        if (!e) {
          perdidasConversa++;
          return;
        }
        perdidasConversa = 0;
        enfileirar(e);
      } catch (x) {
        perdidasConversa++;
      }
    });
    return false;
  }
  if (msg.tipo === 'permitido') {
    contagem.allow++;
    return false;
  }
  return false;
});

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name !== ALARME) return;
  pronto().then(async (st) => {
    if (!st.report) return;
    enfileirar(E.batimento(Date.now(), st.estado, (await lerCatalogo()).rev, contagem, st.motivo), true);
    contagem = { allow: 0 };
  });
});

chrome.storage.onChanged.addListener((mudancas, area) => {
  if (area === 'managed') recarregar();
});

chrome.runtime.onInstalled.addListener(() => recarregar());
chrome.runtime.onStartup.addListener(() => recarregar());
pronto();
