// Service worker da extensão gerenciada (contrato navegador-rede-dados §2, §4.5, §6 e §7).
//
// - Lê `storage.managed` (a política corporativa) e valida estritamente. Política recusada não desliga a proteção: a
//   última válida continua valendo (`policy_stale`), inclusive o bloqueio de rede; sem nenhuma, `policy_invalid`.
// - Calcula o estado de cobertura e o mostra no ícone; guarda o estado em `storage.session` (lido pela prova local).
// - Aplica o bloqueio de app inteiro por regras dinâmicas do `declarativeNetRequest`.
// - Recebe do content script os eventos de decisão (metadados), passa cada um pela lista permitida e põe na fila
//   (nucleo/fila.js), que envia em lote à plataforma. Batimento periódico por `chrome.alarms`.
// - Conversa (contrato da plataforma investigacao-conversas-ia §1.2 e §5): recebe o texto JÁ mascarado pelo content
//   script, decide o modo efetivo pela seção `conversationCapture` (sem ela, nada), corta, calcula o hash e o id,
//   passa pela lista permitida e põe na mesma fila, que não a grava em disco.
'use strict';

importScripts(
  'ambiente.js',
  'nucleo/regex.js',
  'nucleo/classificadores.js',
  'nucleo/politica.js',
  'nucleo/decisor.js',
  'nucleo/evento.js',
  'nucleo/conversa.js',
  'nucleo/fila.js',
);

const { politica: P, evento: E, conversa: Cv, fila: Fila } = globalThis.OEDR;
const AMB = globalThis.OEDR_AMBIENTE;

const ENVIADOS_GUARDADOS = 100;
const ALARME = 'oedr-batimento';
const DNR_BASE = 1000;
const COM_COBERTURA = ['covered', 'audit_only', 'policy_stale'];

let estadoAtual = null; // {estado, motivo, campo, config, report, orgId, desde}
let catalogo = null;
let carregando = null;
let envioAgendado = null;

const chave = (area, nome) => ({
  ler: async () => (await chrome.storage[area].get(nome))[nome] || null,
  gravar: (v) => chrome.storage[area].set({ [nome]: v }),
});
const fila = Fila.criar({ disco: chave('local', 'fila'), memoria: chave('session', 'filaConversa'), enviar: postar, aoConfirmar: registrarEnvio });

const TITULOS = {
  covered: 'OpenEDR: coberto',
  audit_only: 'OpenEDR: só relata (modo auditoria)',
  mode_off: 'OpenEDR: sem cobertura (política desligada)',
  unmanaged_profile: 'OpenEDR: sem cobertura (perfil não gerenciado)',
  policy_stale: 'OpenEDR: política nova recusada; vale a última política válida',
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
  versao = /^\d{1,6}(\.\d{1,6}){0,3}$/.test(versao) ? versao : '0';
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
  if (config && config.policy.mode === 'enforce' && COM_COBERTURA.includes(estado)) {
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
  const sem = !COM_COBERTURA.includes(estado);
  const alerta = sem || estado === 'policy_stale';
  await chrome.action.setBadgeText({ text: alerta ? '!' : estado === 'audit_only' ? 'AUD' : '' });
  if (alerta) await chrome.action.setBadgeBackgroundColor({ color: sem ? '#b42318' : '#b54708' });
  await chrome.action.setTitle({ title: TITULOS[estado] || 'OpenEDR' });
}

// A última política válida, com a data em que entrou em vigor. O token não é gravado: sem um `report` válido na
// configuração atual, a extensão decide mas não tem a quem relatar.
const guardada = chave('local', 'ultimaPolitica');

async function lembrarPolitica(orgId, policy) {
  const antes = await guardada.ler();
  if (antes && antes.orgId === orgId && JSON.stringify(antes.policy) === JSON.stringify(policy)) return antes.em;
  const em = Date.now();
  await guardada.gravar({ orgId, policy, em });
  return em;
}

async function ultimaValida(v, gerenciada) {
  const g = await guardada.ler();
  if (!g || (typeof gerenciada.orgId === 'string' && gerenciada.orgId !== g.orgId)) return null;
  try {
    const policy = P.validarPolitica(g.policy); // de novo: a extensão pode ter mudado de versão
    return { em: g.em, config: { orgId: g.orgId, deviceRef: typeof gerenciada.deviceRef === 'string' ? gerenciada.deviceRef.slice(0, 128) : null, report: v.report || null, policy } };
  } catch (e) {
    return null;
  }
}

async function carregar() {
  let gerenciada = {};
  try {
    // só a variante de laboratório traz a política no pacote (scripts/build-lab.mjs)
    gerenciada = (AMB.laboratorio && AMB.gerenciada) || (await chrome.storage.managed.get(null)) || {};
  } catch (e) {
    gerenciada = {};
  }
  const v = P.validarGerenciada(gerenciada);
  const navegador = await detectarNavegador();
  let config = v.estado === 'ok' ? v.config : null;
  let desde = null;
  if (config) desde = await lembrarPolitica(config.orgId, gerenciada.policy);
  else if (v.estado === 'policy_invalid') {
    const u = await ultimaValida(v, gerenciada);
    if (u && u.config.policy.mode !== 'off') {
      config = u.config;
      desde = u.em;
    }
  } else await chrome.storage.local.remove('ultimaPolitica'); // deixou de ser gerenciado: nada vale
  let estado;
  if (!config) estado = v.estado;
  else if (!navegador.suportado) estado = 'unsupported_browser';
  else if (v.estado !== 'ok') estado = 'policy_stale';
  else estado = { off: 'mode_off', audit: 'audit_only' }[config.policy.mode] || 'covered';
  const motivo = v.motivo || (estado === 'unsupported_browser' ? `${navegador.nome} ${navegador.versao}` : null);
  const report = config ? config.report : v.report || null;
  const orgId = config ? config.orgId : v.orgId || null;
  const antes = estadoAtual;
  estadoAtual = { estado, motivo, campo: v.campo || null, config, report, orgId, desde, deviceRef: config ? config.deviceRef : null, navegador };
  const regrasDnr = await aplicarDnr(config, estado);
  await mostrar(estado);
  if (!antes || antes.orgId !== orgId) await fila.carregar(orgId);
  const sessao = await chrome.storage.session.get(['ultimoEstado']);
  await chrome.storage.session.set({
    estado,
    motivo,
    campo: v.campo || null,
    desde,
    policyRev: config ? config.policy.rev : null,
    mode: config ? config.policy.mode : null,
    navegador,
    regrasDnr,
    gerenciada: Object.keys(gerenciada).sort(),
  });
  if (report) {
    await ligarAlarme(Math.max(1, Math.round(report.heartbeatS / 60)));
    const assinatura = [estado, v.campo || '', config ? config.policy.rev : ''].join('|');
    if (sessao.ultimoEstado !== assinatura) {
      await chrome.storage.session.set({ ultimoEstado: assinatura });
      await bater();
      agendar(0, true);
    } else agendar(300);
  } else {
    await chrome.alarms.clear(ALARME);
  }
  return estadoAtual;
}

// O service worker reinicia a cada evento depois de ~30 s parado: recriar o alarme a cada partida empurraria o
// batimento para sempre.
async function ligarAlarme(periodo) {
  const a = await chrome.alarms.get(ALARME);
  if (a && a.periodInMinutes === periodo) return;
  await chrome.alarms.create(ALARME, { periodInMinutes: periodo });
}

function pronto() {
  if (!carregando) recarregar();
  return carregando;
}

function recarregar() {
  const novo = (carregando || Promise.resolve()).catch(() => {}).then(carregar);
  carregando = novo;
  novo.catch(() => {
    if (carregando === novo) carregando = null;
  });
  return novo;
}

async function bater() {
  const st = estadoAtual;
  const rev = (await lerCatalogo()).rev;
  await fila.acrescentar(E.batimento(Date.now(), st.estado, rev, fila.tomarPermitidos(), { motivo: st.campo, intervaloS: st.report.heartbeatS, desde: st.desde }));
}

let forcarEnvio = false;
function agendar(ms, forcar) {
  forcarEnvio = forcarEnvio || !!forcar;
  if (envioAgendado) clearTimeout(envioAgendado);
  envioAgendado = setTimeout(() => {
    const f = forcarEnvio;
    envioAgendado = null;
    forcarEnvio = false;
    if (estadoAtual && estadoAtual.report) fila.drenar(f);
  }, ms);
}

async function postar(eventos, dropped) {
  const st = estadoAtual;
  if (!st || !st.report || !st.orgId) return { status: 0 };
  const corpo = E.lote(
    {
      orgId: st.orgId,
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
    eventos,
  );
  let r;
  try {
    r = await fetch(st.report.url + '/api/ext/browser/events', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + st.report.token },
      body: JSON.stringify(corpo),
      credentials: 'omit',
      cache: 'no-store',
    });
  } catch (e) {
    await chrome.storage.session.set({ ultimoErroEnvio: String(e && e.message).slice(0, 128) });
    return { status: 0 };
  }
  if (!r.ok) await chrome.storage.session.set({ ultimoErroEnvio: 'HTTP ' + r.status });
  const espera = Number(r.headers.get('retry-after'));
  return { status: r.status, esperaMs: espera > 0 ? espera * 1000 : 0 };
}

async function registrarEnvio(eventos) {
  const s = await chrome.storage.session.get(['enviados']);
  // o registro local (lido pela prova) não guarda o texto da conversa, só o tamanho
  const resumo = eventos.map((e) => (e.kind === 'conversation' && 'content' in e ? Object.assign({}, e, { content: undefined, contentBytes: e.content.length }) : e));
  const enviados = (s.enviados || []).concat(resumo).slice(-ENVIADOS_GUARDADOS);
  await chrome.storage.session.set({ enviados, ultimoEnvio: Date.now(), ultimoErroEnvio: null });
}

chrome.runtime.onMessage.addListener((msg, remetente, responder) => {
  // só o próprio content script (mesma extensão) fala com o service worker
  if (!msg || remetente.id !== chrome.runtime.id) return false;
  if (msg.tipo === 'contexto') {
    pronto()
      .then(async (st) => {
        if (!COM_COBERTURA.includes(st.estado)) return responder({ ativo: false, estado: st.estado });
        responder({ ativo: true, estado: st.estado, politica: st.config.policy, catalogo: await lerCatalogo() });
      })
      .catch(() => responder({ ativo: false, estado: 'erro' }));
    return true;
  }
  if (msg.tipo === 'evento') {
    pronto().then(async (st) => {
      if (!COM_COBERTURA.includes(st.estado) || !st.report) return;
      const e = E.sanear(msg.evento);
      if (!e) return;
      await fila.acrescentar(e);
      agendar(300);
    });
    return false;
  }
  if (msg.tipo === 'conversa') {
    pronto().then(async (st) => {
      if (!COM_COBERTURA.includes(st.estado) || !st.report) return;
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
          droppedBefore: 0, // a fila preenche
        });
        if (!ev) return; // a conta está em `off`
        const e = E.sanear(ev);
        if (!e) return fila.perdeuConversa();
        await fila.acrescentar(e);
        agendar(300);
      } catch (x) {
        fila.perdeuConversa();
      }
    });
    return false;
  }
  if (msg.tipo === 'permitido') {
    pronto().then(() => fila.permitido());
    return false;
  }
  return false;
});

chrome.alarms.onAlarm.addListener((a) => {
  if (a.name !== ALARME) return;
  pronto().then(async (st) => {
    if (!st.report) return;
    await bater();
    await fila.drenar();
  });
});

chrome.storage.onChanged.addListener((mudancas, area) => {
  if (area === 'managed') recarregar();
});

// o que fica em `storage.local` (fila de metadados e a última política) é só da extensão, não das páginas
if (chrome.storage.local.setAccessLevel) chrome.storage.local.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' }).catch(() => {});

chrome.runtime.onInstalled.addListener(() => recarregar());
chrome.runtime.onStartup.addListener(() => recarregar());
pronto();
