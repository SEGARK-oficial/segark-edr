// O service worker inteiro com um `chrome` de mentira: última política válida, bloqueio de rede, telemetria e alarme.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { navegador, assentar } = require('./chrome-falso.js');

const politica = (rev, extra) =>
  Object.assign(
    {
      schema: 'openedr.browser-data-policy/v1',
      rev,
      mode: 'enforce',
      apps: { blocked: ['poe_web'] },
      defaults: { detected: 'report', clean: 'allow' },
      unsupported: { format: 'report', size: 'report', language: 'report', stream: 'report' },
    },
    extra,
  );
const gerenciar = (n, policy, extra) => Object.assign(n.managed, { orgId: 'org-1', policy, report: { url: 'https://plataforma.example', token: 'tok-ficticio-0000000000', heartbeatS: 900 } }, extra);
const batimentos = (n) => n.lotes.flatMap((l) => l.events.filter((e) => e.kind === 'heartbeat'));
const decisao = (i) => ({ kind: 'decision', id: `00000000-0000-4000-8000-00000000000${i}`, at: 1, app: { id: 'chatgpt_web', category: 'ai_chat' }, host: 'chatgpt.com', account: { kind: 'unknown' }, direction: 'input', action: 'submit', decision: 'report', effective: 'report', ruleId: null, reason: 'default_detected', detections: [{ classifier: 'cpf', count: 1 }], bytes: 10, file: null, unsupported: null });

test('política nova inválida: a última válida continua decidindo e bloqueando, com data e estado', async () => {
  const n = navegador();
  gerenciar(n, politica('r1'));
  let sw = n.ligar();
  assert.equal((await sw.contexto()).estado, 'covered');
  await assentar();
  assert.equal(n.dnr.length, 1);
  assert.deepEqual([batimentos(n)[0].state, batimentos(n)[0].heartbeatS], ['covered', 900]);
  const antes = Date.now();
  n.managed.policy = politica('r2', { rules: [{ id: 'x', decision: 'quarentena' }] });
  sw.mudou();
  const c = await sw.contexto();
  assert.deepEqual([c.ativo, c.estado, c.politica.rev], [true, 'policy_stale', 'r1']);
  assert.equal(n.dnr.length, 1); // o bloqueio de rede fica
  await assentar();
  const b = batimentos(n).at(-1);
  assert.deepEqual([b.state, b.reason], ['policy_stale', 'rules[0].decision']);
  assert.ok(b.policySince <= antes && b.policySince > antes - 60000);
  assert.equal(n.lotes.at(-1).policyRev, 'r1');
  assert.match(n.titulo, /última política válida/);
  assert.ok(!JSON.stringify(n.local).includes('tok-ficticio')); // o token não vai para o disco
  // depois de o navegador fechar
  n.session = {};
  sw = n.ligar();
  assert.equal((await sw.contexto()).politica.rev, 'r1');
  // a política corrigida volta a valer
  n.managed.policy = politica('r3');
  sw.mudou();
  assert.deepEqual([(await sw.contexto()).estado, (await sw.contexto()).politica.rev], ['covered', 'r3']);
});

test('inválida sem nenhuma anterior, de outra organização ou depois de sair da gestão: sem cobertura', async () => {
  const n = navegador();
  gerenciar(n, politica('r1', { mode: 'bloquear' }));
  const sw = n.ligar();
  assert.deepEqual(await sw.contexto(), { ativo: false, estado: 'policy_invalid' });
  n.managed.policy = politica('r1');
  sw.mudou();
  await sw.contexto();
  n.managed.policy = politica('r2', { mode: 'bloquear' });
  n.managed.orgId = 'org-2';
  sw.mudou();
  assert.equal((await sw.contexto()).estado, 'policy_invalid');
  assert.equal(n.dnr.length, 0);
  for (const k of Object.keys(n.managed)) delete n.managed[k];
  sw.mudou();
  assert.equal((await sw.contexto()).estado, 'unmanaged_profile');
  assert.equal(n.local.ultimaPolitica, undefined);
});

test('o alarme não é recriado a cada partida e acompanha o intervalo', async () => {
  const n = navegador();
  gerenciar(n, politica('r1'));
  for (let i = 0; i < 4; i++) await n.ligar().contexto();
  await assentar();
  assert.equal(n.alarmesCriados, 1);
  assert.equal(Object.values(n.alarmes)[0].periodInMinutes, 15);
  assert.equal(batimentos(n).length, 1); // o mesmo estado não bate de novo a cada partida
  n.managed.report.heartbeatS = 300;
  await n.ligar().contexto();
  await assentar();
  assert.deepEqual([n.alarmesCriados, Object.values(n.alarmes)[0].periodInMinutes], [2, 5]);
});

test('sem rede, a decisão espera em disco e sai na próxima partida', async () => {
  const n = navegador();
  gerenciar(n, politica('r1'));
  n.responder = () => ({ status: 0 });
  const sw = n.ligar();
  await sw.contexto();
  await sw.mandar({ tipo: 'evento', evento: decisao(1) });
  await sw.mandar({ tipo: 'permitido' });
  await assentar(400);
  assert.equal(n.local.fila.eventos.length, 2);
  n.responder = () => ({ status: 202 });
  n.local.fila.esperarAte = 0; // a espera passou
  const outro = n.ligar();
  await outro.contexto();
  outro.alarme();
  await assentar(100);
  const eventos = n.lotes.flatMap((l) => l.events);
  assert.deepEqual(eventos.map((e) => e.kind).sort(), ['decision', 'heartbeat']);
  assert.equal(eventos.find((e) => e.kind === 'heartbeat').counts.allow, 1);
  assert.equal(n.local.fila.eventos.length, 0);
});

test('navegador sem suporte: relata o estado e não decide', async () => {
  const n = navegador('Google Chrome', '110.0.0.0');
  gerenciar(n, politica('r1'));
  assert.deepEqual(await n.ligar().contexto(), { ativo: false, estado: 'unsupported_browser' });
  await assentar();
  assert.equal(batimentos(n)[0].state, 'unsupported_browser');
  assert.equal(n.dnr.length, 0);
});

test('conversa: exclusão por usuário e conta desconhecida só leva metadado, e nada vai para o disco', async () => {
  const n = navegador();
  gerenciar(n, politica('r1', { conversationCapture: { mode: 'full', rev: 'c1', accounts: [{ sha256: 'a'.repeat(64), mode: 'off' }] } }));
  n.responder = () => ({ status: 0 });
  const sw = n.ligar();
  await sw.contexto();
  const dados = { session: '11111111-1111-4111-8111-111111111111', turn: '22222222-2222-4222-8222-222222222222', seq: 0, role: 'user', at: 1, app: { id: 'chatgpt_web', category: 'ai_chat' }, host: 'chatgpt.com', account: { kind: 'unknown' }, mascarado: 'MARCADOR-CONTEUDO-001', redactions: [], contentLenOriginal: 21, stream: 'complete' };
  await sw.mandar({ tipo: 'conversa', dados });
  await sw.mandar({ tipo: 'conversa', dados: { ...dados, seq: 1, emailSha256: 'b'.repeat(64) } });
  await sw.mandar({ tipo: 'conversa', dados: { ...dados, seq: 2, emailSha256: 'a'.repeat(64) } });
  await assentar(100);
  const ev = n.session.filaConversa.eventos.map(([, e]) => e);
  assert.deepEqual(ev.map((e) => [e.seq, e.capture, 'content' in e]), [[0, 'metadata', false], [1, 'full', true]]);
  assert.ok(!JSON.stringify(n.local).includes('MARCADOR'));
});
