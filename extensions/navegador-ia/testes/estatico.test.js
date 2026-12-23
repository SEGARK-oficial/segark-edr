// Verificações estáticas do pacote: manifesto, CSP, permissões, hosts do catálogo e código sem eval.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const raiz = path.join(__dirname, '..');
const manifesto = JSON.parse(fs.readFileSync(path.join(raiz, 'manifest.json'), 'utf8'));
const catalogo = JSON.parse(fs.readFileSync(path.join(raiz, 'catalogo.json'), 'utf8'));

function arquivosJs(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? arquivosJs(path.join(dir, e.name)) : e.name.endsWith('.js') ? [path.join(dir, e.name)] : []));
}

test('MV3, CSP estrita, permissões mínimas e id fixo', () => {
  assert.equal(manifest().manifest_version, 3);
  assert.equal(manifest().content_security_policy.extension_pages, "script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
  assert.deepEqual(manifest().permissions.sort(), ['alarms', 'declarativeNetRequest', 'storage']);
  assert.equal(manifest().host_permissions, undefined);
  assert.equal(manifest().storage.managed_schema, 'managed_schema.json');
  // id = 32 primeiros hex do sha256 da chave pública, mapeados para a–p
  const h = crypto.createHash('sha256').update(Buffer.from(manifest().key, 'base64')).digest('hex').slice(0, 32);
  assert.equal([...h].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join(''), 'mknglbhhkjgmpiimamcjljnhpdcjpgho');
});

function manifest() {
  return manifesto;
}

test('content scripts só nos hosts do catálogo e em document_start (produção sem localhost)', () => {
  const cs = manifesto.content_scripts;
  assert.equal(cs.length, 1);
  assert.equal(cs[0].run_at, 'document_start');
  const esperado = catalogo.apps.flatMap((a) => a.hosts.flatMap((h) => [`https://${h}/*`, `https://*.${h}/*`])).sort();
  assert.deepEqual([...cs[0].matches].sort(), esperado);
  assert.ok(!cs[0].matches.some((m) => /127\.0\.0\.1|localhost|^http:/.test(m)));
});

test('catálogo: id e host únicos, e nenhum app encoberto por host de outro', () => {
  const hosts = catalogo.apps.flatMap((a) => a.hosts);
  assert.equal(new Set(catalogo.apps.map((a) => a.id)).size, catalogo.apps.length);
  assert.equal(new Set(hosts).size, hosts.length);
  for (const h of hosts) assert.ok(!hosts.some((o) => o !== h && h.endsWith(`.${o}`)), `${h} já é coberto por outro`);
});

test('os serviços web que os produtos de mercado documentam cobrir estão no catálogo', () => {
  const hosts = new Set(catalogo.apps.flatMap((a) => a.hosts));
  for (const h of ['chatgpt.com', 'claude.ai', 'platform.claude.com', 'chat.deepseek.com', 'gemini.google.com', 'copilot.com', 'copilot.microsoft.com', 'm365.cloud.microsoft', 'copilotstudio.microsoft.com']) {
    assert.ok(hosts.has(h), h);
  }
});

test('nenhum eval, new Function, innerHTML ou código remoto', () => {
  for (const f of arquivosJs(path.join(raiz, 'src'))) {
    const s = fs.readFileSync(f, 'utf8');
    for (const proibido of [/\beval\s*\(/, /new\s+Function\s*\(/, /\.innerHTML\b/, /\.outerHTML\b/, /insertAdjacentHTML/, /document\.write/, /import\s*\(\s*['"]https?:/, /setTimeout\s*\(\s*['"]/]) {
      assert.ok(!proibido.test(s), `${path.basename(f)}: ${proibido}`);
    }
  }
});

test('catálogo só de apps de IA e esquema gerenciado com as chaves do contrato', () => {
  for (const a of catalogo.apps) assert.match(a.category, /^ai_/);
  const esquema = JSON.parse(fs.readFileSync(path.join(raiz, 'managed_schema.json'), 'utf8'));
  assert.deepEqual(Object.keys(esquema.properties).sort(), ['deviceRef', 'orgId', 'policy', 'report']);
  assert.equal(esquema.additionalProperties, undefined);
});

test('captura de conversa: núcleo carregado no content script (antes dele) e no service worker; esquema declara a seção', () => {
  const js = manifesto.content_scripts[0].js;
  assert.ok(js.indexOf('src/nucleo/classificadores.js') < js.indexOf('src/nucleo/conversa.js'));
  assert.ok(js.indexOf('src/nucleo/conversa.js') < js.indexOf('src/conteudo.js'));
  assert.match(fs.readFileSync(path.join(raiz, 'src', 'sw.js'), 'utf8'), /importScripts\([^)]*'nucleo\/conversa\.js'/);
  const esquema = JSON.parse(fs.readFileSync(path.join(raiz, 'managed_schema.json'), 'utf8'));
  // o navegador remove o que o esquema não declara: sem isto a seção nunca chegaria à extensão
  assert.deepEqual(Object.keys(esquema.properties.policy.properties.conversationCapture.properties).sort(), ['accounts', 'maxContentBytes', 'mode', 'rev']);
  assert.ok(manifesto.description.length <= 132);
});
