// Servidores locais da prova:
// - RECEPTOR (o "provedor de IA" fictício): serve a página de chat e grava TODO corpo recebido em /api/mensagem e
//   /api/anexo, e toda requisição de página (inclusive o host pedido), para provar o que chegou e o que não chegou;
// - PLATAFORMA falsa: grava cada lote recebido em POST /api/ext/browser/events (com CORS só para a origem da
//   extensão e conferência do token de ingestão).
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

const PAGINA = path.join(__dirname, 'pagina');
// React de verdade para a variante de envio por onKeyDown: o que o console já instala (web/node_modules)
const MODULOS = process.env.PROVA_MODULOS || path.join(__dirname, '..', '..', '..', 'web', 'node_modules');
const REACT = { '/react.js': 'react/umd/react.production.min.js', '/react-dom.js': 'react-dom/umd/react-dom.production.min.js' };
const TIPOS = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

function lerCorpo(req) {
  return new Promise((resolve) => {
    const partes = [];
    req.on('data', (c) => partes.push(c));
    req.on('end', () => resolve(Buffer.concat(partes)));
  });
}

function iniciarReceptor(porta, respostas) {
  const registro = [];
  const srv = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://x');
    const corpo = await lerCorpo(req);
    registro.push({ at: Date.now(), metodo: req.method, rota: url.pathname, host: req.headers.host, nome: url.searchParams.get('nome'), corpo: corpo.toString('utf8') });
    if (req.method === 'POST' && (url.pathname === '/api/mensagem' || url.pathname === '/api/anexo')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      return res.end('{"ok":true}');
    }
    if (url.pathname === '/api/resposta') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end(respostas[url.searchParams.get('tipo')] || 'Resposta fictícia sem dados.');
    }
    const arq = { '/': 'chat.html', '/chat': 'chat.html', '/variantes': 'variantes.html' }[url.pathname] || path.basename(url.pathname);
    const p = REACT[url.pathname] ? path.join(MODULOS, REACT[url.pathname]) : path.join(PAGINA, arq);
    if (!fs.existsSync(p)) {
      res.writeHead(404);
      return res.end();
    }
    res.writeHead(200, { 'Content-Type': TIPOS[path.extname(p)] || 'application/octet-stream' });
    res.end(fs.readFileSync(p));
  });
  return new Promise((resolve) => srv.listen(porta, () => resolve({ srv, registro })));
}

function iniciarPlataforma(porta, origemExtensao, token) {
  const registro = [];
  const srv = http.createServer(async (req, res) => {
    const cors = { 'Access-Control-Allow-Origin': origemExtensao, 'Access-Control-Allow-Headers': 'authorization, content-type', 'Access-Control-Allow-Methods': 'POST', Vary: 'Origin' };
    if (req.method === 'OPTIONS') {
      res.writeHead(204, cors);
      return res.end();
    }
    const corpo = (await lerCorpo(req)).toString('utf8');
    if (req.method === 'POST' && req.url === '/api/ext/browser/events') {
      const autorizado = req.headers.authorization === 'Bearer ' + token;
      registro.push({ at: Date.now(), origem: req.headers.origin || null, autorizado, corpo });
      res.writeHead(autorizado ? 202 : 401, Object.assign({ 'Content-Type': 'application/json' }, cors));
      return res.end(autorizado ? '{"accepted":true}' : '{"error":"token"}');
    }
    res.writeHead(404, cors);
    res.end();
  });
  return new Promise((resolve) => srv.listen(porta, '127.0.0.1', () => resolve({ srv, registro })));
}

module.exports = { iniciarReceptor, iniciarPlataforma };
