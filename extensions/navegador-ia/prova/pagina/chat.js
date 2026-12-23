// Página FICTÍCIA de chat de IA da prova local. Envia o que o usuário digita, cola ou anexa ao receptor (o
// "provedor" do laboratório) e mostra uma resposta em fluxo, em partes, como um app real faria.
'use strict';
const params = new URLSearchParams(location.search);
const conta = params.get('conta');
if (conta) document.getElementById('conta').textContent = conta;
else document.getElementById('conta-area').remove();

const form = document.getElementById('form');
const entrada = document.getElementById('entrada');
const status = document.getElementById('status');

function emFluxo(texto) {
  const alvo = document.createElement('p');
  document.getElementById('respostas').appendChild(alvo);
  let i = 0;
  const passo = () => {
    alvo.textContent += texto.slice(i, i + 12);
    i += 12;
    if (i < texto.length) setTimeout(passo, 60);
    else status.textContent = 'resposta completa';
  };
  passo();
}

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  const texto = entrada.value;
  await fetch('/api/mensagem', { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=utf-8' }, body: texto });
  entrada.value = '';
  status.textContent = 'mensagem enviada';
});

entrada.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' && !e.shiftKey) {
    e.preventDefault();
    form.requestSubmit();
  }
});

document.getElementById('anexo').addEventListener('change', async (e) => {
  for (const f of e.target.files) {
    await fetch('/api/anexo?nome=' + encodeURIComponent(f.name), { method: 'POST', body: f });
  }
  status.textContent = 'anexo enviado (' + e.target.files.length + ')';
});

document.getElementById('pedir-resposta').addEventListener('click', async () => {
  const r = await fetch('/api/resposta?tipo=' + encodeURIComponent(params.get('resposta') || 'cpf'));
  emFluxo(await r.text());
});
