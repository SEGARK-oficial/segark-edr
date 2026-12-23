// Dados FICTÍCIOS da prova: CPF e CNPJ gerados com dígitos verificadores válidos a partir de uma semente (não são
// de ninguém), segredos com o marcador FICTICIO e marcadores únicos de conteúdo para procurar nos relatórios.
'use strict';

function dvCpf(base) {
  const d = base.split('').map(Number);
  for (let t = 9; t < 11; t++) {
    let soma = 0;
    for (let i = 0; i < t; i++) soma += d[i] * (t + 1 - i);
    d.push(((soma * 10) % 11) % 10);
  }
  return d.join('');
}

function dvCnpj(base) {
  const d = base.split('').map(Number);
  const pesos = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2];
  for (let t = 12; t < 14; t++) {
    const p = pesos.slice(13 - t);
    let soma = 0;
    for (let i = 0; i < t; i++) soma += d[i] * p[i];
    const r = soma % 11;
    d.push(r < 2 ? 0 : 11 - r);
  }
  return d.join('');
}

// Semente 1..99 → CPF formatado (prefixo 9xx: faixa de teste, não é dado real conhecido).
function cpf(n) {
  const base = String(900000000 + n * 7919).slice(0, 9);
  const d = dvCpf(base);
  return `${d.slice(0, 3)}.${d.slice(3, 6)}.${d.slice(6, 9)}-${d.slice(9)}`;
}

function cnpj(n) {
  const base = String(90000000 + n * 104729).slice(0, 8) + '0001';
  const d = dvCnpj(base);
  return `${d.slice(0, 2)}.${d.slice(2, 5)}.${d.slice(5, 8)}/${d.slice(8, 12)}-${d.slice(12)}`;
}

const SEGREDO = 'AKIAFICTICIO0000TEST';
const marcador = (n) => `MARCADOR-CONTEUDO-${String(n).padStart(3, '0')}`;

module.exports = { cpf, cnpj, SEGREDO, marcador };
