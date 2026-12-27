// Corpus sintético para medir falso positivo e recall. Determinístico; nenhum dado real.
'use strict';

function sorteio(semente) {
  let s = semente >>> 0 || 1;
  return (n) => {
    s ^= s << 13;
    s >>>= 0;
    s ^= s >>> 17;
    s ^= s << 5;
    s >>>= 0;
    return s % n;
  };
}

const digitos = (r, n) => Array.from({ length: n }, () => r(10)).join('');
const de = (r, lista) => lista[r(lista.length)];
const letras = (r, n, alfabeto) => Array.from({ length: n }, () => alfabeto[r(alfabeto.length)]).join('');

function cpfDe(r) {
  let d = digitos(r, 9);
  for (let t = 9; t < 11; t++) {
    let soma = 0;
    for (let i = 0; i < t; i++) soma += Number(d[i]) * (t + 1 - i);
    d += ((soma * 10) % 11) % 10;
  }
  return d;
}

function cnpjDe(r) {
  let d = digitos(r, 8) + '0001';
  for (let t = 12; t < 14; t++) {
    let soma = 0;
    for (let i = 0; i < t; i++) soma += Number(d[i]) * (((t - 1 - i) % 8) + 2);
    const m = soma % 11;
    d += m < 2 ? 0 : 11 - m;
  }
  return d;
}

const NOMES = ['Ana', 'Bruno', 'Carla', 'Davi', 'Elisa'];
const HEX = '0123456789abcdef';
const ALFA = 'ABCDEFGHJKLMNPQRSTUVWXYZ0123456789';

// Linhas sem dado sensível, do tipo que aparece em prompt de trabalho: código, log, tabela, telefone, código de barras.
const LIMPAS = [
  (r) => `Resuma a reunião de ${1 + r(28)}/${1 + r(12)}/2026 com ${de(r, NOMES)} em ${2 + r(5)} tópicos.`,
  (r) => `telefone (${11 + r(80)}) 9${digitos(r, 4)}-${digitos(r, 4)} ramal ${digitos(r, 4)}`,
  (r) => `ligar para +55 ${11 + r(80)} 9${digitos(r, 8)}`,
  (r) => `pedido ${digitos(r, 8 + r(4))} nota ${digitos(r, 9)} série ${r(9)}`,
  (r) => `boleto ${digitos(r, 5)}.${digitos(r, 5)} ${digitos(r, 5)}.${digitos(r, 6)} ${digitos(r, 5)}.${digitos(r, 6)} ${r(10)} ${digitos(r, 14)}`,
  (r) => `chave da nota ${Array.from({ length: 11 }, () => digitos(r, 4)).join(' ')}`,
  (r) => `commit ${letras(r, 40, HEX)} no ramo principal`,
  (r) => `uuid ${letras(r, 8, HEX)}-${letras(r, 4, HEX)}-4${letras(r, 3, HEX)}-a${letras(r, 3, HEX)}-${letras(r, 12, HEX)}`,
  (r) => `ts=${1700000000000 + r(99999999)} latency=${r(900)}ms ip=10.${r(255)}.${r(255)}.${r(255)}:${1024 + r(60000)}`,
  (r) => `SKU ${letras(r, 14, ALFA)} em estoque: ${r(999)}`,
  (r) => `EAN ${digitos(r, 13)};${r(999)},${digitos(r, 2)};${r(99)}`,
  (r) => `${r(9)}.${r(99)}.${r(999)} ${digitos(r, 3)} ${digitos(r, 3)} ${digitos(r, 3)}`,
  () => 'const token = process.env.API_TOKEN;',
  () => 'password: string; secret?: SecretStr; token: string | null',
  () => 'A senha: obrigatória, com 12 caracteres. Token: expirado. Password: required',
  () => 'if (senha === undefined) throw new Error("senha inválida");',
  () => 'password = getpass("Senha do banco")',
  () => 'token: identificador do pedido; segredo: receita da casa',
  () => 'class="sk-button-primary-large sk-toggleable-label-arrow"',
  () => 'Veja https://exemplo.example/guia:instalar e http://localhost:8080/api',
  (r) => `lat -23.${digitos(r, 6)}, long -46.${digitos(r, 6)}`,
  (r) => `processo ${digitos(r, 7)}-${digitos(r, 2)}.2026.8.26.${digitos(r, 4)}`,
  (r) => `IMEI ${35}${digitos(r, 13)} modelo ${letras(r, 6, ALFA)}`,
  (r) => `| ${digitos(r, 3)} | ${digitos(r, 3)} | ${digitos(r, 3)} | ${digitos(r, 2)} |`,
];

const f = (r, n) => letras(r, n - 1, 'abcdefghijkmnpqrstuvwxyzABCDEFGH23456789') + '7';
const COM_DADO = [
  (r) => {
    const d = cpfDe(r);
    return { texto: `cliente ${de(r, NOMES)}, CPF ${de(r, [d, `${d.slice(0, 3)}.${d.slice(3, 6)}.${d.slice(6, 9)}-${d.slice(9)}`, `${d.slice(0, 3)} ${d.slice(3, 6)} ${d.slice(6, 9)} ${d.slice(9)}`])}`, espera: 'cpf' };
  },
  (r) => {
    const d = cnpjDe(r);
    return { texto: `fornecedor ${de(r, [d, `${d.slice(0, 2)}.${d.slice(2, 5)}.${d.slice(5, 8)}/${d.slice(8, 12)}-${d.slice(12)}`])}`, espera: 'cnpj' };
  },
  (r) => ({ texto: `falar com ${de(r, NOMES).toLowerCase()}.${letras(r, 5, 'abcdef')}@empresa.example`, espera: 'email' }),
  (r) => ({ texto: `git clone com ${de(r, ['gho_', 'ghp_'])}${f(r, 36)}`, espera: 'secret_key' }),
  (r) => ({ texto: `export DB_PASSWORD=${f(r, 12)}`, espera: 'secret_key' }),
  (r) => ({ texto: `a senha é essa, senha: ${f(r, 9)}`, espera: 'secret_key' }),
];

// `n` linhas; uma em cinco com dado sensível (`espera` diz qual).
function corpus(r, n) {
  return Array.from({ length: n }, () => (r(5) === 0 ? de(r, COM_DADO)(r) : { texto: de(r, LIMPAS)(r), espera: null }));
}

module.exports = { sorteio, corpus, cpfDe, cnpjDe };
